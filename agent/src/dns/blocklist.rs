use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, BufRead};
use std::path::Path;
use std::sync::RwLock;
use std::time::Instant;

use tracing::{info, warn};

use crate::config::{FilterCategory, Mode, Opens};
use crate::dns::{matcher, safesearch};

#[derive(Default)]
pub struct BlockedDomainCache {
    entries: RwLock<HashMap<String, (FilterCategory, Instant)>>,
    watched: RwLock<HashMap<String, Instant>>,
}

impl BlockedDomainCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true if this domain was not already blocked in the last five minutes.
    pub fn record(&self, domain: &str, category: FilterCategory) -> bool {
        let normalized = matcher::normalize_domain(domain);
        let mut entries = self.entries.write().unwrap();
        let previous = entries.insert(normalized, (category, Instant::now()));
        // Evict entries older than 5 minutes
        entries.retain(|_, (_, ts)| ts.elapsed().as_secs() < 300);
        previous.is_none_or(|(_, ts)| ts.elapsed().as_secs() >= 300)
    }

    /// The same for a site that was let through in watch-only mode. Kept apart, so that the first real
    /// block afterwards is still recorded.
    pub fn record_watched(&self, domain: &str) -> bool {
        let mut watched = self.watched.write().unwrap();
        watched.retain(|_, seen| seen.elapsed().as_secs() < 300);
        match watched.entry(matcher::normalize_domain(domain)) {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(new) => {
                new.insert(Instant::now());
                true
            }
        }
    }

    pub fn lookup(&self, domain: &str) -> Option<FilterCategory> {
        let normalized = matcher::normalize_domain(domain);
        let entries = self.entries.read().unwrap();
        entries.get(&normalized).map(|(cat, _)| *cat)
    }
}

/// Windows updates, Defender's updates and the clock. They hold no pages to visit, and a PC that never gets
/// them is less safe, so no-internet hours and "Allowed sites only" leave them open.
const WINDOWS_CARE: [&str; 8] = [
    "windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "do.dsp.mp.microsoft.com",
    "definitionupdates.microsoft.com", "wdcp.microsoft.com", "wdcpalt.microsoft.com", "time.windows.com",
];

/// Fonts, scripts and players that pages of many sites load from elsewhere. Exact names, and only ones that
/// hold no pages to visit: a network where anyone can put a site, such as cloudfront.net, would open that site too.
/// Seen on real pages of learning, news, sports, music, shopping and health sites on 2026-12-23.
const PAGE_PARTS: [&str; 30] = [
    "fonts.googleapis.com", "fonts.gstatic.com", "www.gstatic.com", "ssl.gstatic.com", "ajax.googleapis.com", "imasdk.googleapis.com",
    "www.recaptcha.net", "challenges.cloudflare.com", "js.hcaptcha.com", "newassets.hcaptcha.com", "ct.captcha-delivery.com",
    "geo.captcha-delivery.com", "static.captcha-delivery.com", "client.px-cloud.net", "captcha.px-cdn.net", "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net", "code.jquery.com", "use.fontawesome.com", "kit.fontawesome.com", "ka-f.fontawesome.com", "use.typekit.net",
    "p.typekit.net", "js.stripe.com", "m.stripe.network", "cdn.cookielaw.org", "geolocation.onetrust.com", "global.ketchcdn.com",
    "cdn.jwplayer.com", "content.jwplatform.com",
];

#[derive(Default)]
pub struct BlocklistManager {
    /// Sorted, so a site on several lists always gets the same category.
    categories: RwLock<BTreeMap<FilterCategory, HashSet<String>>>,
    whitelist: RwLock<HashSet<String>>,
    blacklist: RwLock<HashSet<String>>,
    mode: RwLock<Mode>,
    /// The sites of every allowed kind.
    allowed: RwLock<HashSet<String>>,
    watch_only: RwLock<bool>,
    /// Full Internet Block: only our own server has an address.
    closed: RwLock<bool>,
    /// Our own server, which must stay reachable in every mode.
    server: RwLock<String>,
    /// What opens at this hour, if it is a set hour.
    off_hours: RwLock<Option<Opens>>,
    safe_search: RwLock<bool>,
    adult: RwLock<bool>,
}

/// Encrypted DNS lets a browser skip the filter, so these are blocked whatever the categories are.
/// The downloaded Proxy list covers many more; this short list works before the first download.
const ENCRYPTED_DNS: [&str; 17] = [
    "dns.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.nextdns.io",
    "adguard-dns.com",
    "dns.adguard.com",
    "doh.cleanbrowsing.org",
    "freedns.controld.com",
    "dns.controld.com",
    "dns.sb",
    "dns.mullvad.net",
    "dns0.eu",
    "doh.pub",
    "dns.alidns.com",
];

impl BlocklistManager {
    pub fn block_encrypted_dns(&self) {
        let domains = ENCRYPTED_DNS.iter().map(|d| d.to_string());
        self.categories.write().unwrap().entry(FilterCategory::Proxy).or_default().extend(domains);
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Load all blocklist files from a directory.
    /// Files are matched to categories by filename (e.g. "adult.txt" -> Adult).
    /// Returns whether every category has a list with something in it.
    pub fn load_directory(&self, dir: &Path, enabled: &[FilterCategory]) -> bool {
        let mut complete = true;
        *self.adult.write().unwrap() = enabled.contains(&FilterCategory::Adult);
        for category in enabled {
            let filename = category_filename(*category);
            let path = dir.join(filename);
            let mut count = 0;
            if path.exists() {
                match self.load_file(*category, &path) {
                    Ok(n) => {
                        info!(category = ?category, count = n, "Loaded blocklist");
                        count = n;
                    }
                    Err(e) => warn!(category = ?category, error = %e, "Failed to load blocklist"),
                }
            }
            complete &= count > 0;
        }
        complete
    }

    /// Load a blocklist file for a category. One domain per line.
    /// Supports formats: bare domain, "0.0.0.0 domain", "127.0.0.1 domain".
    /// Lines starting with '#' and empty lines are skipped.
    pub fn load_file(&self, category: FilterCategory, path: &Path) -> io::Result<usize> {
        let domains = parse_domain_file(path)?;
        let count = domains.len();
        self.categories
            .write()
            .unwrap()
            .entry(category)
            .or_default()
            .extend(domains);
        Ok(count)
    }

    /// Swap in a fully loaded policy, so no query is ever answered from a half-loaded one.
    pub fn replace_with(&self, next: BlocklistManager) {
        let mut categories = self.categories.write().unwrap();
        let mut whitelist = self.whitelist.write().unwrap();
        let mut blacklist = self.blacklist.write().unwrap();
        let mut mode = self.mode.write().unwrap();
        let mut allowed = self.allowed.write().unwrap();
        *categories = next.categories.into_inner().unwrap();
        *whitelist = next.whitelist.into_inner().unwrap();
        *blacklist = next.blacklist.into_inner().unwrap();
        *mode = next.mode.into_inner().unwrap();
        *allowed = next.allowed.into_inner().unwrap();
        *self.watch_only.write().unwrap() = next.watch_only.into_inner().unwrap();
        *self.closed.write().unwrap() = next.closed.into_inner().unwrap();
        *self.server.write().unwrap() = next.server.into_inner().unwrap();
        *self.off_hours.write().unwrap() = next.off_hours.into_inner().unwrap();
        *self.safe_search.write().unwrap() = next.safe_search.into_inner().unwrap();
        *self.adult.write().unwrap() = next.adult.into_inner().unwrap();
    }

    pub fn set_server(&self, host: &str) {
        *self.server.write().unwrap() = matcher::normalize_domain(host);
    }

    pub fn set_watch_only(&self, enabled: bool) {
        *self.watch_only.write().unwrap() = enabled;
    }

    /// Whether blocked sites are only recorded, not blocked.
    pub fn is_watching(&self) -> bool {
        *self.watch_only.read().unwrap()
    }

    pub fn set_closed(&self, closed: bool) {
        *self.closed.write().unwrap() = closed;
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.read().unwrap()
    }

    pub fn set_mode(&self, mode: Mode) {
        *self.mode.write().unwrap() = mode;
    }

    #[cfg(test)]
    pub fn set_whitelist_only(&self, enabled: bool) {
        self.set_mode(if enabled { Mode::Sites } else { Mode::All });
    }

    /// Loads the lists of the kinds that open in `Mode::Kinds`. Returns whether each has something in it.
    pub fn allow_kinds(&self, dir: &Path, kinds: &[FilterCategory]) -> bool {
        let mut allowed = self.allowed.write().unwrap();
        let mut complete = true;
        for kind in kinds {
            let sites = parse_domain_file(&dir.join(category_filename(*kind))).unwrap_or_default();
            complete &= !sites.is_empty();
            allowed.extend(sites);
        }
        complete
    }

    /// Returns true if this changed anything.
    pub fn set_hours(&self, hours: Option<Opens>) -> bool {
        std::mem::replace(&mut *self.off_hours.write().unwrap(), hours) != hours
    }

    #[cfg(test)]
    pub fn set_off_hours(&self, off: bool) {
        self.set_hours(off.then_some(Opens::ByMode));
    }

    pub fn set_safe_search(&self, enabled: bool) {
        *self.safe_search.write().unwrap() = enabled;
    }

    pub fn safe_host(&self, domain: &str) -> Option<&'static str> {
        if *self.safe_search.read().unwrap() { safesearch::safe_host(domain) } else { None }
    }

    /// The family DNS service blocks adult sites and forces safe search by itself, so it may only
    /// answer when the settings ask for both.
    pub fn wants_family_dns(&self, domain: &str) -> bool {
        let whitelist = self.whitelist.read().unwrap();
        *self.adult.read().unwrap()
            && !matcher::matches_any(domain, |d| whitelist.contains(d))
            && (*self.safe_search.read().unwrap() || safesearch::safe_host(domain).is_none())
    }

    pub fn add_whitelist(&self, domain: &str) {
        self.whitelist
            .write()
            .unwrap()
            .insert(matcher::normalize_domain(domain));
    }

    pub fn add_blacklist(&self, domain: &str) {
        self.blacklist
            .write()
            .unwrap()
            .insert(matcher::normalize_domain(domain));
    }

    /// Whether this name is on the manager's list of allowed sites, with nothing closer on the list of blocked ones.
    pub fn is_opened_by_manager(&self, domain: &str) -> bool {
        let (whitelist, blacklist) = (self.whitelist.read().unwrap(), self.blacklist.read().unwrap());
        let mut is_whitelisted = false;
        matcher::matches_any(domain, |d| {
            is_whitelisted = whitelist.contains(d);
            is_whitelisted || blacklist.contains(d)
        });
        is_whitelisted
    }

    /// Check whether a domain is blocked.
    /// Returns None if allowed, Some(category) if blocked.
    /// Priority: whitelist (allow) > blacklist (block) > categories. Then `Mode::Kinds` blocks what is of no
    /// allowed kind; `Mode::Sites` blocks everything that is not whitelisted. The closer name wins, so
    /// a blocked games.school.example stays blocked under an allowed school.example.
    pub fn is_blocked(&self, domain: &str) -> Option<FilterCategory> {
        if self.is_closed() {
            // Exactly this name: a lookup of any other would carry data out of the PC.
            let ours = matcher::normalize_domain(domain) == *self.server.read().unwrap();
            return (!ours).then_some(FilterCategory::FullBlock);
        }
        let mode = *self.mode.read().unwrap();
        let windows_care = matcher::matches_any(domain, |d| WINDOWS_CARE.contains(&d));
        if self.is_opened_by_manager(domain) {
            let night = self.off_hours.read().unwrap().is_some_and(|opens| !opens.list_opens(mode));
            let ours = matcher::normalize_domain(domain) == *self.server.read().unwrap();
            return (night && !ours && !windows_care).then_some(FilterCategory::OffHours);
        }

        if mode == Mode::Sites && !windows_care {
            return Some(FilterCategory::NotListed);
        }
        if self.off_hours.read().unwrap().is_some() && !windows_care {
            return Some(FilterCategory::OffHours);
        }

        let blacklist = self.blacklist.read().unwrap();
        if matcher::matches_any(domain, |d| blacklist.contains(d)) {
            return Some(FilterCategory::BlockedByManager);
        }
        drop(blacklist);

        let cats = self.categories.read().unwrap();
        for (&cat, domains) in cats.iter() {
            if matcher::matches_any(domain, |d| domains.contains(d)) {
                return Some(cat);
            }
        }
        if mode == Mode::Kinds && !windows_care {
            let allowed = self.allowed.read().unwrap();
            let name = matcher::normalize_domain(domain);
            // Someone who allowed only www.google.com still types google.com.
            let opens = PAGE_PARTS.contains(&name.as_str())
                || self.whitelist.read().unwrap().contains(&format!("www.{name}"))
                || matcher::matches_any(domain, |d| allowed.contains(d));
            return (!opens).then_some(FilterCategory::Unknown);
        }
        None
    }

    /// Replace the entire domain set for a category (hot-reload).
    pub fn replace_category(&self, category: FilterCategory, domains: HashSet<String>) {
        self.categories.write().unwrap().insert(category, domains);
    }

    pub fn domain_count(&self) -> usize {
        self.categories
            .read()
            .unwrap()
            .values()
            .map(|s| s.len())
            .sum()
    }
}

pub fn category_filename(cat: FilterCategory) -> &'static str {
    match cat {
        FilterCategory::Adult => "adult.txt",
        FilterCategory::Gambling => "gambling.txt",
        FilterCategory::Malware => "malware.txt",
        FilterCategory::SocialMedia => "socialmedia.txt",
        FilterCategory::Weapons => "weapons.txt",
        FilterCategory::AlcoholTobacco => "alcoholtobacco.txt",
        FilterCategory::RemoteControl => "remotecontrol.txt",
        FilterCategory::Piracy => "piracy.txt",
        FilterCategory::Ai => "ai.txt",
        FilterCategory::Videos => "videos.txt",
        FilterCategory::Music => "music.txt",
        FilterCategory::Comics => "comics.txt",
        FilterCategory::Astrology => "astrology.txt",
        FilterCategory::Gossip => "gossip.txt",
        FilterCategory::Sports => "sports.txt",
        FilterCategory::Forums => "forums.txt",
        FilterCategory::Webmail => "webmail.txt",
        FilterCategory::FileSharing => "filesharing.txt",
        FilterCategory::Crypto => "crypto.txt",
        FilterCategory::Money => "money.txt",
        FilterCategory::Jobs => "jobs.txt",
        FilterCategory::Travel => "travel.txt",
        FilterCategory::Food => "food.txt",
        FilterCategory::Shopping => "shopping.txt",
        FilterCategory::News => "news.txt",
        FilterCategory::Health => "health.txt",
        FilterCategory::Education => "education.txt",
        FilterCategory::Religion => "religion.txt",
        FilterCategory::ShortLinks => "shortlinks.txt",
        FilterCategory::Ads => "ads.txt",
        FilterCategory::Gaming => "gaming.txt",
        FilterCategory::Drugs => "drugs.txt",
        FilterCategory::Violence => "violence.txt",
        FilterCategory::Proxy => "proxy.txt",
        FilterCategory::Dating => "dating.txt",
        FilterCategory::Chat => "chat.txt",
        FilterCategory::OffHours | FilterCategory::NotListed | FilterCategory::BlockedByManager | FilterCategory::Unknown | FilterCategory::FullBlock => "",
    }
}

/// The `-only` lists: the plain ones of the same name also hold thousands of advertising and statistics
/// sites, and ordinary pages break without those.
fn public_blocklist_urls(cat: FilterCategory) -> Vec<&'static str> {
    match cat {
        FilterCategory::Adult => vec![
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
            "https://nsfw.oisd.nl/domainswild",
        ],
        FilterCategory::Gambling => vec![
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts",
        ],
        FilterCategory::Malware => vec![
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
        ],
        FilterCategory::SocialMedia => vec![
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts",
        ],
        FilterCategory::Drugs => vec![
            "https://raw.githubusercontent.com/blocklistproject/Lists/master/drugs.txt",
        ],
        FilterCategory::RemoteControl => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/remote-control/domains"],
        FilterCategory::Piracy => vec!["https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/anti.piracy-onlydomains.txt"],
        FilterCategory::Videos => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/audio-video/domains"],
        FilterCategory::Music => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/radio/domains"],
        FilterCategory::Comics => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/manga/domains"],
        FilterCategory::Gossip => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/celebrity/domains"],
        FilterCategory::Sports => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/sports/domains"],
        FilterCategory::Forums => vec![
            "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/forums/domains",
            "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/blog/domains",
        ],
        FilterCategory::Webmail => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/webmail/domains"],
        FilterCategory::FileSharing => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/filehosting/domains"],
        FilterCategory::Crypto => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/bitcoin/domains"],
        FilterCategory::Money => vec![
            "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/bank/domains",
            "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/financial/domains",
        ],
        FilterCategory::Jobs => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/jobsearch/domains"],
        FilterCategory::Shopping => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/shopping/domains"],
        FilterCategory::News => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/press/domains"],
        FilterCategory::ShortLinks => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/shortener/domains"],
        FilterCategory::Ads => vec!["https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"],
        FilterCategory::Gaming => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/games/domains"],
        FilterCategory::Violence => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/agressif/domains"],
        FilterCategory::Proxy => vec![
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt",
        ],
        FilterCategory::Dating => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/dating/domains"],
        FilterCategory::Chat => vec!["https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/chat/domains"],
        // Only our own short list in blocklists/.
        FilterCategory::Weapons | FilterCategory::AlcoholTobacco | FilterCategory::Ai | FilterCategory::Astrology | FilterCategory::Travel | FilterCategory::Food | FilterCategory::Health | FilterCategory::Education | FilterCategory::Religion => vec![],
        FilterCategory::OffHours | FilterCategory::NotListed | FilterCategory::BlockedByManager | FilterCategory::Unknown | FilterCategory::FullBlock => vec![],
    }
}

/// Well-known sites the public list of a category has although they are something else.
fn misfiled(cat: FilterCategory) -> HashSet<&'static str> {
    let sites = match cat {
        // Music is a choice of its own.
        FilterCategory::Videos => include_str!("../../../blocklists/music.txt"),
        FilterCategory::Music => "programme-tv.net programme.tv rtve.es rtl.de rtl.fr rtbf.be francetvinfo.fr cwtv.com wgntv.com wbaltv.com \
            woodtv.com ketv.com cesoirtv.com",
        FilterCategory::Forums => "facebook.com facebook.net twitter.com gravatar.com badoo.com mlb.com vox.com imo.im",
        FilterCategory::Webmail => "imo.im office365.com orkut.com",
        FilterCategory::FileSharing => "behance.net imgur.com freepik.com istockphoto.com alamy.com sandisk.com snap.com slack-files.com \
            filesusr.com 1und1.de 123-reg.co.uk",
        FilterCategory::Gossip => "macrumors.com appleinsider.com nikonrumors.com canonrumors.com mlbtraderumors.com myheritage.com \
            stripes.com freepeople.com healthypeople.gov scotlandspeople.gov.uk english.gov.cn",
        FilterCategory::Comics => "angelfire.com kulichki.com galeon.com filestube.com",
        FilterCategory::Money => "stripe.com trustarc.com truste.com lowes.com macys.com tesco.com walmart.ca mcdonalds.com delta.com \
            jal.co.jp purdue.edu energystar.gov laposte.fr poste.it",
        FilterCategory::Jobs => "bet365.com betfair.com betway.com football.com christianpost.com graph.org clickbank.net erodate.pl",
        FilterCategory::Shopping => "booking.com trustpilot.com klarna.com",
        FilterCategory::RemoteControl => "webex.com goto.com gotomeeting.com copilot.com azure-devices.net jumpcloud.com",
        FilterCategory::ShortLinks => "t.co lnkd.in forms.gle app.link page.link wp.me we.tl flic.kr digg.com hover.com eepurl.com",
        _ => "",
    };
    sites.split_whitespace().collect()
}

/// Refreshes stale lists on disk. Returns true if any file changed.
pub async fn download_public_blocklists(dir: &Path, categories: &[FilterCategory]) -> bool {
    let _ = std::fs::create_dir_all(dir);
    let mut changed = false;

    let client = super::download_client(std::time::Duration::from_secs(60));

    for &cat in categories {
        let urls = public_blocklist_urls(cat);
        if urls.is_empty() {
            continue;
        }

        let path = dir.join(category_filename(cat));
        // The list itself can be a starter file from the installer, so its date says nothing.
        let stamp = path.with_extension("downloaded");
        if path.exists() {
            if let Ok(meta) = std::fs::metadata(&stamp) {
                if let Ok(modified) = meta.modified() {
                    let age = std::time::SystemTime::now()
                        .duration_since(modified)
                        .unwrap_or_default();
                    if age < std::time::Duration::from_secs(86400) {
                        info!(category = ?cat, "Blocklist fresh (<24h), skipping download");
                        continue;
                    }
                }
            }
        }

        let mut all_domains = Vec::new();
        for url in urls {
            info!(category = ?cat, url = %url, "Downloading blocklist");
            match client.get(url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    match resp.text().await {
                        Ok(text) => {
                            for line in text.lines() {
                                let line = line.trim();
                                if line.is_empty() || line.starts_with('#') {
                                    continue;
                                }
                                let domain = extract_domain(line);
                                if !domain.is_empty()
                                    && domain != "localhost"
                                    && domain != "broadcasthost"
                                    && domain != "local"
                                {
                                    all_domains.push(domain.to_string());
                                }
                            }
                        }
                        Err(e) => warn!(url = %url, error = %e, "Failed to read blocklist body"),
                    }
                }
                Ok(resp) => warn!(url = %url, status = %resp.status(), "Blocklist download failed"),
                Err(e) => warn!(url = %url, error = %e, "Blocklist download error"),
            }
        }

        let misfiled = misfiled(cat);
        all_domains.retain(|domain| !matcher::matches_any(domain, |d| misfiled.contains(d)));
        if !all_domains.is_empty() {
            // Merge with existing curated entries instead of overwriting
            let mut merged: std::collections::HashSet<String> = all_domains.into_iter().collect();
            if path.exists() {
                if let Ok(existing) = parse_domain_file(&path) {
                    for d in existing {
                        merged.insert(d);
                    }
                }
            }
            let count = merged.len();
            let mut sorted: Vec<_> = merged.into_iter().collect();
            sorted.sort();
            if let Err(e) = std::fs::write(&path, sorted.join("\n")) {
                warn!(category = ?cat, error = %e, "Failed to write blocklist file");
            } else {
                info!(category = ?cat, count, "Saved merged blocklist");
                let _ = std::fs::write(&stamp, "");
                changed = true;
            }
        }
    }
    changed
}

pub(crate) fn parse_domain_file(path: &Path) -> io::Result<Vec<String>> {
    let file = std::fs::File::open(path)?;
    let reader = io::BufReader::new(file);
    let mut domains = Vec::new();

    for line in reader.lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let domain = extract_domain(line);
        if !domain.is_empty() {
            domains.push(matcher::normalize_domain(domain));
        }
    }
    Ok(domains)
}

/// Not said of a list that is missing or empty, which may only wait for its download.
pub fn is_unreadable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|file| file.len() > 0) && parse_domain_file(path).unwrap_or_default().is_empty()
}

fn extract_domain(line: &str) -> &str {
    let line = line.trim();
    let line = line.split('#').next().unwrap_or("").trim();
    if line.is_empty() {
        return "";
    }

    let parts: Vec<&str> = line.split_whitespace().collect();
    let domain = if parts.len() >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1") {
        parts[1]
    } else if parts.len() == 1 {
        parts[0]
    } else {
        ""
    };
    domain.strip_prefix("*.").unwrap_or(domain)
}

/// Sites that no category may block, because half the web stops working or nobody would understand why.
/// Checked before lists are published.
pub const MUST_OPEN: [&str; 24] = [
    "googletagmanager.com", "google-analytics.com", "doubleclick.net", "googleadservices.com", "googleapis.com", "gstatic.com",
    "google.com", "bing.com", "microsoft.com", "windowsupdate.com", "office.com", "live.com", "apple.com", "icloud.com",
    "cloudflare.com", "github.com", "amazonaws.com", "akamaihd.net", "wikipedia.org", "khanacademy.org", "nasa.gov",
    "zoom.us", "paypal.com", "chase.com",
];

/// Sites of `MUST_OPEN` that a category is about. None of these categories is on unless someone chooses it.
const BELONGS: [(&str, FilterCategory); 5] = [
    ("khanacademy.org", FilterCategory::Education),
    ("paypal.com", FilterCategory::Money),
    ("chase.com", FilterCategory::Money),
    ("google-analytics.com", FilterCategory::Ads),
    ("doubleclick.net", FilterCategory::Ads),
];

/// The sites of `MUST_OPEN` that the list file of this category would block by mistake.
pub fn wrongly_blocked(category: FilterCategory, list: &Path) -> io::Result<Vec<&'static str>> {
    let listed: HashSet<String> = parse_domain_file(list)?.into_iter().collect();
    Ok(MUST_OPEN.into_iter()
        .filter(|site| !BELONGS.contains(&(*site, category)) && matcher::matches_any(site, |d| listed.contains(d)))
        .collect())
}

/// Whether a category has a public list, which can fail to download.
pub fn has_public_list(category: FilterCategory) -> bool {
    !public_blocklist_urls(category).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_that_is_missing_is_not_an_unreadable_one() {
        let dir = std::env::temp_dir().join(format!("filter-unreadable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let list = |content: &[u8]| {
            std::fs::write(dir.join("chat.txt"), content).unwrap();
            is_unreadable(&dir.join("chat.txt"))
        };
        assert!(list(b"\xff\xfe\x00") && list(b"# another format\n"));
        assert!(!list(b"chat.example\n") && !list(b"") && !is_unreadable(&dir.join("missing.txt")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
    use crate::config::FilterConfig;

    /// Our own lists only: the public ones are checked when they are collected.
    #[test]
    fn our_own_lists_hold_what_their_category_says_and_no_everyday_site() {
        use FilterCategory::*;
        let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../blocklists");
        let blocks = |category, site: &str| {
            let lists = BlocklistManager::new();
            assert!(lists.load_directory(&ours, &[category]), "{category:?} has no list");
            lists.is_blocked(site).is_some()
        };
        for (category, site) in [
            (Religion, "www.chabad.org"), (Religion, "vatican.va"), (Religion, "quran.com"), (Education, "www.harvard.edu"),
            (Education, "khanacademy.org"), (Travel, "booking.com"), (Food, "allrecipes.com"), (Health, "webmd.com"),
            (Astrology, "horoscope.com"), (Weapons, "glock.com"), (AlcoholTobacco, "marlboro.com"), (Shopping, "etsy.com"),
            (News, "nytimes.com"), (Sports, "espn.com"), (Money, "capitalone.com"), (Ai, "character.ai"), (Videos, "www.youtube.com"),
            (Music, "open.spotify.com"), (Music, "music.youtube.com"),
        ] {
            assert!(blocks(category, site), "{category:?} {site}");
            assert_eq!(wrongly_blocked(category, &ours.join(category_filename(category))).unwrap(), [""; 0], "{category:?}");
        }
        assert!(!blocks(Music, "www.youtube.com"), "blocking music must not close YouTube");
        assert!(!blocks(Videos, "open.spotify.com"));
    }

    #[test]
    fn only_allowed_kinds_open_and_the_rest_says_why() {
        use FilterCategory::*;
        let dir = std::env::temp_dir().join(format!("kinds-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (file, sites) in [("education.txt", "school.example\nboth.example"), ("news.txt", "news.example"), ("gaming.txt", "both.example\ngame.example")] {
            std::fs::write(dir.join(file), sites).unwrap();
        }
        let lists = BlocklistManager::new();
        lists.set_server("filter.example");
        for site in ["filter.example", "mine.example", "game.example"] {
            lists.add_whitelist(site);
        }
        lists.add_whitelist("www.search.example");
        lists.add_blacklist("chess.school.example");
        lists.load_directory(&dir, &[Gaming]);
        assert!(lists.allow_kinds(&dir, &[Education]));
        assert!(!lists.allow_kinds(&dir, &[Education, Travel]), "a kind without a list is noticed");
        lists.set_mode(Mode::Kinds);
        let live = BlocklistManager::new();
        live.replace_with(lists);

        for site in ["www.school.example", "www.mine.example", "game.example", "filter.example", "search.example", "fonts.gstatic.com", "windowsupdate.com"] {
            assert_eq!(live.is_blocked(site), None, "{site}");
        }
        for (site, why) in [
            ("both.example", Gaming), ("chess.school.example", BlockedByManager), ("news.example", Unknown), ("mail.search.example", Unknown), ("other.example", Unknown),
            ("example.cloudfront.net", Unknown), ("evil.fonts.gstatic.com", Unknown),
        ] {
            assert_eq!(live.is_blocked(site), Some(why), "{site}");
        }
        live.set_off_hours(true);
        for site in ["www.school.example", "mine.example"] {
            assert_eq!(live.is_blocked(site), Some(OffHours), "{site} at night");
        }
        assert!(live.is_blocked("filter.example").is_none() && live.is_blocked("windowsupdate.com").is_none());
        live.set_off_hours(false);
        live.set_mode(Mode::All);
        assert_eq!(live.is_blocked("other.example"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_music_site_on_the_public_video_list_stays_out_of_videos() {
        assert!(misfiled(FilterCategory::Videos).contains("spotify.com"));
        assert!(!misfiled(FilterCategory::Videos).contains("youtube.com"));
    }

    #[test]
    fn a_list_that_blocks_an_everyday_site_is_noticed() {
        let file = std::env::temp_dir().join(format!("filter-must-open-{}.txt", std::process::id()));
        std::fs::write(&file, "0.0.0.0 bet.example\n0.0.0.0 www.googletagmanager.com\n").unwrap();
        assert!(wrongly_blocked(FilterCategory::Gambling, &file).unwrap().is_empty(), "only a name under it");
        std::fs::write(&file, "0.0.0.0 googletagmanager.com\n*.khanacademy.org\n").unwrap();
        for category in FilterConfig::safe_defaults().categories {
            assert_eq!(wrongly_blocked(category, &file).unwrap(), ["googletagmanager.com", "khanacademy.org"], "{category:?}");
        }
        assert_eq!(wrongly_blocked(FilterCategory::Education, &file).unwrap(), ["googletagmanager.com"], "a learning site belongs there");
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn our_own_lists_leave_security_research_sites_alone() {
        let manager = BlocklistManager::new();
        let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../blocklists");
        manager.load_directory(&ours, &[FilterCategory::Adult, FilterCategory::Gambling, FilterCategory::Malware]);
        assert!(manager.is_blocked("bet365.com").is_some());
        for site in ["urlhaus.abuse.ch", "bazaar.abuse.ch", "any.run", "virusshare.com", "hybrid-analysis.com"] {
            assert!(manager.is_blocked(site).is_none(), "{site}");
        }
    }

    #[test]
    fn a_category_without_a_usable_list_is_noticed() {
        let dir = std::env::temp_dir().join(format!("lists-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let complete = || BlocklistManager::new().load_directory(&dir, &[FilterCategory::Chat, FilterCategory::Proxy]);
        std::fs::write(dir.join("proxy.txt"), "vpn.example").unwrap();
        assert!(!complete(), "chat.txt is missing");
        std::fs::write(dir.join("chat.txt"), "# nothing\n").unwrap();
        assert!(!complete(), "chat.txt is empty");
        std::fs::write(dir.join("chat.txt"), "chat.example").unwrap();
        assert!(complete());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_extract_domain() {
        assert_eq!(extract_domain("example.com"), "example.com");
        assert_eq!(extract_domain("0.0.0.0 example.com"), "example.com");
        assert_eq!(extract_domain("127.0.0.1 ads.example.com"), "ads.example.com");
        assert_eq!(extract_domain("  0.0.0.0 example.com  # comment"), "example.com");
        assert_eq!(extract_domain("# comment"), "");
        assert_eq!(extract_domain("*.example.com"), "example.com");
    }

    #[test]
    fn no_internet_hours_close_the_allowed_sites_when_only_those_are_open() {
        let lists = BlocklistManager::new();
        lists.set_server("filter.example");
        for site in ["filter.example", "school.example"] {
            lists.add_whitelist(site);
        }
        lists.set_off_hours(true);
        assert!(lists.is_blocked("school.example").is_none(), "otherwise allowed sites stay open at night");
        lists.set_whitelist_only(true);
        assert_eq!(lists.is_blocked("www.school.example"), Some(FilterCategory::OffHours));
        assert!(lists.is_blocked("filter.example").is_none());
        lists.set_off_hours(false);
        assert!(lists.is_blocked("school.example").is_none());
        assert_eq!(lists.is_blocked("shop.example"), Some(FilterCategory::NotListed));
    }

    #[test]
    fn set_hours_open_what_was_chosen_in_every_mode() {
        use FilterCategory::{BlockedByManager, FullBlock, NotListed, OffHours, Unknown};
        let next = BlocklistManager::new();
        next.set_server("filter.example");
        for site in ["filter.example", "school.example"] {
            next.add_whitelist(site);
        }
        next.add_blacklist("games.school.example");
        next.set_hours(Some(Opens::List));
        let live = BlocklistManager::new();
        live.replace_with(next);
        assert!(!live.set_hours(Some(Opens::List)), "a new policy brings its hours");
        for (mode, other, part) in [(Mode::Sites, Some(NotListed), Some(NotListed)), (Mode::Kinds, Some(Unknown), None), (Mode::All, None, None)] {
            live.set_mode(mode);
            let closed = Some(if mode == Mode::Sites { NotListed } else { OffHours });
            for (hours, listed, other, part) in [
                (None, None, other, part),
                (Some(Opens::List), None, closed, closed),
                (Some(Opens::Nothing), Some(OffHours), closed, closed),
                (Some(Opens::ByMode), (mode != Mode::All).then_some(OffHours), closed, closed),
            ] {
                assert!(live.set_hours(hours), "a change of the choice alone is noticed");
                assert_eq!(live.is_blocked("www.school.example"), listed, "{mode:?} {hours:?}");
                assert_eq!(live.is_blocked("news.example"), other, "{mode:?} {hours:?}");
                assert_eq!(live.is_blocked("fonts.gstatic.com"), part, "{mode:?} {hours:?}");
                let blocked = if hours.is_none() && mode != Mode::Sites { Some(BlockedByManager) } else { closed };
                assert_eq!(live.is_blocked("games.school.example"), blocked, "{mode:?} {hours:?}");
                for open in ["filter.example", "ctldl.windowsupdate.com", "time.windows.com"] {
                    assert_eq!(live.is_blocked(open), None, "{mode:?} {hours:?} {open}");
                }
                live.set_closed(true);
                assert_eq!(live.is_blocked("school.example"), Some(FullBlock), "{mode:?} {hours:?}");
                live.set_closed(false);
            }
        }
    }

    #[test]
    fn full_block_leaves_only_our_server() {
        let live = BlocklistManager::new();
        let next = BlocklistManager::new();
        next.set_server("filter.example");
        next.add_whitelist("filter.example");
        next.add_whitelist("school.example");
        next.set_closed(true);
        live.replace_with(next);
        for mode in [Mode::Sites, Mode::Kinds, Mode::All] {
            live.set_mode(mode);
            assert!(live.is_blocked("Filter.example.").is_none());
            for site in ["school.example", "data.filter.example", "news.example", "update.microsoft.com", "fonts.gstatic.com"] {
                assert_eq!(live.is_blocked(site), Some(FilterCategory::FullBlock), "{mode:?} {site}");
            }
        }
        live.replace_with(BlocklistManager::new());
        assert!(live.is_blocked("news.example").is_none());
    }

    #[test]
    fn watch_only_mode_follows_the_policy_and_keeps_its_own_record() {
        let live = BlocklistManager::new();
        assert!(!live.is_watching());
        let next = BlocklistManager::new();
        next.set_watch_only(true);
        next.add_blacklist("bet.example");
        live.replace_with(next);
        assert!(live.is_watching() && live.is_blocked("bet.example").is_some());
        live.replace_with(BlocklistManager::new());
        assert!(!live.is_watching());

        let cache = BlockedDomainCache::new();
        assert!(cache.record_watched("bet.example") && !cache.record_watched("Bet.Example"));
        assert!(cache.lookup("bet.example").is_none());
        assert!(cache.record("bet.example", FilterCategory::Gambling), "the first real block is recorded");
    }

    #[test]
    fn a_site_on_several_lists_always_has_the_same_category() {
        use FilterCategory::*;
        for _ in 0..20 {
            let lists = BlocklistManager::new();
            for category in [Videos, Chat, Gambling, Adult, Malware, Proxy] {
                lists.replace_category(category, ["both.example".to_string()].into());
            }
            assert_eq!(lists.is_blocked("www.both.example"), Some(Malware));
            lists.replace_category(Malware, HashSet::new());
            assert_eq!(lists.is_blocked("www.both.example"), Some(Adult));
            lists.add_blacklist("both.example");
            assert_eq!(lists.is_blocked("www.both.example"), Some(BlockedByManager));
        }
    }

    #[test]
    fn replacing_the_policy_drops_the_old_one() {
        let live = BlocklistManager::new();
        live.add_blacklist("old.example");
        let next = BlocklistManager::new();
        next.add_blacklist("github.com");
        live.replace_with(next);
        assert!(live.is_blocked("www.github.com").is_some());
        assert!(live.is_blocked("old.example").is_none());
    }

    #[test]
    fn encrypted_dns_is_blocked_without_any_list() {
        let lists = BlocklistManager::new();
        lists.block_encrypted_dns();
        assert!(lists.is_blocked("mozilla.cloudflare-dns.com").is_some());
        assert!(lists.is_blocked("www.cloudflare.com").is_none());
    }

    #[test]
    fn family_dns_follows_the_settings() {
        let lists = BlocklistManager::new();
        assert!(!lists.wants_family_dns("example.com"));
        lists.load_directory(Path::new("missing"), &[FilterCategory::Adult]);
        assert!(lists.wants_family_dns("example.com"));
        assert!(!lists.wants_family_dns("www.google.com"));
        lists.set_safe_search(true);
        assert!(lists.wants_family_dns("www.google.com"));
        lists.add_whitelist("allowed.example");
        assert!(!lists.wants_family_dns("www.allowed.example"));
    }

    #[test]
    fn test_whitelist_priority() {
        let mgr = BlocklistManager::new();
        mgr.add_blacklist("example.com");
        mgr.add_whitelist("safe.example.com");

        assert!(mgr.is_blocked("example.com").is_some());
        assert!(mgr.is_blocked("safe.example.com").is_none());
        assert!(mgr.is_blocked("other.example.com").is_some());
    }

    #[test]
    fn windows_can_update_itself_at_night_and_with_only_allowed_sites() {
        let lists = BlocklistManager::new();
        lists.add_whitelist("microsoft.com");
        for (only_allowed_sites, night) in [(true, false), (false, true), (true, true)] {
            lists.set_whitelist_only(only_allowed_sites);
            lists.set_off_hours(night);
            for open in ["ctldl.windowsupdate.com", "fe3.delivery.mp.microsoft.com", "wdcp.microsoft.com", "time.windows.com"] {
                assert_eq!(lists.is_blocked(open), None, "{open}");
            }
            for closed in ["windows.com", "notwindowsupdate.com", "time.windows.com.evil.example"] {
                assert!(lists.is_blocked(closed).is_some(), "{closed}");
            }
        }
        lists.add_blacklist("windowsupdate.com");
        assert!(lists.is_blocked("ctldl.windowsupdate.com").is_some(), "the manager's own block counts");
    }

    #[test]
    fn a_blocked_part_of_an_allowed_site_stays_blocked() {
        let lists = BlocklistManager::new();
        lists.add_whitelist("school.example");
        lists.add_blacklist("games.school.example");
        lists.add_whitelist("chess.games.school.example");
        lists.add_whitelist("both.example");
        lists.add_blacklist("both.example");
        for only_allowed_sites in [false, true] {
            lists.set_whitelist_only(only_allowed_sites);
            for open in ["school.example", "www.school.example", "a.chess.games.school.example", "both.example"] {
                assert_eq!(lists.is_blocked(open), None, "{open}");
            }
            for blocked in ["games.school.example", "WWW.games.school.example."] {
                assert!(lists.is_blocked(blocked).is_some(), "{blocked}");
            }
        }
    }
}
