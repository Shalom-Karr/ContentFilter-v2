//! Collects the public category lists into a folder, ready for `release-sign lists`, with their licences.
//! Usage: cargo run --release -p content-filter-agent --example build_lists <folder>

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use content_filter_agent::config::FilterCategory::{self, *};
use content_filter_agent::config::FilterConfig;
use content_filter_agent::dns::blocklist::{category_filename, parse_domains, wrongly_blocked, BlocklistManager};
use content_filter_agent::dns::normalize_domain;
use content_filter_agent::inspect::BANKS;

/// A source that failed or was emptied must not reach PCs as a short list.
const FEWEST: usize = 200;

/// Every site Poland blocks for offering gambling without a licence. A site taken off the register is no longer in it.
const POLISH_REGISTER: &str = "https://hazard.mf.gov.pl/api/Register";
const UT1: &str = "https://raw.githubusercontent.com/cbuijs/ut1/";

#[derive(PartialEq, Clone, Copy)]
enum Licence {
    /// A file with such data is under GPL-3.0.
    Gpl,
    /// Goes together with GPL-3.0 data, and then the file is under GPL-3.0: Creative Commons and the FSF both say so.
    BySa,
    /// Asks only for its source. The FSF names CC BY 4.0 as fit for the GPL but not 3.0, so this one stays out of GPL files.
    By3,
    /// Asks for nothing, or only for its source, and no more than the licences above.
    Free,
}

struct Source {
    /// The start of its address, or what the comment above its names in `blocklists/` says.
    mark: &'static str,
    licence: Licence,
    text: &'static str,
}

const SOURCES: [Source; 11] = [
    Source { mark: "https://raw.githubusercontent.com/hagezi/dns-blocklists/", licence: Licence::Gpl, text: "HaGeZi DNS Blocklists, https://github.com/hagezi/dns-blocklists\n  Licence: GPL-3.0, https://github.com/hagezi/dns-blocklists/blob/main/LICENSE" },
    Source { mark: "https://nsfw.oisd.nl/", licence: Licence::Gpl, text: "OISD, Stephan van Ruth, https://oisd.nl\n  Licence: GPL-3.0, https://github.com/sjhgvr/oisd/blob/main/LICENSE" },
    Source { mark: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/", licence: Licence::Gpl, text: "MetaCubeX meta-rules-dat, https://github.com/MetaCubeX/meta-rules-dat, made from v2fly domain-list-community, https://github.com/v2fly/domain-list-community\n  Licence: GPL-3.0, https://github.com/MetaCubeX/meta-rules-dat/blob/master/LICENSE; v2fly: MIT, https://github.com/v2fly/domain-list-community/blob/master/LICENSE" },
    Source { mark: UT1, licence: Licence::BySa, text: "Blacklists UT1, Fabrice Prigent, Universite Toulouse Capitole, https://dsi.ut-capitole.fr/blacklists/, read from https://github.com/cbuijs/ut1\n  Licence: CC BY-SA 4.0, https://creativecommons.org/licenses/by-sa/4.0/" },
    Source { mark: "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/", licence: Licence::Free, text: "ShadowWhisperer BlockLists, https://github.com/ShadowWhisperer/BlockLists\n  Licence: Unlicense, https://github.com/ShadowWhisperer/BlockLists/blob/master/LICENSE" },
    Source { mark: POLISH_REGISTER, licence: Licence::Free, text: "Register of domains used to offer gambling against the law, Ministry of Finance of Poland, https://hazard.mf.gov.pl/\n  Licence: none stated. Reuse of public sector information is free and without conditions unless the office sets some (Polish act of 11 August 2021 on open data, articles 5, 14 and 17)" },
    Source { mark: "Curlie.org", licence: Licence::By3, text: "Curlie, https://curlie.org\n  Licence: CC BY 3.0, https://creativecommons.org/licenses/by/3.0/, https://curlie.org/docs/en/license.html\n  With content from Curlie.org - the largest human-edited directory of the web. Contribute by submitting a website or becoming an editor." },
    Source { mark: "Gambling Commission", licence: Licence::Free, text: "Public register of gambling businesses, Gambling Commission (Great Britain), https://www.gamblingcommission.gov.uk/public-register/businesses/download\n  Licence: Open Government Licence v3.0, https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/\n  Contains public sector information licensed under the Open Government Licence v3.0." },
    Source { mark: "data.ny.gov", licence: Licence::Free, text: "Current OCM Licenses, New York State Office of Cannabis Management, https://data.ny.gov/d/jskf-tt3q\n  Licence: OPEN-NY Terms of Use, https://data.ny.gov/dataset/OPEN-NY-Terms-Of-Use/77gx-ii52" },
    Source { mark: "opendata.sukl.cz", licence: Licence::Free, text: "Sites that sell medicines illegally, State Institute for Drug Control of the Czech Republic (SUKL), https://opendata.sukl.cz\n  Licence: SUKL's terms for open data, https://opendata.sukl.cz/podminky-uziti-otevrenych-dat\n  Source of the data: SUKL. SUKL does not support or approve this use." },
    Source { mark: "", licence: Licence::Free, text: "ShalomKarr Filter, https://github.com/Shalom-Karr/ContentFilter-v2\n  Licence: MIT, see LICENSE there" },
];

/// Every address needs its source in `SOURCES`. How well the lists match is in PROOF.md.
fn public_blocklist_urls(category: FilterCategory) -> Vec<&'static str> {
    match category {
        Adult => vec![
            "https://nsfw.oisd.nl/domainswild",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
        ],
        Gambling => vec![
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.medium-onlydomains.txt",
            POLISH_REGISTER,
        ],
        Malware => vec![
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
        ],
        SocialMedia => vec![
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/social-onlydomains.txt",
            "https://raw.githubusercontent.com/cbuijs/ut1/master/social_networks/domains",
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-social-media-!cn.list",
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-social-media-cn.list",
        ],
        Drugs => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/drogue/domains"],
        RemoteControl => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/remote-control/domains"],
        Piracy => vec!["https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/anti.piracy-onlydomains.txt"],
        Videos => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/audio-video/domains"],
        Music => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/radio/domains"],
        Comics => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/manga/domains"],
        Gossip => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/celebrity/domains"],
        Sports => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/sports/domains"],
        Forums => vec![
            "https://raw.githubusercontent.com/cbuijs/ut1/master/forums/domains",
            "https://raw.githubusercontent.com/cbuijs/ut1/master/blog/domains",
        ],
        Webmail => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/webmail/domains"],
        FileSharing => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/filehosting/domains"],
        Crypto => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/bitcoin/domains"],
        Money => vec![
            "https://raw.githubusercontent.com/cbuijs/ut1/master/bank/domains",
            "https://raw.githubusercontent.com/cbuijs/ut1/master/financial/domains",
        ],
        Jobs => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/jobsearch/domains"],
        Shopping => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/shopping/domains"],
        News => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/press/domains"],
        ShortLinks => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/shortener/domains"],
        Ads => vec!["https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"],
        Gaming => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/games/domains"],
        Violence => vec![
            "https://raw.githubusercontent.com/cbuijs/ut1/master/agressif/domains",
            "https://raw.githubusercontent.com/cbuijs/ut1/master/dangerous_material/domains",
            "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Shock",
        ],
        Proxy => vec![
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt",
        ],
        Dating => vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/dating/domains"],
        Chat => vec![
            "https://raw.githubusercontent.com/cbuijs/ut1/master/chat/domains",
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-communication.list",
        ],
        Ai => vec![
            "https://raw.githubusercontent.com/cbuijs/ut1/master/ai/domains",
            "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/AI",
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.list",
        ],
        // Only our own list in blocklists/, or no list at all.
        _ => vec![],
    }
}

/// Well-known sites the public list of a category has although they are something else, such as Cocaine Anonymous
/// under drugs. Found by hand among the most visited 30,000 sites of the Tranco list, and in the short lists.
fn misfiled(category: FilterCategory) -> HashSet<&'static str> {
    let sites = match category {
        // Music is a choice of its own.
        Videos => include_str!("../../blocklists/music.txt"),
        Adult => "character.ai sslip.io meituan.net suruga-ya.jp czbooks.net nicovideo.jp vkvideo.ru flixcdn.com webtoons.com \
            jalbum.net period-calendar.com gamersky.com miguvideo.com 1000kitap.com en-academic.com anime1.me wallhere.com xiaoyuzhoufm.com \
            westca.com 56.com scan-manga.com mangakatana.com linovelib.com",
        Gambling => "mundodeportivo.com tribuna.com thenationonlineng.net flashscore.fr flashscore.com.br \
            365scores.com techopedia.com cryptonews.com bitcoinist.com webull.com roboforex.com hardrock.com",
        Drugs => "ca.org asam.org arf.org addictiontoday.co.uk alcoholconcern.org.uk alcoholinformation.org \
            biopark.org ceida.net.au cesar.umd.edu changes.org chemexper.be chemfinder.cambridgesoft.com chemweb.calpoly.edu \
            crew2000.co.uk doitnow.org drogart.org drugfreeworkplace.com drugpolicyalliance.org drugs.gov.uk drugsinfoteam.nl \
            emcdda.eu.int errdocs.excite.com ewdts.org famm.org freevibe.com harmreduction.org heroinhelper.com island.org \
            longs.com methadone.org mosquitonet.com ncjrs.org oflc.gov.au panicdisorder.miningco.com parkinson.org \
            prohibition.history.ohio-state.edu psychiatry.co.uk realbeer.com recovery.alano.org release.org.uk \
            stopthedrugwar.org streetdrugs.org teenchallenge.net univlyon2.fr urban75.com",
        Violence => "splcenter.org nizkor.org jihadology.net normanfinkelstein.com buchanan.org \
            newgrounds.com jungefreiheit.de medievaltorturemuseum.com freimaurer.org fa.federation-anarchiste.org mankind.org pathcom.com milgear.fi \
            modelguns-worldwide.com",
        Proxy => "pandasecurity.com iij.jp nicehash.com",
        Dating => "eventbrite.com list-manage.com meetup.com mashable.com timeout.com afribaba.com eskimi.com \
            theknot.com commondreams.org sheknows.com brides.com draugas.lt boomplay.com yummyanime.tv odnoklassniki.ru",
        SocialMedia => "mail.ru sina.com.cn sina.cn gravatar.com telegram.org discord.com discord.gg \
            discord.media discordapp.com discordapp.net line.me line-apps.com line-scdn.net lin.ee soundcloud.com last.fm \
            crunchyroll.com researchgate.net academia.edu tripadvisor.com yelp.com allrecipes.com foursquare.com \
            filmaffinity.com goodreads.com librarything.com slashdot.org yammer.com buymeacoffee.com gusto.com box.net hr.com \
            prosper.com greatschools.net curriki.org busuu.com italki.com patientslikeme.com dailystrength.org threadless.com \
            chowhound.com geni.com myheritage.com epinions.com",
        Chat => "slack.com slack-core.com slack-edge.com slack-files.com slack-imgs.com slack-msgs.com \
            slack-redir.net slackb.com slackcertified.com slackdemo.com slackhq.com teams.microsoft.com teams.cdn.live.net \
            teams.cdn.office.net teams.events.data.microsoft.com teams-msedge.net msedge.net msecnd.net lync.com lync.cn \
            skypeforbusiness.com api.msn.com assets.msn.com filter.msn.com ntp.msn.com ninemsn.com intercom.com intercom.io \
            intercomassets.com intercomcdn.com livechat.com livechatinc.com livechatinc.net liveperson.com crisp.chat \
            jivochat.com proton.me protonmail.ch protonmail.com protonstatus.com protontech.ch protonvpn.ch protonvpn.com \
            protonweb.com mail.com ui-portal.de uicdn.com uimserv.net temp-mail.org vk.com userapi.com orkut.com adsgram.ai \
            contest.com ton.org toncenter.com lena-llm-test.s3.us-east-1.amazonaws.com",
        Gaming => "gravatar.com nvidia.com pbskids.org nationalgeographic.com starlink.com emojipedia.org nokia.com nhl.com home.blog \
            amplify.com",
        Ai => "browser-intake-datadoghq.com datadoghq.com sentry.io envato.com envato-static.com \
            envatousercontent.com themeforest.net zapier.com appwrite.io liveperson.net lpsnmedia.net",
        Music => "programme-tv.net programme.tv rtve.es rtl.de rtl.fr rtbf.be francetvinfo.fr cwtv.com wgntv.com wbaltv.com \
            woodtv.com ketv.com cesoirtv.com",
        Forums => "facebook.com facebook.net twitter.com gravatar.com badoo.com mlb.com vox.com imo.im",
        Webmail => "imo.im office365.com orkut.com",
        FileSharing => "behance.net imgur.com freepik.com istockphoto.com alamy.com sandisk.com snap.com slack-files.com \
            filesusr.com 1und1.de 123-reg.co.uk",
        Gossip => "macrumors.com appleinsider.com nikonrumors.com canonrumors.com mlbtraderumors.com myheritage.com \
            stripes.com freepeople.com healthypeople.gov scotlandspeople.gov.uk english.gov.cn",
        Comics => "angelfire.com kulichki.com galeon.com filestube.com",
        Money => "stripe.com trustarc.com truste.com lowes.com macys.com tesco.com walmart.ca mcdonalds.com delta.com \
            jal.co.jp purdue.edu energystar.gov laposte.fr poste.it",
        Jobs => "bet365.com betfair.com betway.com football.com christianpost.com graph.org clickbank.net erodate.pl",
        Shopping => "booking.com trustpilot.com klarna.com",
        RemoteControl => "webex.com goto.com gotomeeting.com copilot.com azure-devices.net jumpcloud.com",
        ShortLinks => "t.co lnkd.in forms.gle app.link page.link wp.me we.tl flic.kr digg.com hover.com eepurl.com",
        _ => "",
    };
    sites.lines().filter(|line| !line.starts_with('#')).flat_map(str::split_whitespace).collect()
}


/// Everything from these addresses. One that fails stops the build.
async fn download(client: &reqwest::Client, urls: &[&str]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut sites = Vec::new();
    for url in urls {
        let text = client.get(*url).send().await?.error_for_status()?.text().await?;
        sites.extend(if *url == POLISH_REGISTER { sites_in_register(&text) } else { parse_domains(text.as_bytes())? });
    }
    // A name without a dot is a whole ending such as `com`.
    sites.retain(|site| site.contains('.'));
    Ok(sites)
}

fn sites_in_register(xml: &str) -> Vec<String> {
    let names = xml.split("<AdresDomeny>").skip(1).filter_map(|rest| Some(rest.split_once('<')?.0.trim()));
    names.map(|name| normalize_domain(name.strip_prefix("www.").unwrap_or(name))).collect()
}

/// The sources of a file, from the addresses it was read from and the comments in our own list.
fn sources(urls: &[&str], ours: &str) -> Result<Vec<&'static Source>, String> {
    let own = SOURCES.iter().filter(|source| source.mark.is_empty() && ours.lines().next().is_some_and(|line| !line.starts_with('#')));
    let comments = ours.lines().filter(|line| line.starts_with('#'));
    let mut found: Vec<_> = own.collect();
    for text in urls.iter().copied().chain(comments) {
        let source = SOURCES.iter().find(|source| !source.mark.is_empty() && text.contains(source.mark));
        found.push(source.ok_or(format!("No licence is known for: {text}"))?);
    }
    let mut seen = HashSet::new();
    found.retain(|source| seen.insert(source.mark));
    Ok(found)
}

/// The licence of a file made from these sources, or why they may not be in one file.
fn licence(sources: &[&Source]) -> Result<&'static str, &'static str> {
    let has = |licence| sources.iter().any(|source| source.licence == licence);
    match (has(Licence::Gpl), has(Licence::BySa), has(Licence::By3)) {
        (true, _, true) => Err("CC BY 3.0 data may not be mixed with GPL-3.0 data"),
        (true, _, false) => Ok("GPL-3.0"),
        (false, true, _) => Ok("CC BY-SA 4.0"),
        (false, false, true) => Ok("CC BY 3.0"),
        (false, false, false) => Ok("MIT"),
    }
}

/// Goes with every release of the lists.
fn licences(files: &BTreeMap<String, Vec<&'static Source>>) -> Result<String, String> {
    let mut text = "The category lists of ShalomKarr Filter are separate from the program, which is under the MIT licence.\n\
        Each list is under the licence named here. The text of GPL-3.0 is in GPL-3.0.txt, that of the others behind the links.\n\
        The lists were put together from the sources named with them, wrong names were taken out, and nothing is promised about them.\n\nLISTS\n\n".to_string();
    let number = |source: &Source| SOURCES.iter().position(|s| s.mark == source.mark).unwrap() + 1;
    for (name, sources) in files {
        let from: Vec<_> = sources.iter().map(|source| format!("[{}]", number(source))).collect();
        text += &format!("{name}: {}. Sources: {}\n", licence(sources).map_err(|e| format!("{name}: {e}"))?, from.join(" "));
    }
    text += "\nSOURCES\n";
    for source in &SOURCES {
        text += &format!("\n[{}] {}\n", number(source), source.text);
    }
    Ok(text)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let folder = std::env::args().nth(1).ok_or("usage: build_lists <new folder>")?;
    let folder = Path::new(&folder);
    std::fs::create_dir(folder)?;
    let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../blocklists");
    let categories = [
        Adult, Gambling, Malware, SocialMedia, Videos, Music, Gaming, Drugs, Violence, Proxy, Dating, Chat, Weapons, AlcoholTobacco,
        RemoteControl, Piracy, Ai, Comics, Astrology, Gossip, Sports, Forums, Webmail, FileSharing, Crypto, Money, Jobs, Travel, Food,
        Shopping, News, Health, Education, Religion, ShortLinks, Ads,
    ];
    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(120)).build()?;
    let mut made_from = BTreeMap::new();
    for (name, category) in categories.iter().map(|c| (category_filename(*c), Some(*c))).chain([(BANKS, None)]) {
        let own = if category.is_some() { std::fs::read_to_string(ours.join(name)).unwrap_or_default() } else { String::new() };
        let urls = category.map_or(vec!["https://raw.githubusercontent.com/cbuijs/ut1/master/bank/domains"], public_blocklist_urls);
        made_from.insert(name.to_string(), sources(&urls, &own)?);

        let wrong = category.map(misfiled).unwrap_or_default();
        let is_wrong = |site: &str| site.match_indices('.').map(|(dot, _)| &site[dot + 1..]).chain([site]).any(|name| wrong.contains(name));
        let mut sites: BTreeSet<String> = download(&client, &urls).await?.into_iter().filter(|site| !is_wrong(site)).collect();
        sites.extend(parse_domains(own.as_bytes())?);
        let list = folder.join(name);
        std::fs::write(&list, sites.iter().map(|site| format!("{site}\n")).collect::<String>())?;

        let count = sites.len();
        println!("{name}: {count} sites");
        let fewest = match category {
            // Our own lists cannot fail to download.
            Some(_) if urls.is_empty() => 1,
            Some(RemoteControl) => 100,
            // These have several sources, and one that was emptied leaves them below this.
            Some(Adult) => 550_000,
            Some(Gambling) => 140_000,
            Some(Malware) => 200_000,
            Some(SocialMedia) => 8_000,
            _ => FEWEST,
        };
        if count < fewest {
            return Err(format!("{name} is too short, do not publish these lists").into());
        }
        let wrong = category.map_or(Ok(Vec::new()), |c| wrongly_blocked(c, &list))?;
        if !wrong.is_empty() {
            return Err(format!("{name} blocks {}, do not publish these lists", wrong.join(", ")).into());
        }
    }
    // Older PCs know Videos and Music as one kind.
    let both: BTreeSet<String> = [Videos, Music].iter().flat_map(|c| std::fs::read_to_string(folder.join(category_filename(*c))))
        .flat_map(|list| list.lines().map(String::from).collect::<Vec<_>>()).collect();
    std::fs::write(folder.join("streaming.txt"), both.iter().map(|site| format!("{site}\n")).collect::<String>())?;
    let mut streaming = made_from["videos.txt"].clone();
    streaming.extend(made_from["music.txt"].iter().filter(|source| !made_from["videos.txt"].iter().any(|s| s.mark == source.mark)));
    made_from.insert("streaming.txt".into(), streaming);

    // The kinds that are on by default may not block any everyday site at all.
    let everyday = include_str!("../../tests/lists/allow.txt").lines().filter(|line| !line.starts_with('#')).flat_map(str::split_whitespace);
    let lists = BlocklistManager::new();
    lists.load_directory(folder, &FilterConfig::safe_defaults().categories);
    let wrong: Vec<_> = everyday.filter_map(|site| Some(format!("{site} ({:?})", lists.is_blocked(site)?))).collect();
    if !wrong.is_empty() {
        return Err(format!("Blocked by mistake: {}. Do not publish these lists", wrong.join(", ")).into());
    }
    // Capital letters keep these two out of the signed set, so no PC takes them for a list.
    std::fs::write(folder.join("LISTS-LICENSES.txt"), licences(&made_from)?)?;
    std::fs::write(folder.join("GPL-3.0.txt"), include_str!("../../release/GPL-3.0.txt"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_polish_register_is_read() {
        let xml = "<Rejestr><PozycjaRejestru Lp=\"2\"><AdresDomeny>www.Bet.example</AdresDomeny><DataWpisu>2026-12-22T15:29:47</DataWpisu>\
            </PozycjaRejestru><PozycjaRejestru Lp=\"1\">\n<AdresDomeny> slots.example </AdresDomeny></PozycjaRejestru></Rejestr>";
        assert_eq!(sites_in_register(xml), ["bet.example", "slots.example"]);
    }

    #[test]
    fn a_music_site_on_the_public_video_list_stays_out_of_videos() {
        assert!(misfiled(Videos).contains("spotify.com") && !misfiled(Videos).contains("youtube.com"));
        assert!(misfiled(Videos).iter().all(|site| site.contains('.')), "no words of a comment");
    }

    #[test]
    fn sources_that_may_not_be_mixed_stop_the_build() {
        let hagezi = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/social-onlydomains.txt";
        let ut1 = "https://raw.githubusercontent.com/cbuijs/ut1/master/chat/domains";
        let curlie = "# With content from Curlie.org\nsite.example\n";
        let of = |urls: &[&str], ours| licence(&sources(urls, ours).unwrap());
        assert_eq!(of(&[hagezi, ut1], "site.example\n"), Ok("GPL-3.0"));
        assert_eq!(of(&[ut1], curlie), Ok("CC BY-SA 4.0"));
        assert_eq!(of(&[], curlie), Ok("CC BY 3.0"));
        assert!(of(&[hagezi], curlie).is_err());
        assert!(sources(&["https://lists.example/new.txt"], "").is_err() && sources(&[], "# From a new place\nsite.example").is_err());
    }

    /// Without the network: every address and every comment has its licence, and they go together.
    #[test]
    fn every_list_names_its_sources() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../blocklists");
        let mut files = BTreeMap::new();
        for category in [Adult, Gambling, Malware, SocialMedia, Videos, Music, Gaming, Drugs, Violence, Proxy, Dating, Chat, Ai, Health, Shopping] {
            let ours = std::fs::read_to_string(folder.join(category_filename(category))).unwrap_or_default();
            files.insert(category_filename(category).to_string(), sources(&public_blocklist_urls(category), &ours).unwrap());
        }
        let text = licences(&files).unwrap();
        for line in ["gambling.txt: GPL-3.0. Sources: ", "drugs.txt: CC BY-SA 4.0. Sources: ", "health.txt: CC BY 3.0. Sources: ", "With content from Curlie.org - the largest",
            "Contains public sector information licensed under the Open Government Licence v3.0.", "Source of the data: SUKL"] {
            assert!(text.contains(line), "{line}");
        }
    }
}
