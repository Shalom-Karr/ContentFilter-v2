pub mod server;
pub mod blocklist;
pub mod matcher;
pub mod netcfg;
pub(crate) mod port;
pub mod safesearch;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{watch, Notify};
use tracing::{error, info, warn};

use crate::config::{FilterConfig, Mode};
use crate::lists;
use crate::pause::PauseManager;
use crate::registry::changes::{LOOK_ANYWAY, SETTLE};
use crate::shared_config::{Problem, SharedConfig};
use crate::wfp::gate;
use blocklist::BlocklistManager;
use server::DnsServer;

pub use blocklist::BlocklistManager as Manager;
pub use blocklist::BlockedDomainCache;
pub use matcher::normalize_domain;
pub use server::download_client;

const LISTS_DIR: &str = r"C:\ProgramData\ContentFilter\blocklists";
static ADAPTERS_CHANGED: Notify = Notify::const_new();
const SCHEDULE_CHECK_INTERVAL: Duration = Duration::from_secs(10);
/// While a site is open for a time. A PC whose clock is set back while it is off goes on from the time kept last.
const KEEP_TIME_INTERVAL: Duration = Duration::from_secs(60);
const SERVER_RETRY_DELAY: Duration = Duration::from_secs(5);
const LIST_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// The host of our own server.
fn our_server(config: &FilterConfig) -> Option<&str> {
    let address = config.api_endpoint.strip_prefix("https://").or_else(|| config.api_endpoint.strip_prefix("http://"))?;
    address.split('/').next()
}

/// The sites that open now because the manager said so, and our own server, so that the settings still arrive.
fn opened_sites(shared: &SharedConfig, config: &FilterConfig) -> HashSet<String> {
    let sites = config.open_sites(shared.now());
    our_server(config).into_iter().chain(sites.into_iter().map(String::as_str)).map(normalize_domain).collect()
}

fn build_blocklist(shared: &SharedConfig, config: &FilterConfig, lists_dir: &Path) -> BlocklistManager {
    let blocklist = BlocklistManager::new();
    blocklist.set_mode(config.mode());
    blocklist.set_watch_only(config.watch_only);
    blocklist.set_closed(config.full_block);
    blocklist.set_safe_search(config.safe_search);
    blocklist.set_hours(config.hours_at(chrono::Utc::now()));

    if let Some(host) = our_server(config) {
        blocklist.set_server(host);
    }
    blocklist.set_opened(opened_sites(shared, config));
    for domain in &config.blacklisted_domains {
        blocklist.add_blacklist(domain);
    }

    let mut complete = blocklist.load_directory(lists_dir, &config.categories);
    if config.mode() == Mode::Kinds {
        complete &= blocklist.allow_kinds(lists_dir, &config.allowed_categories);
    }
    shared.set_problem(Problem::Lists, !complete || !lists::received(lists_dir));
    let unreadable = |category| blocklist::is_unreadable(&lists_dir.join(blocklist::category_filename(category)));
    shared.set_problem(Problem::ListsUnreadable, !complete && config.listed_categories().into_iter().any(unreadable));
    blocklist.block_encrypted_dns();

    info!(
        domains = blocklist.domain_count(),
        whitelist = config.whitelisted_domains.len(),
        blacklist = config.blacklisted_domains.len(),
        mode = ?config.mode(),
        "Blocklists loaded"
    );
    blocklist
}

pub async fn run(
    shared: Arc<SharedConfig>,
    pause: Arc<PauseManager>,
    blocked_cache: Arc<BlockedDomainCache>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let config = shared.current();
    info!("DNS filter starting (upstream: {})", config.dns_upstream);

    // Lists cached on disk are enough to start; waiting for downloads would leave the PC without DNS.
    let blocklist = Arc::new(build_blocklist(&shared, &config, Path::new(LISTS_DIR)));
    shared.set_lists(blocklist.clone());
    let server = |addr: &str| {
        let addr: SocketAddr = addr.parse().unwrap();
        let taken_back = |program: &str| {
            // What the other program answered must not stay.
            netcfg::flush_cache();
            if let Some(logger) = crate::logging::logger() {
                logger.log_bypass_attempt("dns_port_taken", program, true);
            }
        };
        let (lists, cache, pause) = (blocklist.clone(), blocked_cache.clone(), pause.clone());
        serve(DnsServer::with_cache(addr, &config.dns_upstream, lists, cache, pause, shutdown_rx.clone()), addr, taken_back)
    };
    let (server, server_v6) = (server("127.0.0.1:53"), server("[::1]:53"));

    tokio::select! {
        _ = server => {}
        _ = server_v6 => {}
        _ = keep_adapters_redirected() => {}
        _ = follow_pause(&pause, &blocklist) => {}
        _ = keep_policy_current(&shared, &blocklist, &pause) => {}
        _ = follow_schedules(&shared, &blocklist, &pause) => {}
        _ = shutdown_rx.changed() => {}
    }

    // Adapters keep pointing here, so Safe Mode or a stopped service means no internet rather than
    // an unfiltered one. Only uninstall restores them.
    info!("DNS filter stopped");
}

async fn serve(server: DnsServer, address: SocketAddr, taken_back: impl Fn(&str)) {
    loop {
        if let Err(e) = server.run().await {
            error!(error = %e, "DNS server failed, retrying");
            let ended = port::take_back(address);
            ended.iter().for_each(|program| taken_back(program));
            // At once, before another program takes the port.
            if !ended.is_empty() {
                continue;
            }
        }
        tokio::time::sleep(SERVER_RETRY_DELAY).await;
    }
}

/// Drops what Windows and the firewall remember from before a policy or pause change.
async fn forget_old_answers(pause: &PauseManager, blocklist: &BlocklistManager) {
    if !pause.is_paused().await && !blocklist.is_watching() {
        gate::recheck(|opened| blocklist.closes(opened));
    }
    netcfg::flush_cache();
}

async fn follow_pause(pause: &PauseManager, blocklist: &BlocklistManager) {
    let mut changed = pause.subscribe();
    while changed.changed().await.is_ok() {
        forget_old_answers(pause, blocklist).await;
    }
}

/// Set hours that begin or end, and sites whose time is over. Needs no internet.
async fn follow_schedules(shared: &SharedConfig, blocklist: &BlocklistManager, pause: &PauseManager) {
    let mut kept: Option<Instant> = None;
    loop {
        tokio::time::sleep(SCHEDULE_CHECK_INTERVAL).await;
        if !shared.current().site_ends.is_empty() && kept.is_none_or(|kept| kept.elapsed() >= KEEP_TIME_INTERVAL) {
            shared.keep_time();
            kept = Some(Instant::now());
        }
        if follow_time(shared, blocklist) {
            forget_old_answers(pause, blocklist).await;
        }
    }
}

/// Returns true if something opens or closes at this moment.
fn follow_time(shared: &SharedConfig, blocklist: &BlocklistManager) -> bool {
    let config = shared.current();
    let hours = config.hours_at(chrono::Utc::now());
    let hours_changed = blocklist.set_hours(hours);
    if hours_changed {
        info!(?hours, "Set hours changed");
    }
    let sites_changed = !config.site_ends.is_empty() && blocklist.set_opened(opened_sites(shared, &config));
    if sites_changed {
        info!("The time of a site is over");
    }
    hours_changed || sites_changed
}

/// The only code that sets DNS. Also covers networks joined later and settings changed by hand.
async fn keep_adapters_redirected() {
    let mut first = true;
    netcfg::follow_changes(&ADAPTERS_CHANGED);
    loop {
        let changes = netcfg::redirect_all_adapters();
        if !first {
            for change in changes {
                if let Some(logger) = crate::logging::logger() {
                    logger.log_bypass_attempt("dns_changed", &change, true);
                }
            }
        }
        first = false;
        tokio::select! {
            _ = ADAPTERS_CHANGED.notified() => tokio::time::sleep(SETTLE).await,
            _ = tokio::time::sleep(LOOK_ANYWAY) => {}
        }
    }
}

/// Returns whether there is something new to load. Without signed lists the PC keeps what it has and asks again.
async fn refresh_lists(config: &FilterConfig, now: bool) -> bool {
    let dir = Path::new(LISTS_DIR);
    let names: Vec<&str> = config.listed_categories().into_iter().map(blocklist::category_filename).collect();
    let had_none = !lists::received(dir);
    match lists::refresh(dir, &names, now).await {
        Some(changed) => changed || had_none,
        None => {
            warn!("No category lists yet, trying again in {} minutes", LIST_CHECK_INTERVAL.as_secs() / 60);
            false
        }
    }
}

async fn keep_policy_current(shared: &SharedConfig, blocklist: &BlocklistManager, pause: &PauseManager) {
    let mut config_rx = shared.subscribe();
    let mut last_request = config_rx.borrow().update_requested.clone();
    loop {
        let config = config_rx.borrow_and_update().clone();
        let asked = config.update_requested != last_request;
        let watched = blocklist.is_watching();
        blocklist.replace_with(build_blocklist(shared, &config, Path::new(LISTS_DIR)));
        if watched && !config.watch_only {
            gate::forget_all();
        }
        forget_old_answers(pause, blocklist).await;
        shared.mark_applied(&config.revision);

        tokio::select! {
            changed = refresh_lists(&config, asked) => {
                last_request = config.update_requested.clone();
                if changed {
                    blocklist.replace_with(build_blocklist(shared, &config, Path::new(LISTS_DIR)));
                    forget_old_answers(pause, blocklist).await;
                }
            }
            _ = config_rx.changed() => continue,
        }

        tokio::select! {
            _ = config_rx.changed() => {}
            _ = tokio::time::sleep(LIST_CHECK_INTERVAL) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FilterCategory::Proxy;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    #[test]
    fn a_pc_without_signed_lists_keeps_the_starter_list_and_says_so() {
        let dir = std::env::temp_dir().join(format!("filter-starter-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("gambling.txt"), "bet.example").unwrap();
        let config = FilterConfig { categories: vec![crate::config::FilterCategory::Gambling], ..FilterConfig::safe_defaults() };
        let shared = SharedConfig::new(config.clone());
        assert!(build_blocklist(&shared, &config, &dir).is_blocked("www.bet.example").is_some());
        assert!(shared.problems().contains(&Problem::Lists), "a starter list is not all of it");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What is not signed must not decide what a PC blocks, or whether pages of a bank are read.
    #[test]
    fn the_agent_takes_no_list_from_a_public_address() {
        for source in [include_str!("mod.rs"), include_str!("blocklist.rs"), include_str!("../lists.rs"), include_str!("../inspect/mod.rs")] {
            assert!(!source.contains(concat!("https://raw.", "githubusercontent.com")));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_program_that_took_our_port_loses_it() {
        // Alone on the address, and on every address of this PC in a way that shuts others out.
        for (ip, exclusive) in [("Loopback", false), ("Any", true)] {
            // Free for TCP, which the server needs too, and for UDP: another program can have either, and Windows keeps blocks of 100 for itself.
            let free = (0..1000).find_map(|_| {
                let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let port = tcp.local_addr().unwrap().port();
                std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok().then_some(port)
            }).unwrap();
            let script = format!(
                "$s=[Net.Sockets.Socket]::new('InterNetwork','Dgram','Udp'); $s.ExclusiveAddressUse=${exclusive}; \
                 $s.Bind([Net.IPEndPoint]::new([Net.IPAddress]::{ip},{free})); $s.LocalEndPoint.Port; Start-Sleep 60"
            );
            let mut other = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut port = String::new();
            BufReader::new(other.stdout.take().unwrap()).read_line(&mut port).unwrap();
            let address: SocketAddr = format!("127.0.0.1:{}", port.trim()).parse().unwrap();

            let (_stop, stopped) = watch::channel(false);
            let server = DnsServer::new(address, "127.0.0.1", Arc::new(BlocklistManager::new()), Arc::new(PauseManager::new()), stopped);
            let ended = Arc::new(Mutex::new(Vec::new()));
            let names = ended.clone();
            let serving = tokio::spawn(serve(server, address, move |name| names.lock().unwrap().push(name.to_lowercase())));
            // The other program has only the UDP port, so an answer over TCP is ours. It comes last.
            let answers = async {
                while tokio::net::TcpStream::connect(address).await.is_err() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            };
            // Where tests run as a service, as on a build server, no program counts as opened by a person.
            let by_a_person = crate::process::identity::is_opened_by_a_person(other.id());
            let wait = Duration::from_secs(if by_a_person { 15 } else { 1 });
            let answered = tokio::time::timeout(wait, answers).await.is_ok();
            serving.abort();
            let _ = other.kill();
            let _ = other.wait();
            let tcp = std::net::TcpListener::bind(address).err();
            assert_eq!(answered, by_a_person, "{ip}, ended {:?}, TCP of {address}: {tcp:?}", ended.lock().unwrap());
            assert_eq!(ended.lock().unwrap().len(), usize::from(by_a_person), "{ip}");
        }
    }

    #[test]
    fn a_site_opened_for_a_time_closes_by_itself_and_stays_closed_over_a_restart() {
        use chrono::Duration;
        let start = chrono::Utc::now();
        for mode in [Mode::Sites, Mode::All] {
            let config = FilterConfig {
                mode: Some(mode),
                whitelisted_domains: vec!["always.example".into(), "hour.example".into()],
                blacklisted_domains: vec!["hour.example".into()],
                site_ends: vec![crate::config::SiteEnd { site: "hour.example".into(), until: start + Duration::hours(1) }],
                ..FilterConfig::safe_defaults()
            };
            let shared = SharedConfig::new(config.clone());
            shared.set_time(start);
            let lists = build_blocklist(&shared, &config, Path::new(LISTS_DIR));
            let open = |lists: &BlocklistManager| ["always.example", "www.hour.example", "filter.shalomkarr.com"].map(|site| lists.is_blocked(site).is_none());
            assert_eq!(open(&lists), [true, true, true], "{mode:?}");
            shared.set_time(start + Duration::minutes(59));
            assert!(!follow_time(&shared, &lists), "{mode:?}: nothing changes before the end");
            assert_eq!(open(&lists), [true, true, true], "{mode:?}");

            shared.set_time(start + Duration::hours(1));
            assert!(follow_time(&shared, &lists), "{mode:?}: the caller then takes back the firewall permit");
            assert_eq!(open(&lists), [true, false, true], "{mode:?}: exactly at the end");
            assert!(!follow_time(&shared, &lists), "{mode:?}: only once");

            // From the settings on disk, without the server.
            let saved: FilterConfig = serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
            assert_eq!(open(&build_blocklist(&shared, &saved, Path::new(LISTS_DIR))), [true, false, true], "{mode:?}");
            // A PC whose clock was ahead learns the right time from the server.
            shared.set_time(start);
            assert!(follow_time(&shared, &lists) && open(&lists)[1], "{mode:?}");
        }
    }

    #[test]
    fn full_block_and_set_hours_win_over_a_site_opened_for_a_time() {
        let config = FilterConfig {
            whitelisted_domains: vec!["hour.example".into()],
            site_ends: vec![crate::config::SiteEnd { site: "hour.example".into(), until: chrono::Utc::now() + chrono::Duration::hours(1) }],
            ..FilterConfig::safe_defaults()
        };
        let lists = build_blocklist(&SharedConfig::new(config.clone()), &config, Path::new(LISTS_DIR));
        assert_eq!(lists.is_blocked("hour.example"), None);
        lists.set_hours(Some(crate::config::Opens::Nothing));
        assert_eq!(lists.is_blocked("hour.example"), Some(crate::config::FilterCategory::OffHours));
        lists.set_closed(true);
        assert_eq!(lists.is_blocked("hour.example"), Some(crate::config::FilterCategory::FullBlock));
    }

    #[test]
    fn page_mirrors_are_on_our_own_proxy_list() {
        let lists = BlocklistManager::new();
        let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../blocklists");
        assert!(lists.load_directory(&ours, &[Proxy]), "blocklists/proxy.txt is missing or empty");
        for mirror in ["bet-example.translate.goog", "web.archive.org"] {
            assert_eq!(lists.is_blocked(mirror), Some(Proxy), "{mirror}");
        }
        for site in ["translate.google.com", "archive.org", "www.archive.org"] {
            assert_eq!(lists.is_blocked(site), None, "{site}");
        }
    }
}
