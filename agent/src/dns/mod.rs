pub mod server;
pub mod blocklist;
pub mod matcher;
pub mod netcfg;
mod port;
pub mod safesearch;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{watch, Notify};
use tracing::{error, info};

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
const SERVER_RETRY_DELAY: Duration = Duration::from_secs(5);
const LIST_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);

fn build_blocklist(shared: &SharedConfig, config: &FilterConfig) -> BlocklistManager {
    let blocklist = BlocklistManager::new();
    blocklist.set_mode(config.mode());
    blocklist.set_watch_only(config.watch_only);
    blocklist.set_closed(config.full_block);
    blocklist.set_safe_search(config.safe_search);
    blocklist.set_hours(config.hours_at(chrono::Utc::now()));

    // Always whitelist the API endpoint so config sync works
    if !config.api_endpoint.is_empty() {
        if let Some(host) = config.api_endpoint.strip_prefix("https://").or_else(|| config.api_endpoint.strip_prefix("http://")) {
            let host = host.split('/').next().unwrap_or(host);
            blocklist.add_whitelist(host);
            blocklist.set_server(host);
        }
    }

    for domain in &config.whitelisted_domains {
        blocklist.add_whitelist(domain);
    }
    for domain in &config.blacklisted_domains {
        blocklist.add_blacklist(domain);
    }

    let mut complete = blocklist.load_directory(Path::new(LISTS_DIR), &config.categories);
    if config.mode() == Mode::Kinds {
        complete &= blocklist.allow_kinds(Path::new(LISTS_DIR), &config.allowed_categories);
    }
    shared.set_problem(Problem::Lists, !complete);
    let unreadable = |category| blocklist::is_unreadable(&Path::new(LISTS_DIR).join(blocklist::category_filename(category)));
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
    let blocklist = Arc::new(build_blocklist(&shared, &config));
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
        // Safe answers are recorded under the safe name, so this drops the normal search addresses.
        gate::recheck(|domain| blocklist.is_blocked(domain).is_some() || blocklist.safe_host(domain).is_some());
    }
    netcfg::flush_cache();
}

async fn follow_pause(pause: &PauseManager, blocklist: &BlocklistManager) {
    let mut changed = pause.subscribe();
    while changed.changed().await.is_ok() {
        forget_old_answers(pause, blocklist).await;
    }
}

async fn follow_schedules(shared: &SharedConfig, blocklist: &BlocklistManager, pause: &PauseManager) {
    loop {
        tokio::time::sleep(SCHEDULE_CHECK_INTERVAL).await;
        let hours = shared.current().hours_at(chrono::Utc::now());
        if blocklist.set_hours(hours) {
            info!(?hours, "Set hours changed");
            forget_old_answers(pause, blocklist).await;
        }
    }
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

/// Our signed lists, or the public ones until the first signed set is published.
async fn refresh_lists(config: &FilterConfig, now: bool) -> bool {
    let dir = Path::new(LISTS_DIR);
    let categories = config.listed_categories();
    let names: Vec<&str> = categories.iter().map(|c| blocklist::category_filename(*c)).collect();
    match lists::refresh(dir, &names, now).await {
        Some(changed) => changed,
        None => blocklist::download_public_blocklists(dir, &categories).await,
    }
}

async fn keep_policy_current(shared: &SharedConfig, blocklist: &BlocklistManager, pause: &PauseManager) {
    let mut config_rx = shared.subscribe();
    let mut last_request = config_rx.borrow().update_requested.clone();
    loop {
        let config = config_rx.borrow_and_update().clone();
        let asked = config.update_requested != last_request;
        let watched = blocklist.is_watching();
        blocklist.replace_with(build_blocklist(shared, &config));
        if watched && !config.watch_only {
            gate::forget_all();
        }
        forget_old_answers(pause, blocklist).await;
        shared.mark_applied(&config.revision);

        tokio::select! {
            changed = refresh_lists(&config, asked) => {
                last_request = config.update_requested.clone();
                if changed {
                    blocklist.replace_with(build_blocklist(shared, &config));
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

    #[tokio::test(flavor = "multi_thread")]
    async fn a_program_that_took_our_port_loses_it() {
        // Alone on the address, and on every address of this PC in a way that shuts others out.
        for (ip, exclusive) in [("Loopback", false), ("Any", true)] {
            // Free for TCP, which the server needs too, and for UDP: another program or Windows itself can have either.
            let free = (0..100).find_map(|_| {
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
