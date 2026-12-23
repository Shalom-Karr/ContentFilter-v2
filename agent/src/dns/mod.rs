pub mod server;
pub mod blocklist;
pub mod matcher;
pub mod netcfg;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::{error, info};

use crate::config::FilterConfig;
use crate::pause::PauseManager;
use crate::shared_config::SharedConfig;
use blocklist::BlocklistManager;
use server::DnsServer;

pub use blocklist::BlocklistManager as Manager;
pub use blocklist::BlockedDomainCache;
pub use matcher::normalize_domain;

const LISTS_DIR: &str = r"C:\ProgramData\ContentFilter\blocklists";
const LIST_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);

fn build_blocklist(config: &FilterConfig) -> BlocklistManager {
    let blocklist = BlocklistManager::new();
    blocklist.set_whitelist_only(config.whitelist_only);

    // Always whitelist the API endpoint so config sync works
    if !config.api_endpoint.is_empty() {
        if let Some(host) = config.api_endpoint.strip_prefix("https://").or_else(|| config.api_endpoint.strip_prefix("http://")) {
            let host = host.split('/').next().unwrap_or(host);
            blocklist.add_whitelist(host);
        }
    }

    for domain in &config.whitelisted_domains {
        blocklist.add_whitelist(domain);
    }
    for domain in &config.blacklisted_domains {
        blocklist.add_blacklist(domain);
    }

    blocklist.load_directory(Path::new(LISTS_DIR), &config.categories);

    info!(
        domains = blocklist.domain_count(),
        whitelist = config.whitelisted_domains.len(),
        blacklist = config.blacklisted_domains.len(),
        whitelist_only = config.whitelist_only,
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
    let blocklist = Arc::new(build_blocklist(&config));
    netcfg::redirect_all_adapters();

    let bind_addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let server = DnsServer::with_cache(
        bind_addr,
        &config.dns_upstream,
        blocklist.clone(),
        blocked_cache,
        pause,
        shutdown_rx.clone(),
    );

    tokio::select! {
        result = server.run() => {
            if let Err(e) = result {
                error!(error = %e, "DNS server failed");
            }
        }
        _ = keep_policy_current(&shared, &blocklist) => {}
        _ = shutdown_rx.changed() => {}
    }

    info!("DNS filter stopping, restoring network DNS");
    netcfg::restore_all_adapters();
}

async fn keep_policy_current(shared: &SharedConfig, blocklist: &BlocklistManager) {
    let mut config_rx = shared.subscribe();
    loop {
        let config = config_rx.borrow_and_update().clone();
        blocklist.replace_with(build_blocklist(&config));
        shared.mark_applied(&config.revision);

        tokio::select! {
            changed = blocklist::download_public_blocklists(Path::new(LISTS_DIR), &config.categories) => {
                if changed {
                    blocklist.replace_with(build_blocklist(&config));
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
