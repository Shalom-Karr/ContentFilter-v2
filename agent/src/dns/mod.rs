pub mod server;
pub mod blocklist;
pub mod matcher;
pub mod netcfg;

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::watch;
use tracing::{error, info};

use crate::config::FilterConfig;
use crate::pause::PauseManager;
use blocklist::BlocklistManager;
use server::DnsServer;

pub use blocklist::BlocklistManager as Manager;
pub use matcher::normalize_domain;

pub async fn run(config: Arc<FilterConfig>, pause: Arc<PauseManager>, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("DNS filter starting (upstream: {})", config.dns_upstream);

    netcfg::redirect_all_adapters();

    let blocklist = Arc::new(BlocklistManager::new());

    for domain in &config.whitelisted_domains {
        blocklist.add_whitelist(domain);
    }
    for domain in &config.blacklisted_domains {
        blocklist.add_blacklist(domain);
    }

    let lists_dir = std::path::Path::new(r"C:\ProgramData\ContentFilter\blocklists");

    blocklist::download_public_blocklists(lists_dir, &config.categories).await;

    if lists_dir.exists() {
        blocklist.load_directory(lists_dir, &config.categories);
    }

    info!(
        domains = blocklist.domain_count(),
        whitelist = config.whitelisted_domains.len(),
        blacklist = config.blacklisted_domains.len(),
        "Blocklists loaded"
    );

    let bind_addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let server = DnsServer::new(
        bind_addr,
        &config.dns_upstream,
        blocklist,
        pause,
        shutdown_rx.clone(),
    );

    if let Err(e) = server.run().await {
        error!(error = %e, "DNS server failed");
    }

    info!("DNS filter stopping, restoring network DNS");
    netcfg::restore_all_adapters();
}
