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
pub use blocklist::BlockedDomainCache;
pub use matcher::normalize_domain;

fn load_blocklists(config: &FilterConfig, blocklist: &BlocklistManager) {
    blocklist.clear();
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

    let lists_dir = std::path::Path::new(r"C:\ProgramData\ContentFilter\blocklists");
    if lists_dir.exists() {
        blocklist.load_directory(lists_dir, &config.categories);
    }

    info!(
        domains = blocklist.domain_count(),
        whitelist = config.whitelisted_domains.len(),
        blacklist = config.blacklisted_domains.len(),
        whitelist_only = config.whitelist_only,
        "Blocklists loaded"
    );
}

pub async fn run(config: Arc<FilterConfig>, pause: Arc<PauseManager>, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("DNS filter starting (upstream: {})", config.dns_upstream);

    netcfg::redirect_all_adapters();

    let blocklist = Arc::new(BlocklistManager::new());
    load_blocklists(&config, &blocklist);

    let lists_dir = std::path::Path::new(r"C:\ProgramData\ContentFilter\blocklists");
    blocklist::download_public_blocklists(lists_dir, &config.categories).await;
    if lists_dir.exists() {
        blocklist.load_directory(lists_dir, &config.categories);
    }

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

pub async fn run_with_reload(
    mut config_rx: watch::Receiver<Arc<FilterConfig>>,
    pause: Arc<PauseManager>,
    blocked_cache: Arc<BlockedDomainCache>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let config = config_rx.borrow().clone();
    info!("DNS filter starting with hot-reload (upstream: {})", config.dns_upstream);

    netcfg::redirect_all_adapters();

    let blocklist = Arc::new(BlocklistManager::new());

    let lists_dir = std::path::Path::new(r"C:\ProgramData\ContentFilter\blocklists");
    blocklist::download_public_blocklists(lists_dir, &config.categories).await;
    load_blocklists(&config, &blocklist);

    let bind_addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let server = DnsServer::with_cache(
        bind_addr,
        &config.dns_upstream,
        blocklist.clone(),
        blocked_cache,
        pause,
        shutdown_rx.clone(),
    );

    let server_handle = tokio::spawn(async move {
        if let Err(e) = server.run().await {
            error!(error = %e, "DNS server failed");
        }
    });

    // Watch for config changes and reload blocklists
    let reload_handle = {
        let bl = blocklist.clone();
        let mut srx = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    result = config_rx.changed() => {
                        if result.is_err() {
                            break;
                        }
                        let new_config = config_rx.borrow().clone();
                        info!("Config change detected, reloading blocklists");
                        load_blocklists(&new_config, &bl);
                    }
                    _ = srx.changed() => {
                        break;
                    }
                }
            }
        })
    };

    tokio::select! {
        _ = server_handle => {}
        _ = reload_handle => {}
    }

    info!("DNS filter stopping, restoring network DNS");
    netcfg::restore_all_adapters();
}
