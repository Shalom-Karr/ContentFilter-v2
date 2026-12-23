use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::{error, info, warn};
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;

use content_filter_agent::config::FilterConfig;
use content_filter_agent::dns::BlockedDomainCache;
use content_filter_agent::shared_config::SharedConfig;
use content_filter_agent::{blockpage, dns, heartbeat, logging, pause, process, registry, wfp};

const SERVICE_NAME: &str = "ContentFilterAgent";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

fn harden_service_acl() {
    // DACL: SYSTEM=full, Administrators=full, Authenticated Users=read+interrogate only
    // This prevents non-admin users from stopping the service via sc stop / net stop
    let sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)";
    let output = std::process::Command::new("sc")
        .args(["sdset", SERVICE_NAME, sddl])
        .output();
    match output {
        Ok(o) if o.status.success() => info!("Service ACL hardened"),
        Ok(o) => warn!("Failed to harden service ACL: {}", String::from_utf8_lossy(&o.stderr)),
        Err(e) => warn!("Failed to run sc sdset: {e}"),
    }
}

define_windows_service!(ffi_service_main, service_main);

fn main() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

fn service_main(args: Vec<OsString>) {
    if let Err(e) = run_service(args) {
        error!("Service failed: {e}");
    }
}

fn run_service(_args: Vec<OsString>) -> Result<(), Box<dyn std::error::Error>> {
    logging::init();
    info!("{SERVICE_NAME} starting");

    let mut config = match FilterConfig::load_or_create() {
        Ok(c) => {
            info!("Config loaded (device_id: {})", c.device_id);
            c
        }
        Err(e) => {
            warn!("Config load/create failed ({e}), using safe defaults");
            let mut c = FilterConfig::safe_defaults();
            let _ = c.ensure_device_id();
            c
        }
    };
    if config.device_id.is_empty() {
        let _ = config.ensure_device_id();
    }

    let shared = Arc::new(SharedConfig::new(config));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let status_handle = service_control_handler::register(SERVICE_NAME, move |control| {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })?;

    status_handle.set_service_status(ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    })?;

    harden_service_acl();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        run_subsystems(shared, shutdown_rx).await;
    });

    status_handle.set_service_status(ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    })?;

    info!("{SERVICE_NAME} stopped");
    Ok(())
}

async fn run_subsystems(shared: Arc<SharedConfig>, shutdown_rx: watch::Receiver<bool>) {
    let mut tasks = Vec::new();
    let config = shared.current();

    let pause_manager = Arc::new(pause::PauseManager::new());
    let blocked_cache = Arc::new(BlockedDomainCache::new());

    // Pause expiry watcher
    {
        let pm = pause_manager.clone();
        tasks.push(tokio::spawn(async move {
            pm.run_expiry_watcher().await;
        }));
    }

    // DNS interceptor (receives config updates via watch channel)
    {
        let config_rx = shared.subscribe();
        let pm = pause_manager.clone();
        let bc = blocked_cache.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            dns::run_with_reload(config_rx, pm, bc, &mut rx).await;
        }));
    }

    // WFP (Windows Filtering Platform) driver
    {
        let cfg = config.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            wfp::run(cfg, &mut rx).await;
        }));
    }

    // Process monitor
    {
        let cfg = config.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            process::run(cfg, &mut rx).await;
        }));
    }

    // Registry guard
    {
        let cfg = config.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            registry::run(cfg, &mut rx).await;
        }));
    }

    // Heartbeat
    {
        let cfg = config.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            heartbeat::run(cfg, &mut rx).await;
        }));
    }

    // Block page + API server
    {
        let cfg = config.clone();
        let pm = pause_manager.clone();
        let bc = blocked_cache.clone();
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            blockpage::run(cfg, pm, bc, rx).await;
        }));
    }

    // TLS block page (HTTPS blocked sites)
    {
        let bc = blocked_cache.clone();
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            blockpage::tls::run_tls_block_page(bc, rx).await;
        }));
    }

    // Config sync (now updates SharedConfig which broadcasts to DNS)
    {
        let sc = shared.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            config_sync_loop(sc, &mut rx).await;
        }));
    }

    // Log upload
    {
        let cfg = config.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            log_upload_loop(cfg, &mut rx).await;
        }));
    }

    // Logging flush
    {
        let cfg = config.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            logging::flush_loop(cfg, &mut rx).await;
        }));
    }

    // Wait for shutdown signal, then wait for all tasks
    let mut rx = shutdown_rx.clone();
    let _ = rx.changed().await;
    info!("Shutdown signal received, stopping subsystems");

    for task in tasks {
        let _ = task.await;
    }
}

async fn config_sync_loop(
    shared: Arc<SharedConfig>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(120));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_default();

    loop {
        tokio::select! {
            _ = interval.tick() => {
                let config = shared.current();
                if config.api_endpoint.is_empty() || config.device_id.is_empty() {
                    continue;
                }

                let url = format!("{}/api/devices/{}/settings", config.api_endpoint, config.device_id);
                match client.get(&url)
                    .header("X-Device-ID", &config.device_id)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        match resp.json::<FilterConfig>().await {
                            Ok(new_config) => {
                                if let Err(e) = new_config.save() {
                                    error!("Failed to persist synced config: {e}");
                                } else {
                                    info!("Config synced from backend, broadcasting update");
                                    shared.update(new_config);
                                }
                            }
                            Err(e) => warn!("Config parse error: {e}"),
                        }
                    }
                    Ok(resp) => warn!("Config sync HTTP {}", resp.status()),
                    Err(e) => warn!("Config sync failed: {e}"),
                }
            }
            _ = shutdown_rx.changed() => {
                info!("Config sync shutting down");
                return;
            }
        }
    }
}

async fn log_upload_loop(
    config: Arc<FilterConfig>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(900));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_default();

    loop {
        tokio::select! {
            _ = interval.tick() => {
                if config.api_endpoint.is_empty() || config.device_id.is_empty() {
                    continue;
                }

                let Some(logger) = logging::logger() else { continue };
                let entries = logger.recent_entries(500);
                if entries.is_empty() {
                    continue;
                }

                let url = format!("{}/api/devices/{}/logs", config.api_endpoint, config.device_id);
                match client.post(&url)
                    .header("X-Device-ID", &config.device_id)
                    .json(&entries)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        logger.mark_uploaded(entries.len());
                        info!("Uploaded {} log entries", entries.len());
                    }
                    Ok(resp) => warn!("Log upload HTTP {}", resp.status()),
                    Err(e) => warn!("Log upload failed: {e}"),
                }
            }
            _ = shutdown_rx.changed() => {
                info!("Log upload shutting down");
                return;
            }
        }
    }
}
