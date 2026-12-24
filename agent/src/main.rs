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

use content_filter_watchdog::heartbeat::{Beat, AGENT_BEAT};

use content_filter_agent::config::FilterConfig;
use content_filter_agent::dns::BlockedDomainCache;
use content_filter_agent::shared_config::SharedConfig;
use content_filter_agent::{blockpage, dns, heartbeat, inspect, lockdown, logging, pause, process, registry, sync, update, wfp};

const SERVICE_NAME: &str = "ContentFilterAgent";
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(20);
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

define_windows_service!(ffi_service_main, service_main);

fn main() -> windows_service::Result<()> {
    if std::env::args().any(|a| a == "--cleanup") {
        let ok = [dns::netcfg::cleanup(), wfp::manager::cleanup(), blockpage::tls::remove_ca_from_store(), inspect::cleanup(), lockdown::leave_safe_mode()];
        std::process::exit(if ok.iter().all(|done| *done) { 0 } else { 1 });
    }
    // Run by the watchdog, which starts last: setup still needs access until then.
    if std::env::args().any(|a| a == "--lock") {
        std::process::exit(if lockdown::lock() { 0 } else { 1 });
    }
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
    if let Err(e) = content_filter_watchdog::ended::protect_process() {
        error!("This process is not protected: {e}");
    }
    // Before anything that could hang, so the watchdog knows to expect signs of life.
    let beat = Beat::create(AGENT_BEAT).inspect_err(|e| error!("No heartbeat: {e}")).ok();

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

    lockdown::run_in_safe_mode();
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

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        run_subsystems(shared, beat, shutdown_rx).await;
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

async fn run_subsystems(shared: Arc<SharedConfig>, beat: Option<Beat>, shutdown_rx: watch::Receiver<bool>) {
    let mut tasks = Vec::new();
    let config = shared.current();
    wfp::gate::restore();

    let pause_manager = Arc::new(pause::PauseManager::new());
    let blocked_cache = Arc::new(BlockedDomainCache::new());

    // Pause expiry watcher
    {
        let pm = pause_manager.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            tokio::select! {
                _ = pm.run_expiry_watcher() => {}
                _ = rx.changed() => {}
            }
        }));
    }

    // DNS interceptor (receives config updates via watch channel)
    {
        let sc = shared.clone();
        let pm = pause_manager.clone();
        let bc = blocked_cache.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            dns::run(sc, pm, bc, &mut rx).await;
        }));
    }

    // WFP (Windows Filtering Platform) driver
    {
        let sc = shared.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            wfp::run(sc, &mut rx).await;
        }));
    }

    // Process monitor
    {
        let sc = shared.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            process::run(sc, &mut rx).await;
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
    if let Some(beat) = beat {
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            heartbeat::run(beat, &mut rx).await;
        }));
    }

    // Block page + API server
    {
        let sc = shared.clone();
        let pm = pause_manager.clone();
        let bc = blocked_cache.clone();
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            blockpage::run(sc, pm, bc, rx).await;
        }));
    }

    // TLS block page (HTTPS blocked sites)
    {
        let sc = shared.clone();
        let pm = pause_manager.clone();
        let bc = blocked_cache.clone();
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            blockpage::tls::run_tls_block_page(sc, pm, bc, rx).await;
        }));
    }

    // HTTPS inspection for managed browsers, when the dashboard turns it on
    {
        let sc = shared.clone();
        let pm = pause_manager.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            inspect::run(sc, pm, &mut rx).await;
        }));
    }

    // Signed updates
    {
        let sc = shared.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            update::run(sc, &mut rx).await;
        }));
    }

    // Dashboard policy sync
    {
        let sc = shared.clone();
        let pm = pause_manager.clone();
        let bc = blocked_cache.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            sync::run(sc, pm, bc, &mut rx).await;
        }));
    }

    // Log upload
    {
        let sc = shared.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            sync::run_log_upload(sc, &mut rx).await;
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

    let all_stopped = async {
        for task in tasks {
            let _ = task.await;
        }
    };
    if tokio::time::timeout(SHUTDOWN_TIMEOUT, all_stopped).await.is_err() {
        error!("A subsystem did not stop in {SHUTDOWN_TIMEOUT:?}, exiting anyway");
    }
}
