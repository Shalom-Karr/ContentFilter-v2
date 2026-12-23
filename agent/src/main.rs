use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::{error, info};
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;

use content_filter_agent::config::FilterConfig;
use content_filter_agent::{dns, heartbeat, logging, process, registry, wfp};

const SERVICE_NAME: &str = "ContentFilterAgent";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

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

    let config = match FilterConfig::load() {
        Ok(c) => {
            info!("Loaded encrypted config");
            c
        }
        Err(e) => {
            info!("Config load failed ({e}), using safe defaults");
            FilterConfig::safe_defaults()
        }
    };
    let config = Arc::new(config);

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
        run_subsystems(config, shutdown_rx).await;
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

async fn run_subsystems(config: Arc<FilterConfig>, shutdown_rx: watch::Receiver<bool>) {
    let mut tasks = Vec::new();

    // DNS interceptor
    {
        let cfg = config.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            dns::run(cfg, &mut rx).await;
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

    // Config sync
    {
        let cfg = config.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            config_sync_loop(cfg, &mut rx).await;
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
    _config: Arc<FilterConfig>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(300));
    loop {
        tokio::select! {
            _ = interval.tick() => {
                // TODO: pull config from API, decrypt, hot-reload
                info!("Config sync tick");
            }
            _ = shutdown_rx.changed() => {
                info!("Config sync shutting down");
                return;
            }
        }
    }
}
