mod file_integrity;
mod heartbeat;
mod registry_guard;
mod service_monitor;

use std::sync::mpsc;
use std::time::{Duration, Instant};
use tracing::{error, info};
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;

const SERVICE_NAME: &str = "ContentFilterWatchdog";
const LOOP_INTERVAL: Duration = Duration::from_secs(5);

fn harden_service_acl() {
    let sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)";
    let output = std::process::Command::new("sc")
        .args(["sdset", SERVICE_NAME, sddl])
        .output();
    match output {
        Ok(o) if o.status.success() => info!("Watchdog service ACL hardened"),
        Ok(o) => tracing::warn!("Failed to harden watchdog ACL: {}", String::from_utf8_lossy(&o.stderr)),
        Err(e) => tracing::warn!("Failed to run sc sdset: {e}"),
    }
}
const INTEGRITY_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const AGENT_EXE_PATH: &str = r"C:\Program Files\ShalomKarr Filter\content-filter-agent.exe";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Err(e) = service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        eprintln!("Service dispatcher failed (running interactively?): {e}");
        init_logging();
        run_watchdog_loop(None)?;
    }
    Ok(())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<std::ffi::OsString>) {
    if let Err(e) = run_service() {
        error!("Service failed: {e}");
    }
}

fn run_service() -> Result<(), Box<dyn std::error::Error>> {
    init_logging();

    let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>();

    let status_handle = service_control_handler::register(SERVICE_NAME, move |control| {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    info!("{SERVICE_NAME} started");
    harden_service_acl();

    run_watchdog_loop(Some(&shutdown_rx))?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    info!("{SERVICE_NAME} stopped");
    Ok(())
}

fn run_watchdog_loop(
    shutdown_rx: Option<&mpsc::Receiver<()>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let registry_state = registry_guard::RegistryBaseline::capture()?;
    let mut integrity_state = file_integrity::IntegrityBaseline::new(AGENT_EXE_PATH);
    let mut hb = heartbeat::HeartbeatState::init()?;

    let mut last_integrity_check = Instant::now();

    loop {
        if let Some(rx) = shutdown_rx {
            if rx.try_recv().is_ok() {
                info!("Shutdown signal received");
                break;
            }
        }

        if let Err(e) = service_monitor::ensure_agent_running() {
            error!("Service monitor error: {e}");
        }

        if let Err(e) = registry_state.enforce() {
            error!("Registry guard error: {e}");
        }

        if let Err(e) = registry_state.enforce_hosts() {
            error!("Hosts file guard error: {e}");
        }

        if last_integrity_check.elapsed() >= INTEGRITY_CHECK_INTERVAL {
            if let Err(e) = integrity_state.verify() {
                error!("File integrity error: {e}");
            }
            last_integrity_check = Instant::now();
        }

        if let Err(e) = hb.tick() {
            error!("Heartbeat error: {e}");
        }

        std::thread::sleep(LOOP_INTERVAL);
    }

    Ok(())
}

fn init_logging() {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_thread_ids(true)
        .init();
}
