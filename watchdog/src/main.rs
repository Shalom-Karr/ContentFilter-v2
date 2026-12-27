mod file_integrity;

use std::sync::mpsc;
use std::time::{Duration, Instant};

use content_filter_watchdog::ended;
use content_filter_watchdog::files::setup_is_running;
use content_filter_watchdog::heartbeat::{Beat, INTERVAL, WATCHDOG_BEAT};
use content_filter_watchdog::hosts_guard::HostsGuard;
use content_filter_watchdog::service_monitor::{finish_within, Peer};
use tracing::{error, info};
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;

const SERVICE_NAME: &str = "ContentFilterWatchdog";

/// Leaves the filter's folders and services to SYSTEM alone, until an uninstall code is accepted.
fn lock_filter() {
    match finish_within(std::process::Command::new(AGENT_EXE_PATH).arg("--lock"), LOCK_TIME) {
        Ok(s) if s.success() => info!("Filter locked to SYSTEM"),
        result => tracing::warn!("Failed to lock the filter: {result:?}"),
    }
}

const INTEGRITY_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const LOCK_TIME: Duration = Duration::from_secs(30);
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
    if let Err(e) = ended::protect_process() {
        error!("This process is not protected: {e}");
    }
    lock_filter();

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
    let mut hosts = HostsGuard::start();
    let mut agent_file = file_integrity::TrustedCopy::new(AGENT_EXE_PATH);
    let beat = Beat::create(WATCHDOG_BEAT)?;
    let mut agent = Peer::agent();
    let mut left_behind = ended::remembered_agent();
    let mut remembered = None;

    let mut last_integrity_check = Instant::now();

    loop {
        if let Some(rx) = shutdown_rx {
            if rx.try_recv().is_ok() {
                info!("Shutdown signal received");
                ended::forget_agent();
                break;
            }
        }

        if let Err(e) = agent.check() {
            error!("Service monitor error: {e}");
        }
        if let Some(code) = agent.take_unexpected_exit() {
            note("filter_ended", &format!("exit code {code}"));
        }
        if let Some(pid) = left_behind.take() {
            note("watchdog_ended", "found at its next start");
            if pid != 0 && pid != agent.pid() {
                note("filter_ended", "together with the watchdog");
            }
        }
        if agent.pid() != 0 && remembered != Some(agent.pid()) {
            ended::remember_agent(agent.pid());
            remembered = Some(agent.pid());
        }

        match hosts.enforce() {
            Ok(None) => {}
            Ok(Some(_)) => tracing::warn!("The hosts file was changed and has been put back"),
            Err(e) => error!("Hosts file guard error: {e}"),
        }

        if last_integrity_check.elapsed() >= INTEGRITY_CHECK_INTERVAL {
            if !setup_is_running() && agent_file.check(agent.pid()) {
                if let Err(e) = agent.end(agent.pid()) {
                    error!("The changed agent could not be ended: {e}");
                }
            }
            last_integrity_check = Instant::now();
        }

        if let Err(e) = beat.send() {
            error!("Heartbeat error: {e}");
        }

        std::thread::sleep(INTERVAL);
    }

    Ok(())
}

fn note(event: &str, details: &str) {
    info!("{event}: {details}");
    if let Err(e) = ended::note(event, details) {
        error!("Could not note it: {e}");
    }
}

fn init_logging() {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_thread_ids(true)
        .init();
}
