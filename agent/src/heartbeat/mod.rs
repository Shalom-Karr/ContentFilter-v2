use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tracing::{error, info, warn};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_ALL_ACCESS,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW,
    SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STATUS,
    SERVICE_RUNNING, SERVICE_STOPPED,
};

use crate::config::FilterConfig;

const AGENT_EVENT_NAME: PCWSTR = w!("Global\\ContentFilter_AgentAlive");
const WATCHDOG_EVENT_NAME: PCWSTR = w!("Global\\ContentFilter_WatchdogAlive");
const SIGNAL_INTERVAL: Duration = Duration::from_secs(5);
const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(30);
const WATCHDOG_SERVICE_NAME: PCWSTR = w!("ContentFilterWatchdog");

struct OwnedHandle(HANDLE);

// SAFETY: Windows HANDLEs are process-global and can be used from any thread.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe { let _ = CloseHandle(self.0); }
        }
    }
}

struct OwnedScHandle(SC_HANDLE);

// SAFETY: SC_HANDLEs are process-global and can be used from any thread.
unsafe impl Send for OwnedScHandle {}
unsafe impl Sync for OwnedScHandle {}

impl Drop for OwnedScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe { let _ = CloseServiceHandle(self.0); }
        }
    }
}

pub async fn run(_config: Arc<FilterConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("Heartbeat starting");

    let agent_event = match create_agent_event() {
        Ok(h) => h,
        Err(e) => {
            error!("Failed to create agent heartbeat event: {e}");
            return;
        }
    };

    let mut interval = tokio::time::interval(SIGNAL_INTERVAL);
    let mut last_watchdog_seen = Instant::now();

    loop {
        tokio::select! {
            _ = interval.tick() => {
                unsafe {
                    if let Err(e) = SetEvent(agent_event.0) {
                        error!("Failed to signal agent event: {e}");
                    }
                }

                if check_watchdog_alive() {
                    last_watchdog_seen = Instant::now();
                } else if last_watchdog_seen.elapsed() > WATCHDOG_TIMEOUT {
                    warn!(
                        "Watchdog not responding for {:?}, attempting restart",
                        last_watchdog_seen.elapsed()
                    );
                    match restart_watchdog_service() {
                        Ok(()) => {
                            info!("Watchdog restart initiated");
                            last_watchdog_seen = Instant::now();
                        }
                        Err(e) => error!("Failed to restart watchdog: {e}"),
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                info!("Heartbeat shutting down");
                return;
            }
        }
    }
}

fn create_agent_event() -> windows::core::Result<OwnedHandle> {
    unsafe {
        let handle = CreateEventW(None, true, false, AGENT_EVENT_NAME)?;
        Ok(OwnedHandle(handle))
    }
}

fn check_watchdog_alive() -> bool {
    unsafe {
        let handle = match OpenEventW(EVENT_ALL_ACCESS, false, WATCHDOG_EVENT_NAME) {
            Ok(h) => OwnedHandle(h),
            Err(_) => return false,
        };
        WaitForSingleObject(handle.0, 0) == WAIT_OBJECT_0
    }
}

fn restart_watchdog_service() -> windows::core::Result<()> {
    unsafe {
        let scm = OwnedScHandle(OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?);

        let service = OwnedScHandle(OpenServiceW(
            scm.0,
            WATCHDOG_SERVICE_NAME,
            SERVICE_QUERY_STATUS | SERVICE_START,
        )?);

        let mut status = SERVICE_STATUS::default();
        QueryServiceStatus(service.0, &mut status)?;

        if status.dwCurrentState == SERVICE_STOPPED {
            info!("Starting watchdog service");
            StartServiceW(service.0, None)?;
        } else if status.dwCurrentState == SERVICE_RUNNING {
            warn!("Watchdog service running but not signaling heartbeat");
        } else {
            warn!("Watchdog service in unexpected state: {}", status.dwCurrentState.0);
        }

        Ok(())
    }
}
