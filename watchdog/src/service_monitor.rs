use std::time::Instant;

use tracing::{info, warn};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
use windows_service::service::{Service, ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::files::setup_is_running;
use crate::heartbeat::{Beat, Liveness, AGENT_BEAT, WATCHDOG_BEAT};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The other service: started when it stopped, ended and started again when it hangs.
pub struct Peer {
    service: &'static str,
    beat_name: &'static str,
    /// Checks in a row that must find it stopped.
    start_after: u32,
    stopped: u32,
    beat: Option<Beat>,
    liveness: Liveness,
    pid: u32,
}

impl Peer {
    pub fn agent() -> Self {
        Self::new("ContentFilterAgent", AGENT_BEAT, 1)
    }

    /// Setup stops the watchdog first and the agent right after, so the agent waits half a minute.
    pub fn watchdog() -> Self {
        Self::new("ContentFilterWatchdog", WATCHDOG_BEAT, 6)
    }

    fn new(service: &'static str, beat_name: &'static str, start_after: u32) -> Self {
        Self { service, beat_name, start_after, stopped: 0, beat: None, liveness: Liveness::default(), pid: 0 }
    }

    /// The process seen at the last check, or 0.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Call once per heartbeat::INTERVAL.
    pub fn check(&mut self) -> Result<()> {
        let service = self.open(ServiceAccess::QUERY_STATUS | ServiceAccess::START)?;
        let status = service.query_status()?;
        self.pid = status.process_id.unwrap_or(0);

        if status.current_state == ServiceState::Stopped {
            self.stopped += 1;
            if self.stopped >= self.start_after && !setup_is_running() {
                warn!("{} is stopped, starting it", self.service);
                self.stopped = 0;
                service.start::<&str>(&[])?;
            }
            return Ok(());
        }
        self.stopped = 0;

        if self.beat.is_none() {
            self.beat = Beat::open(self.beat_name);
        }
        // Without the event it is an older version, which never sends a sign we could miss.
        let Some(beat) = &self.beat else { return Ok(()) };
        if self.liveness.is_hung(Instant::now(), self.pid, beat.take()) && self.pid != 0 && !setup_is_running() {
            warn!("{} is running but gives no sign of life", self.service);
            self.end(self.pid)?;
        }
        Ok(())
    }

    /// Ends the service's process. The next check starts it again, unless Windows did so already.
    pub fn end(&self, pid: u32) -> Result<()> {
        let service = self.open(ServiceAccess::QUERY_STATUS)?;
        unsafe {
            let process = OpenProcess(PROCESS_TERMINATE, false, pid)?;
            // Windows cannot give the number to another program while we hold the process.
            let is_service = service.query_status().is_ok_and(|s| s.process_id == Some(pid));
            let ended = if is_service { TerminateProcess(process, 1) } else { Ok(()) };
            let _ = CloseHandle(process);
            ended?;
            if is_service {
                info!("Ended process {pid} of {}", self.service);
            }
        }
        Ok(())
    }

    fn open(&self, access: ServiceAccess) -> windows_service::Result<Service> {
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?.open_service(self.service, access)
    }
}
