use std::io;
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

use tracing::{info, warn};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
use windows_service::service::{Service, ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::ended::{Process, RESTART_EXIT};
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
    process: Option<Process>,
    /// We ended it ourselves, so its end is no surprise.
    ended_here: bool,
    unexpected_exit: Option<u32>,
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
        Self { service, beat_name, start_after, stopped: 0, beat: None, liveness: Liveness::default(), pid: 0, process: None, ended_here: false, unexpected_exit: None }
    }

    /// The process seen at the last check, or 0.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The exit code, once, if someone else ended the process since the last check.
    pub fn take_unexpected_exit(&mut self) -> Option<u32> {
        self.unexpected_exit.take()
    }

    fn follow_process(&mut self) {
        if let Some(code) = self.process.as_ref().and_then(Process::exit_code) {
            self.process = None;
            let ended_here = std::mem::take(&mut self.ended_here);
            if is_unexpected(code) && !ended_here && !setup_is_running() {
                self.unexpected_exit = Some(code);
            }
        }
        if self.process.is_none() && self.pid != 0 {
            self.process = Process::open(self.pid);
        }
    }

    /// Call once per heartbeat::INTERVAL.
    pub fn check(&mut self) -> Result<()> {
        let service = self.open(ServiceAccess::QUERY_STATUS | ServiceAccess::START)?;
        let status = service.query_status()?;
        self.pid = status.process_id.unwrap_or(0);
        self.follow_process();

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
    pub fn end(&mut self, pid: u32) -> Result<()> {
        let service = self.open(ServiceAccess::QUERY_STATUS)?;
        unsafe {
            let process = OpenProcess(PROCESS_TERMINATE, false, pid)?;
            // Windows cannot give the number to another program while we hold the process.
            let is_service = service.query_status().is_ok_and(|s| s.process_id == Some(pid));
            let ended = if is_service { TerminateProcess(process, 1) } else { Ok(()) };
            let _ = CloseHandle(process);
            ended?;
            if is_service {
                self.ended_here = true;
                info!("Ended process {pid} of {}", self.service);
            }
        }
        Ok(())
    }

    fn open(&self, access: ServiceAccess) -> windows_service::Result<Service> {
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?.open_service(self.service, access)
    }
}

/// A service that stops when asked ends with 0.
fn is_unexpected(exit_code: u32) -> bool {
    exit_code != 0 && exit_code != RESTART_EXIT as u32
}

/// Runs a program and ends it after `limit`. A damaged one can hang, and the watchdog must go on.
pub fn finish_within(command: &mut Command, limit: Duration) -> io::Result<ExitStatus> {
    let mut child = command.spawn()?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if started.elapsed() >= limit {
            child.kill()?;
            child.wait()?;
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_and_an_asked_restart_are_no_surprise() {
        assert_eq!([0, RESTART_EXIT as u32, 1, 101, 0xC000_0409].map(is_unexpected), [false, false, true, true, true]);
    }

    #[test]
    fn an_end_from_outside_is_told_once_and_our_own_is_not() {
        for (ended_here, told) in [(false, Some(1)), (true, None)] {
            let mut child = std::process::Command::new("cmd").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).spawn().unwrap();
            let mut peer = Peer::agent();
            peer.pid = child.id();
            peer.follow_process();
            assert_eq!(peer.take_unexpected_exit(), None);
            child.kill().unwrap();
            child.wait().unwrap();
            (peer.pid, peer.ended_here) = (0, ended_here);
            peer.follow_process();
            assert_eq!((peer.take_unexpected_exit(), peer.take_unexpected_exit()), (told, None));
        }
    }

    #[test]
    fn a_program_that_hangs_is_ended_and_does_not_hold_up_the_watchdog() {
        let started = Instant::now();
        let hangs = finish_within(Command::new("ping").args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()), Duration::from_millis(500));
        assert_eq!(hangs.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(finish_within(Command::new("cmd").args(["/c", "exit 3"]), Duration::from_secs(30)).unwrap().code(), Some(3));
    }
}
