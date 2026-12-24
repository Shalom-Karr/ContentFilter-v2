use std::time::{Duration, Instant};

use windows::core::HSTRING;
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE, SYNCHRONIZATION_SYNCHRONIZE,
};

// Versions before 0.5.0 use other names, for events that stay on forever and so prove nothing.
pub const AGENT_BEAT: &str = r"Global\ContentFilter_AgentBeat";
pub const WATCHDOG_BEAT: &str = r"Global\ContentFilter_WatchdogBeat";

/// How often each service gives a sign of life and looks for the other's.
pub const INTERVAL: Duration = Duration::from_secs(5);
/// One minute without a sign.
const MISSES_ALLOWED: u32 = 12;
/// Three minutes for a program to start, during which it is never ended.
const START_CHECKS: u32 = 36;
/// A longer gap between two checks means the PC slept or the checker itself was held up.
const LATE: Duration = Duration::from_secs(15);

/// A Windows event that switches itself off when the other side has seen it.
pub struct Beat(HANDLE);

// SAFETY: event handles can be used from any thread.
unsafe impl Send for Beat {}
unsafe impl Sync for Beat {}

impl Beat {
    pub fn create(name: &str) -> windows::core::Result<Self> {
        unsafe { CreateEventW(None, false, false, &HSTRING::from(name)).map(Self) }
    }

    /// None if the other service has not made it, for example because it is an older version.
    pub fn open(name: &str) -> Option<Self> {
        unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE, false, &HSTRING::from(name)).ok().map(Self) }
    }

    pub fn send(&self) -> windows::core::Result<()> {
        unsafe { SetEvent(self.0) }
    }

    /// True once per sign of life.
    pub fn take(&self) -> bool {
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
    }
}

impl Drop for Beat {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Decides when a running program hangs. It counts checks that really took place, not time that passed.
#[derive(Default)]
pub struct Liveness {
    pid: u32,
    checks: u32,
    missed: u32,
    last_check: Option<Instant>,
}

impl Liveness {
    /// Call once per INTERVAL. After a true, the same process gets the whole start time again.
    pub fn is_hung(&mut self, now: Instant, pid: u32, beat: bool) -> bool {
        let late = self.last_check.replace(now).is_some_and(|last| now.duration_since(last) > LATE);
        if pid != self.pid {
            // The beat may still be from the process before this one.
            (self.pid, self.checks, self.missed) = (pid, 0, 0);
            return false;
        }
        self.checks = self.checks.saturating_add(1);
        self.missed = if beat || late { 0 } else { self.missed + 1 };
        let hung = self.missed >= MISSES_ALLOWED && self.checks >= START_CHECKS;
        if hung {
            (self.checks, self.missed) = (0, 0);
        }
        hung
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Clock(Liveness, Instant);

    impl Clock {
        /// A program that has been running well for longer than its start time.
        fn running(pid: u32) -> Self {
            let mut clock = Clock(Liveness::default(), Instant::now());
            assert_eq!(clock.checks(START_CHECKS + 1, pid, true), 0);
            clock
        }

        /// Number of times the program would have been ended.
        fn checks(&mut self, count: u32, pid: u32, beat: bool) -> usize {
            (0..count).filter(|_| {
                self.1 += INTERVAL;
                self.0.is_hung(self.1, pid, beat)
            }).count()
        }
    }

    #[test]
    fn one_beat_starts_the_count_again() {
        let mut c = Clock::running(7);
        for _ in 0..5 {
            assert_eq!(c.checks(MISSES_ALLOWED - 1, 7, false), 0);
            assert_eq!(c.checks(1, 7, true), 0);
        }
    }

    #[test]
    fn a_silent_program_is_hung_after_the_deadline() {
        let mut c = Clock::running(7);
        assert_eq!(c.checks(MISSES_ALLOWED - 1, 7, false), 0);
        assert_eq!(c.checks(1, 7, false), 1);
    }

    #[test]
    fn sleep_is_not_a_hang() {
        let mut c = Clock::running(7);
        assert_eq!(c.checks(MISSES_ALLOWED - 1, 7, false), 0);
        c.1 += Duration::from_secs(8 * 60 * 60);
        assert_eq!(c.checks(MISSES_ALLOWED, 7, false), 0);
        // Many short sleeps, each with a missed beat.
        for _ in 0..100 {
            c.1 += Duration::from_secs(60);
            assert_eq!(c.checks(2, 7, false), 0);
        }
        // It really does hang after waking up.
        assert_eq!(c.checks(MISSES_ALLOWED, 7, false), 1);
    }

    #[test]
    fn a_program_gets_time_to_start() {
        let mut c = Clock(Liveness::default(), Instant::now());
        assert_eq!(c.checks(START_CHECKS, 7, false), 0);
        assert_eq!(c.checks(1, 7, false), 1);
    }

    #[test]
    fn not_ended_again_while_it_restarts() {
        let mut c = Clock::running(7);
        assert_eq!(c.checks(MISSES_ALLOWED, 7, false), 1);
        // Still closing, then stopped, then the new process loads.
        assert_eq!(c.checks(START_CHECKS - 1, 7, false), 0);
        assert_eq!(c.checks(3, 0, false), 0);
        assert_eq!(c.checks(START_CHECKS, 8, false), 0);
        assert_eq!(c.checks(100, 8, true), 0);
    }

    #[test]
    fn a_beat_counts_once() {
        let name = format!(r"Local\filter-beat-test-{}", std::process::id());
        assert!(Beat::open(&name).is_none());
        let sender = Beat::create(&name).unwrap();
        let receiver = Beat::open(&name).unwrap();
        assert!(!receiver.take());
        sender.send().unwrap();
        assert!(receiver.take());
        assert!(!receiver.take(), "a program that stopped sending still looks alive");
        sender.send().unwrap();
        assert!(receiver.take());
    }
}
