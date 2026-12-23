use std::time::Instant;
use tracing::{info, warn};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{
    CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
    SYNCHRONIZATION_SYNCHRONIZE,
};
use windows::core::PCWSTR;

const WATCHDOG_EVENT_NAME: &str = "Global\\ContentFilter_WatchdogAlive";
const AGENT_EVENT_NAME: &str = "Global\\ContentFilter_AgentAlive";
const AGENT_TIMEOUT_SECS: u64 = 30;

fn wide_string(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub struct HeartbeatState {
    watchdog_event: HANDLE,
    agent_event: Option<HANDLE>,
    last_agent_heartbeat: Instant,
}

impl HeartbeatState {
    pub fn init() -> Result<Self, Box<dyn std::error::Error>> {
        let watchdog_name = wide_string(WATCHDOG_EVENT_NAME);
        let watchdog_event = unsafe {
            CreateEventW(
                None,
                true,  // manual reset
                false, // initial state not signaled
                PCWSTR(watchdog_name.as_ptr()),
            )?
        };

        info!("Watchdog heartbeat event created");

        Ok(Self {
            watchdog_event,
            agent_event: None,
            last_agent_heartbeat: Instant::now(),
        })
    }

    pub fn tick(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        // Signal our own heartbeat
        unsafe {
            SetEvent(self.watchdog_event)?;
        }

        // Try to open/check agent heartbeat
        if self.agent_event.is_none() {
            self.agent_event = try_open_agent_event();
            if self.agent_event.is_some() {
                self.last_agent_heartbeat = Instant::now();
            }
        }

        if let Some(event) = self.agent_event {
            let result = unsafe { WaitForSingleObject(event, 0) };

            if result == WAIT_OBJECT_0 {
                self.last_agent_heartbeat = Instant::now();
                // Reset so we can detect next signal
                // (Agent should use auto-reset or we re-open)
            } else if result == WAIT_TIMEOUT {
                if self.last_agent_heartbeat.elapsed().as_secs() > AGENT_TIMEOUT_SECS {
                    warn!(
                        "Agent heartbeat timeout ({}s), requesting restart",
                        self.last_agent_heartbeat.elapsed().as_secs()
                    );
                    if let Err(e) = crate::service_monitor::ensure_agent_running() {
                        warn!("Failed to restart agent after heartbeat timeout: {e}");
                    }
                    self.last_agent_heartbeat = Instant::now();
                }
            }
        }

        Ok(())
    }
}

impl Drop for HeartbeatState {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.watchdog_event);
            if let Some(h) = self.agent_event {
                let _ = CloseHandle(h);
            }
        }
    }
}

fn try_open_agent_event() -> Option<HANDLE> {
    let name = wide_string(AGENT_EVENT_NAME);
    unsafe {
        OpenEventW(
            EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE,
            false,
            PCWSTR(name.as_ptr()),
        )
        .ok()
    }
}
