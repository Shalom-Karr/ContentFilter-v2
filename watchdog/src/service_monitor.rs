use std::path::Path;
use tracing::{error, info, warn};
use windows::Win32::System::Services::*;
use windows::core::PCWSTR;

const AGENT_SERVICE_NAME: &str = "ContentFilterAgent";
const MAINTENANCE_FLAG: &str = r"C:\ProgramData\ContentFilter\maintenance.flag";

fn wide_string(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_maintenance_mode() -> bool {
    Path::new(MAINTENANCE_FLAG).exists()
}

pub fn ensure_agent_running() -> Result<(), Box<dyn std::error::Error>> {
    if is_maintenance_mode() {
        info!("Maintenance mode active, skipping agent restart");
        return Ok(());
    }

    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)?;

        let service_name = wide_string(AGENT_SERVICE_NAME);
        let service = match OpenServiceW(
            scm,
            PCWSTR(service_name.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_START,
        ) {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                error!("FilterAgent service does not exist or cannot be opened: {e}");
                return Err(e.into());
            }
        };

        let mut status = SERVICE_STATUS::default();
        let result = QueryServiceStatus(service, &mut status);

        if result.is_err() {
            let _ = CloseServiceHandle(service);
            let _ = CloseServiceHandle(scm);
            return Err("Failed to query service status".into());
        }

        match status.dwCurrentState {
            SERVICE_RUNNING => {
                // All good
            }
            SERVICE_STOPPED => {
                warn!("FilterAgent is stopped, restarting...");
                match StartServiceW(service, None) {
                    Ok(()) => info!("FilterAgent restart initiated"),
                    Err(e) => error!("Failed to start FilterAgent: {e}"),
                }
            }
            SERVICE_START_PENDING | SERVICE_CONTINUE_PENDING => {
                info!("FilterAgent is starting...");
            }
            SERVICE_STOP_PENDING => {
                warn!("FilterAgent is stopping");
            }
            other => {
                warn!("FilterAgent in unexpected state: {}", other.0);
            }
        }

        let _ = CloseServiceHandle(service);
        let _ = CloseServiceHandle(scm);
    }

    Ok(())
}
