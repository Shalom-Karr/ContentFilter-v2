//! Takes the filter off with the recovery code from the dashboard, when the PC has no internet or the agent does
//! not run. Administrators may not stop the filter or open its folders, so setup starts itself for a moment as a
//! Windows service, which runs as SYSTEM. The service checks the code itself, and does nothing without the right one.

use std::ffi::OsString;
use std::time::{Duration, Instant};

use content_filter_agent::config::recovery::{self, Answer};
use content_filter_agent::lockdown;
use content_filter_watchdog::files;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType,
    ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{run_sc, stop_service};

pub const SERVICE: &str = "ContentFilterRecovery";
pub const FLAG: &str = "/recover";
/// Stopping two services that hang takes about a minute.
const FINISHED_WITHIN: Duration = Duration::from_secs(180);
const NOT_IN_SAFE_MODE: i32 = 1084;

/// What the service tells setup, as its exit code.
const UNLOCKED: u32 = 0;
const WRONG: u32 = 1;
const NO_CODE: u32 = 2;
const STILL_LOCKED: u32 = 3;
const BUSY: u32 = 4;

/// Uninstall codes are digits only.
pub fn is_recovery_code(typed: &str) -> bool {
    typed.chars().any(|c| c.is_ascii_alphabetic())
}

fn explain(result: u32) -> Result<(), String> {
    Err(match result {
        UNLOCKED => return Ok(()),
        WRONG => "That recovery code is wrong. Look it up again on the page of this PC in your dashboard: it changes after it was shown or used.",
        NO_CODE => "This PC has no recovery code yet. It gets one the first time it is online.",
        STILL_LOCKED => "The code is right, but the filter could not be unlocked. Restart the PC and use the same code again.",
        BUSY => "An update of the filter is being finished. Try again in 15 minutes.",
        _ => "The recovery code could not be checked. Restart the PC and try again.",
    }
    .into())
}

/// Checks the code, stops the filter and gives administrators access to it, as an accepted uninstall code does.
pub fn unlock(code: &str) -> Result<(), String> {
    let result = ask_service(code);
    let _ = run_sc(&["delete", SERVICE]);
    explain(result.map_err(|e| match &e {
        windows_service::Error::Winapi(why) if why.raw_os_error() == Some(NOT_IN_SAFE_MODE) => {
            "The recovery code does not work in Safe Mode. Start the PC normally and try again.".to_string()
        }
        _ => format!("The recovery code could not be checked: {e}"),
    })?)
}

fn ask_service(code: &str) -> windows_service::Result<u32> {
    // Left by a setup that was ended.
    let _ = run_sc(&["delete", SERVICE]);
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let service = manager.create_service(
        &ServiceInfo {
            name: SERVICE.into(),
            display_name: "ShalomKarr Content Filter Recovery".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::OnDemand,
            error_control: ServiceErrorControl::Normal,
            executable_path: std::env::current_exe().map_err(windows_service::Error::Winapi)?,
            launch_arguments: vec![FLAG.into()],
            dependencies: vec![],
            account_name: None,
            account_password: None,
        },
        ServiceAccess::START | ServiceAccess::QUERY_STATUS,
    )?;
    service.start(&[code])?;
    let begun = Instant::now();
    loop {
        let status = service.query_status()?;
        if status.current_state == ServiceState::Stopped {
            return Ok(match status.exit_code {
                ServiceExitCode::Win32(0) => UNLOCKED,
                ServiceExitCode::ServiceSpecific(result) => result,
                // Ended without an answer.
                ServiceExitCode::Win32(_) => u32::MAX,
            });
        }
        if begun.elapsed() > FINISHED_WITHIN {
            return Ok(u32::MAX);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The part that runs as SYSTEM. `unlock` is only called after the right code.
fn recover(code: &str, check: impl Fn(&str) -> Answer, updating: bool, unlock: impl FnOnce() -> bool) -> u32 {
    match check(code) {
        Answer::Wrong => WRONG,
        Answer::NoCode => NO_CODE,
        Answer::Right if updating => BUSY,
        Answer::Right if unlock() => UNLOCKED,
        Answer::Right => STILL_LOCKED,
    }
}

fn stop_and_unlock() -> bool {
    let _lock = files::hold_setup_lock();
    // The watchdog locks everything again each time it starts, and Windows starts a crashed one again and again.
    for (name, exe) in [("ContentFilterWatchdog", "content-filter-watchdog.exe"), ("ContentFilterAgent", "content-filter-agent.exe")] {
        let _ = run_sc(&["failure", name, "reset=", "0", "actions=", ""]);
        let _ = stop_service(name, exe);
    }
    lockdown::unlock()
}

define_windows_service!(ffi_main, service_main);

/// Started by Windows as SERVICE.
pub fn run_service() {
    let _ = service_dispatcher::start(SERVICE, ffi_main);
}

fn service_main(arguments: Vec<OsString>) {
    let handler = |control| match control {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(SERVICE, handler) else { return };
    let report = |current_state, exit_code| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        });
    };
    report(ServiceState::Running, ServiceExitCode::Win32(0));
    // The first argument is the name of the service.
    let code = arguments.get(1).map(|code| code.to_string_lossy().into_owned()).unwrap_or_default();
    let result = recover(&code, recovery::check, files::setup_is_running(), stop_and_unlock);
    let exit_code = if result == UNLOCKED { ServiceExitCode::Win32(0) } else { ServiceExitCode::ServiceSpecific(result) };
    report(ServiceState::Stopped, exit_code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_unlocked_without_the_right_code() {
        let run = |answer: fn(&str) -> Answer, updating, works| {
            let mut unlocked = false;
            let result = recover("code", answer, updating, || {
                unlocked = true;
                works
            });
            (result, unlocked)
        };
        assert_eq!(run(|_| Answer::Wrong, false, true), (WRONG, false));
        assert_eq!(run(|_| Answer::NoCode, false, true), (NO_CODE, false));
        assert_eq!(run(|_| Answer::Right, true, true), (BUSY, false), "an update would start the filter again");
        assert_eq!(run(|_| Answer::Right, false, true), (UNLOCKED, true));
        assert_eq!(run(|_| Answer::Right, false, false), (STILL_LOCKED, true));
        assert_eq!(run(|code| if code == "code" { Answer::Right } else { Answer::Wrong }, false, true), (UNLOCKED, true));
    }

    #[test]
    fn only_a_clear_yes_lets_setup_go_on() {
        assert!(explain(UNLOCKED).is_ok());
        for result in [WRONG, NO_CODE, STILL_LOCKED, BUSY, 5, u32::MAX] {
            assert!(explain(result).is_err(), "{result}");
        }
    }

    #[test]
    fn the_two_kinds_of_code_are_told_apart() {
        assert!(is_recovery_code("7K0M-2X1T-9BNC-4WHE-P3GD") && is_recovery_code("7k0m2x1t"));
        assert!(!is_recovery_code("12345678") && !is_recovery_code(" 1234 5678 "));
    }
}
