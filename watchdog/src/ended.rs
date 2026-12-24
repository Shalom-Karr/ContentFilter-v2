//! Notes when someone ends one of the services from outside. The watchdog writes the notes, because it is
//! there when the agent is not. The agent reports them once it runs again.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::time::SystemTime;

use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{LocalFree, BOOL, HANDLE, HLOCAL, WAIT_OBJECT_0};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegGetValueW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE,
    REG_DWORD, REG_OPTION_VOLATILE, RRF_RT_REG_DWORD,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE,
};

/// The agent ends itself with this code when a manager asks for a restart.
pub const RESTART_EXIT: i32 = 5050;

const NOTES: &str = r"C:\ProgramData\ContentFilter\ended.log";
/// Windows forgets this key at shutdown. It is under the service's own key, which only SYSTEM may change.
const RUNNING_KEY: &str = r"SYSTEM\CurrentControlSet\Services\ContentFilterWatchdog\Running";
// Not even the owner may change this again. SYSTEM has every right, administrators may only look.
const PROCESS_RIGHTS: &str = "D:P(A;;0x1fffff;;;SY)(A;;0x121400;;;BA)(A;;RC;;;OW)";

/// Takes away the administrators' right to end this process. Only a speed bump: taskkill in an
/// administrator's window switches on the debug privilege, which passes every such list.
pub fn protect_process() -> windows::core::Result<()> {
    unsafe {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(PROCESS_RIGHTS), SDDL_REVISION_1, &mut descriptor, None)?;
        let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let result = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted).and_then(|()| {
            let what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
            SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, what, PSID::default(), PSID::default(), Some(dacl), None).ok()
        });
        let _ = LocalFree(HLOCAL(descriptor.0));
        result
    }
}

/// A process we can still ask about after it ended.
pub struct Process(OwnedHandle);

impl Process {
    pub fn open(pid: u32) -> Option<Self> {
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        unsafe { OpenProcess(access, false, pid).ok().map(|handle| Self(OwnedHandle::from_raw_handle(handle.0))) }
    }

    /// None while it runs.
    pub fn exit_code(&self) -> Option<u32> {
        let handle = HANDLE(self.0.as_raw_handle());
        let mut code = 0;
        unsafe {
            (WaitForSingleObject(handle, 0) == WAIT_OBJECT_0 && GetExitCodeProcess(handle, &mut code).is_ok()).then_some(code)
        }
    }
}

/// The agent process the watchdog last saw. It is still there at the start if the watchdog was ended from
/// outside, so ending both services at once is noticed too.
pub fn remember_agent(pid: u32) {
    unsafe {
        let mut key = HKEY::default();
        let opened = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE, &HSTRING::from(RUNNING_KEY), 0, PCWSTR::null(), REG_OPTION_VOLATILE, KEY_WRITE, None, &mut key, None,
        );
        if opened.is_ok() {
            let _ = RegSetValueExW(key, w!("AgentPid"), 0, REG_DWORD, Some(&pid.to_le_bytes()));
            let _ = RegCloseKey(key);
        }
    }
}

pub fn remembered_agent() -> Option<u32> {
    let (mut pid, mut size) = (0u32, 4u32);
    let found = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE, &HSTRING::from(RUNNING_KEY), w!("AgentPid"), RRF_RT_REG_DWORD, None,
            Some((&mut pid as *mut u32).cast()), Some(&mut size),
        )
    };
    found.is_ok().then_some(pid)
}

/// The watchdog stops in the normal way.
pub fn forget_agent() {
    unsafe {
        let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, &HSTRING::from(RUNNING_KEY));
    }
}

/// `event` is one word.
pub fn note(event: &str, details: &str) -> io::Result<()> {
    append(Path::new(NOTES), event, details)
}

/// Gives every note to `report` with its time in seconds since 1970.
pub fn take_notes(report: impl FnMut(u64, &str, &str)) -> io::Result<()> {
    take(Path::new(NOTES), report)
}

fn append(path: &Path, event: &str, details: &str) -> io::Result<()> {
    let now = SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
    let mut file = OpenOptions::new().append(true).create(true).open(path)?;
    file.write_all(format!("{now} {event} {details}\n").as_bytes())?;
    file.sync_all()
}

fn take(path: &Path, mut report: impl FnMut(u64, &str, &str)) -> io::Result<()> {
    // The watchdog can go on writing meanwhile. After an interruption the same notes are read again.
    let reading = path.with_extension("reading");
    if !reading.exists() {
        match fs::rename(path, &reading) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        }
    }
    for line in String::from_utf8_lossy(&fs::read(&reading)?).lines() {
        let mut parts = line.splitn(3, ' ');
        if let (Some(Ok(at)), Some(event), Some(details)) = (parts.next().map(str::parse), parts.next(), parts.next()) {
            report(at, event, details);
        }
    }
    fs::remove_file(&reading)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn notes_are_given_once_and_survive_an_interruption() {
        let path = std::env::temp_dir().join(format!("filter-ended-{}.log", std::process::id()));
        let read = || {
            let mut found = Vec::new();
            take(&path, |at, event, details| found.push((at > 1_700_000_000, event.to_string(), details.to_string()))).unwrap();
            found
        };
        assert!(read().is_empty());
        append(&path, "filter_ended", "exit code 1").unwrap();
        // The agent was ended while it read this one.
        fs::rename(&path, path.with_extension("reading")).unwrap();
        append(&path, "watchdog_ended", "both at once").unwrap();
        assert_eq!(read(), [(true, "filter_ended".into(), "exit code 1".into())]);
        assert_eq!(read(), [(true, "watchdog_ended".into(), "both at once".into())]);
        assert!(read().is_empty());
    }

    #[test]
    fn the_exit_code_can_be_read_after_the_process_ended() {
        let mut child = Command::new("cmd").args(["/c", "set /p x= & exit 7"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let process = Process::open(child.id()).unwrap();
        assert_eq!(process.exit_code(), None);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(process.exit_code(), Some(1), "what taskkill also leaves");
    }
}
