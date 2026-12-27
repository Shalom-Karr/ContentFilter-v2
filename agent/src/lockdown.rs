//! Only SYSTEM may change the filter's folders and services. An accepted uninstall code lifts this.
//! An administrator can still take ownership; a standard Windows account is the real barrier.

use tracing::error;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    LocalFree, BOOL, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST, HLOCAL, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SE_OBJECT_TYPE, SE_REGISTRY_KEY, SE_SERVICE,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::System::Registry::{RegDeleteTreeW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_SZ};

const SERVICES: [&str; 2] = ["ContentFilterAgent", "ContentFilterWatchdog"];
const DATA_DIR: &str = r"C:\ProgramData\ContentFilter";
const PROGRAM_DIR: &str = r"C:\Program Files\ShalomKarr Filter";

// OW (owner rights) takes away the owner's built-in right to change permissions.
const DATA_LOCKED: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;RC;;;OW)";
const DATA_OPEN: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const PROGRAM_LOCKED: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;RC;;;OW)";
const PROGRAM_OPEN: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
// Administrators and users may look at the services, and administrators may start them.
const SERVICE_LOCKED: &str =
    "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;RC;;;OW)";
const SERVICE_OPEN: &str =
    "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)";
/// Stays in place at uninstall: Windows deletes the key as SYSTEM together with the service.
const SERVICE_KEY: &str = "D:P(A;CI;KA;;;SY)(A;CI;KR;;;BA)(A;CI;KR;;;AU)(A;CI;RC;;;OW)";

/// A damaged filter may lack a folder or service. What is not there needs no permissions.
fn is_missing(e: &windows::core::Error) -> bool {
    [ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST].contains(&WIN32_ERROR::from_error(e).unwrap_or_default())
}

fn set_permissions(name: &str, kind: SE_OBJECT_TYPE, sddl: &str) -> bool {
    let apply = || unsafe {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut descriptor, None)?;
        let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let result = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted).and_then(|()| {
            let what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
            let name = HSTRING::from(name);
            SetNamedSecurityInfoW(PCWSTR(name.as_ptr()), kind, what, PSID::default(), PSID::default(), Some(dacl), None).ok()
        });
        let _ = LocalFree(HLOCAL(descriptor.0));
        result
    };
    match apply() {
        Err(e) if !is_missing(&e) => {
            error!(%e, name, "Could not set permissions");
            false
        }
        _ => true,
    }
}

/// Windows starts only listed services in Safe Mode, and there would be no filter without them.
fn safe_mode_key(service: &str) -> HSTRING {
    HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Control\SafeBoot\Network\{service}"))
}

pub fn run_in_safe_mode() {
    let kind: Vec<u8> = "Service\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    for name in SERVICES {
        let result = unsafe {
            RegSetKeyValueW(HKEY_LOCAL_MACHINE, &safe_mode_key(name), None, REG_SZ.0, Some(kind.as_ptr().cast()), kind.len() as u32)
        };
        if result.is_err() {
            error!(?result, name, "The filter will not run in Safe Mode");
        }
    }
}

/// Returns true if nothing of ours is left there.
pub fn leave_safe_mode() -> bool {
    SERVICES.iter().all(|name| {
        let result = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, &safe_mode_key(name)) };
        result.is_ok() || result == ERROR_FILE_NOT_FOUND
    })
}

fn set_all(data: &str, program: &str, service: &str) -> bool {
    let mut ok = set_permissions(DATA_DIR, SE_FILE_OBJECT, data);
    ok &= set_permissions(PROGRAM_DIR, SE_FILE_OBJECT, program);
    for name in SERVICES {
        ok &= set_permissions(name, SE_SERVICE, service);
    }
    ok
}

pub fn lock() -> bool {
    let mut ok = set_all(DATA_LOCKED, PROGRAM_LOCKED, SERVICE_LOCKED);
    for name in SERVICES {
        let key = format!(r"MACHINE\SYSTEM\CurrentControlSet\Services\{name}");
        ok &= set_permissions(&key, SE_REGISTRY_KEY, SERVICE_KEY);
    }
    ok
}

pub fn unlock() -> bool {
    set_all(DATA_OPEN, PROGRAM_OPEN, SERVICE_OPEN)
}

/// For uninstall, after the services have stopped. Setup calls this itself, so it also works when the agent's
/// program is damaged. Returns true if the network, certificates and proxy no longer have anything of ours.
pub fn cleanup() -> bool {
    clean(false)
}

/// For a PC whose filter an older setup program has removed without knowing everything of it.
pub fn cleanup_after_uninstall() -> bool {
    clean(true)
}

fn clean(after_uninstall: bool) -> bool {
    use crate::{blockpage, dns, inspect, wfp};
    let ok = [dns::netcfg::cleanup(), wfp::manager::cleanup(), blockpage::tls::remove_ca_from_store(), inspect::cleanup(after_uninstall), leave_safe_mode()];
    ok.iter().all(|done| *done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_missing_does_not_stop_the_unlocking_and_what_is_refused_does() {
        let missing = std::env::temp_dir().join(format!("filter-none-{}", std::process::id()));
        assert!(set_permissions(missing.to_str().unwrap(), SE_FILE_OBJECT, DATA_OPEN));
        assert!(set_permissions(missing.join("deeper").to_str().unwrap(), SE_FILE_OBJECT, DATA_OPEN));
        assert!(set_permissions("ContentFilterNoSuchService", SE_SERVICE, SERVICE_OPEN));
        assert!(!set_permissions(missing.to_str().unwrap(), SE_FILE_OBJECT, "not permissions"));
    }
}
