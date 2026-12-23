//! Only SYSTEM may change the filter's folders and services. An accepted uninstall code lifts this.
//! An administrator can still take ownership; a standard Windows account is the real barrier.

use tracing::error;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{LocalFree, BOOL, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SE_OBJECT_TYPE, SE_REGISTRY_KEY, SE_SERVICE,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID,
};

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
    apply().inspect_err(|e: &windows::core::Error| error!(%e, name, "Could not set permissions")).is_ok()
}

fn set_all(data: &str, program: &str, service: &str) -> bool {
    let mut ok = set_permissions(DATA_DIR, SE_FILE_OBJECT, data);
    ok &= set_permissions(PROGRAM_DIR, SE_FILE_OBJECT, program);
    for name in ["ContentFilterAgent", "ContentFilterWatchdog"] {
        ok &= set_permissions(name, SE_SERVICE, service);
    }
    ok
}

pub fn lock() -> bool {
    let mut ok = set_all(DATA_LOCKED, PROGRAM_LOCKED, SERVICE_LOCKED);
    for name in ["ContentFilterAgent", "ContentFilterWatchdog"] {
        let key = format!(r"MACHINE\SYSTEM\CurrentControlSet\Services\{name}");
        ok &= set_permissions(&key, SE_REGISTRY_KEY, SERVICE_KEY);
    }
    ok
}

pub fn unlock() -> bool {
    set_all(DATA_OPEN, PROGRAM_OPEN, SERVICE_OPEN)
}
