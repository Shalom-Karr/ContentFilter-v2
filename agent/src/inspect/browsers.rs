//! Decides which proxy browsers use, so nobody can point one at a proxy that goes around the filter.

use tracing::warn;
use windows::core::HSTRING;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Registry::{RegDeleteKeyValueW, RegDeleteTreeW, HKEY_LOCAL_MACHINE};

use super::PROXY_ADDR;
use crate::registry::guard::{create_and_write_dword, create_and_write_string, RegError};

const CHROMIUM: [&str; 5] = [
    r"SOFTWARE\Policies\Google\Chrome",
    r"SOFTWARE\Policies\Microsoft\Edge",
    r"SOFTWARE\Policies\BraveSoftware\Brave",
    r"SOFTWARE\Policies\Vivaldi",
    r"SOFTWARE\Policies\Opera Software\Opera",
];
const FIREFOX: [&str; 2] = [r"SOFTWARE\Policies\Mozilla\Firefox", r"SOFTWARE\Policies\Zen\Zen"];
const LOCAL_NETWORK: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local";

const WINDOWS: &str = r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
/// Makes Windows ignore each user's own proxy settings and setup script.
const PER_USER: &str = "ProxySettingsPerUser";

/// The Windows setting only, which standard users cannot change while the filter is installed.
pub fn lock_proxy() {
    remove(&["ProxyServer", "ProxyBypassList"], &["Certificates"]);
    let write = || -> Result<(), RegError> {
        create_and_write_dword(HKEY_LOCAL_MACHINE, WINDOWS, PER_USER, 0)?;
        for key in CHROMIUM {
            create_and_write_string(HKEY_LOCAL_MACHINE, key, "ProxyMode", "system")?;
        }
        for key in FIREFOX {
            let proxy = format!(r"{key}\Proxy");
            create_and_write_string(HKEY_LOCAL_MACHINE, &proxy, "Mode", "system")?;
            create_and_write_dword(HKEY_LOCAL_MACHINE, &proxy, "Locked", 1)?;
        }
        Ok(())
    };
    if let Err(e) = write() {
        warn!("Could not lock the proxy settings: {e}");
    }
}

pub fn use_proxy() {
    let write = || -> Result<(), RegError> {
        create_and_write_dword(HKEY_LOCAL_MACHINE, WINDOWS, PER_USER, 0)?;
        for key in CHROMIUM {
            create_and_write_string(HKEY_LOCAL_MACHINE, key, "ProxyMode", "fixed_servers")?;
            create_and_write_string(HKEY_LOCAL_MACHINE, key, "ProxyServer", PROXY_ADDR)?;
            create_and_write_string(HKEY_LOCAL_MACHINE, key, "ProxyBypassList", &format!("<local>,{LOCAL_NETWORK}"))?;
        }
        for key in FIREFOX {
            let proxy = format!(r"{key}\Proxy");
            create_and_write_string(HKEY_LOCAL_MACHINE, &proxy, "Mode", "manual")?;
            create_and_write_string(HKEY_LOCAL_MACHINE, &proxy, "HTTPProxy", PROXY_ADDR)?;
            create_and_write_string(HKEY_LOCAL_MACHINE, &proxy, "Passthrough", LOCAL_NETWORK)?;
            create_and_write_dword(HKEY_LOCAL_MACHINE, &proxy, "UseHTTPProxyForAllProtocols", 1)?;
            create_and_write_dword(HKEY_LOCAL_MACHINE, &proxy, "Locked", 1)?;
            create_and_write_dword(HKEY_LOCAL_MACHINE, &format!(r"{key}\Certificates"), "ImportEnterpriseRoots", 1)?;
        }
        Ok(())
    };
    if let Err(e) = write() {
        warn!("Could not set the browser proxy: {e}");
    }
}

/// For uninstall. Returns true if none of our proxy settings are left.
pub fn cleanup() -> bool {
    let windows = unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(WINDOWS), &HSTRING::from(PER_USER)) };
    remove(&["ProxyMode", "ProxyServer", "ProxyBypassList"], &["Proxy", "Certificates"]) & gone(windows)
}

fn gone(result: WIN32_ERROR) -> bool {
    result.is_ok() || result == ERROR_FILE_NOT_FOUND
}

fn remove(chromium_values: &[&str], firefox_keys: &[&str]) -> bool {
    let mut ok = true;
    unsafe {
        for key in CHROMIUM {
            for value in chromium_values {
                ok &= gone(RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(key), &HSTRING::from(*value)));
            }
        }
        for key in FIREFOX {
            for part in firefox_keys {
                ok &= gone(RegDeleteTreeW(HKEY_LOCAL_MACHINE, &HSTRING::from(format!(r"{key}\{part}"))));
            }
        }
    }
    ok
}
