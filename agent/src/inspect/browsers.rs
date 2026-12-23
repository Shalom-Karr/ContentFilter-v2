//! Points managed browsers at the inspection proxy, and undoes it.

use tracing::warn;
use windows::core::HSTRING;
use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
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

pub fn use_proxy() {
    let write = || -> Result<(), RegError> {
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

/// Returns true if no browser is left pointing at the proxy.
pub fn stop_proxy() -> bool {
    let mut ok = true;
    let mut check = |result: windows::Win32::Foundation::WIN32_ERROR| {
        ok &= result.is_ok() || result == ERROR_FILE_NOT_FOUND;
    };
    unsafe {
        for key in CHROMIUM {
            for value in ["ProxyMode", "ProxyServer", "ProxyBypassList"] {
                check(RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(key), &HSTRING::from(value)));
            }
        }
        for key in FIREFOX {
            for part in ["Proxy", "Certificates"] {
                check(RegDeleteTreeW(HKEY_LOCAL_MACHINE, &HSTRING::from(format!(r"{key}\{part}"))));
            }
        }
    }
    ok
}
