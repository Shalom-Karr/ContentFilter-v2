//! Decides which proxy browsers use, so nobody can point one at a proxy that goes around the filter.

use serde_json::{Map, Value};
use tracing::warn;
use windows::core::HSTRING;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteKeyValueW, RegDeleteKeyW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
};

use super::PROXY_ADDR;
use crate::registry::guard::{create_and_write_dword, create_and_write_string, read_dword, read_string, RegError};
use crate::registry::{CHROMIUM, FIREFOX};

const LOCAL_NETWORK: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local";

const WINDOWS: &str = r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
/// Makes Windows ignore each user's own proxy settings and setup script.
const PER_USER: &str = "ProxySettingsPerUser";

/// Notes which values were not there before us and look the same when others set them. Only SYSTEM can
/// change this key, and Windows deletes it together with the service.
const OURS: &str = r"SYSTEM\CurrentControlSet\Services\ContentFilterAgent\BrowserPolicies";

fn bypass_list() -> String {
    format!("<local>,{LOCAL_NETWORK}")
}

/// No proxy of ours, and nobody can choose one in a browser. A proxy set by another product's policy stays:
/// standard users cannot change that either. Without one, browsers use the Windows setting, which standard
/// users cannot change while the filter is installed.
pub fn lock_proxy() {
    if let Err(e) = lock_in(HKEY_LOCAL_MACHINE) {
        warn!("Could not lock the proxy settings: {e}");
    }
}

fn lock_in(hive: HKEY) -> Result<(), RegError> {
    create_and_write_dword(hive, WINDOWS, PER_USER, 0)?;
    for key in CHROMIUM {
        if !is_locked_by_others(hive, key) {
            // Chromium ignores all of these if one does not fit the mode, and then anyone can choose a proxy.
            for name in ["ProxyServer", "ProxyPacUrl", "ProxyBypassList"] {
                delete(hive, key, name);
            }
            create_and_write_string(hive, key, "ProxyMode", "system")?;
        }
    }
    for key in FIREFOX {
        let proxy = format!(r"{key}\Proxy");
        remove_firefox_proxy(hive, key);
        let mode = read_string(hive, &proxy, "Mode");
        if !mode.is_some_and(|mode| ["none", "system", "manual", "autoDetect", "autoConfig"].contains(&mode.as_str())) {
            create_and_write_string(hive, &proxy, "Mode", "system")?;
        }
        write_noted(hive, &proxy, "Locked")?;
    }
    Ok(())
}

pub fn use_proxy() {
    if let Err(e) = use_in(HKEY_LOCAL_MACHINE) {
        warn!("Could not set the browser proxy: {e}");
    }
}

fn use_in(hive: HKEY) -> Result<(), RegError> {
    create_and_write_dword(hive, WINDOWS, PER_USER, 0)?;
    for key in CHROMIUM {
        // Would make Chromium ignore the values below.
        delete(hive, key, "ProxyPacUrl");
        create_and_write_string(hive, key, "ProxyMode", "fixed_servers")?;
        create_and_write_string(hive, key, "ProxyServer", PROXY_ADDR)?;
        create_and_write_string(hive, key, "ProxyBypassList", &bypass_list())?;
    }
    for key in FIREFOX {
        let proxy = format!(r"{key}\Proxy");
        create_and_write_string(hive, &proxy, "Mode", "manual")?;
        create_and_write_string(hive, &proxy, "HTTPProxy", PROXY_ADDR)?;
        create_and_write_string(hive, &proxy, "Passthrough", LOCAL_NETWORK)?;
        create_and_write_dword(hive, &proxy, "UseHTTPProxyForAllProtocols", 1)?;
        write_noted(hive, &proxy, "Locked")?;
        write_noted(hive, &format!(r"{key}\Certificates"), "ImportEnterpriseRoots")?;
    }
    Ok(())
}

/// Whether a policy that is not ours already decides the proxy. Follows Chromium's proxy_policy_handler.cc.
fn is_locked_by_others(hive: HKEY, key: &str) -> bool {
    let mut policy = Map::new();
    for name in ["ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxyBypassList"] {
        policy.extend(read_string(hive, key, name).map(|text| (name.to_string(), Value::from(text))));
    }
    policy.extend(read_dword(hive, key, "ProxyServerMode").map(|number| ("ProxyServerMode".to_string(), Value::from(number))));
    if policy.is_empty() {
        let all_in_one = read_string(hive, key, "ProxySettings");
        policy = all_in_one.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
    }
    let text = |name: &str| policy.get(name).and_then(Value::as_str).filter(|text| !text.is_empty());
    let (server, script, bypass) = (text("ProxyServer"), text("ProxyPacUrl"), text("ProxyBypassList"));
    let mode = text("ProxyMode").or(match policy.get("ProxyServerMode").and_then(Value::as_u64) {
        Some(0) => Some("direct"),
        Some(1) => Some("auto_detect"),
        Some(2) if script.is_some() => Some("pac_script"),
        Some(2) => Some("fixed_servers"),
        Some(3) => Some("system"),
        _ => None,
    });
    match mode {
        Some("direct" | "auto_detect" | "system") => server.is_none() && script.is_none() && bypass.is_none(),
        Some("fixed_servers") => server.is_some_and(|server| server != PROXY_ADDR) && script.is_none(),
        Some("pac_script") => script.is_some() && server.is_none() && bypass.is_none(),
        _ => false,
    }
}

/// Takes our proxy out of Firefox, and leaves what others set.
fn remove_firefox_proxy(hive: HKEY, key: &str) -> bool {
    let proxy = format!(r"{key}\Proxy");
    let mut ok = true;
    if read_string(hive, &proxy, "HTTPProxy").as_deref() == Some(PROXY_ADDR) {
        if read_string(hive, &proxy, "Passthrough").as_deref() == Some(LOCAL_NETWORK) {
            ok &= delete(hive, &proxy, "Passthrough");
        }
        for name in ["Mode", "UseHTTPProxyForAllProtocols", "HTTPProxy"] {
            ok &= delete(hive, &proxy, name);
        }
    }
    let certificates = format!(r"{key}\Certificates");
    ok &= delete_noted(hive, &certificates, "ImportEnterpriseRoots");
    delete_if_empty(hive, &certificates);
    ok
}

/// For uninstall. Returns true if none of our proxy settings are left.
pub fn cleanup() -> bool {
    cleanup_in(HKEY_LOCAL_MACHINE)
}

fn cleanup_in(hive: HKEY) -> bool {
    let mut ok = delete(hive, WINDOWS, PER_USER);
    for key in CHROMIUM {
        let is_ours = read_string(hive, key, "ProxyServer").as_deref() == Some(PROXY_ADDR);
        if is_ours {
            ok &= delete(hive, key, "ProxyServer") & delete(hive, key, "ProxyBypassList");
        }
        if is_ours || read_string(hive, key, "ProxyMode").as_deref() == Some("system") {
            ok &= delete(hive, key, "ProxyMode");
        }
    }
    for key in FIREFOX {
        let proxy = format!(r"{key}\Proxy");
        ok &= remove_firefox_proxy(hive, key);
        // Versions up to 0.5.0 made no notes, but always wrote both values.
        if read_string(hive, &proxy, "Mode").is_none_or(|mode| mode == "system") {
            ok &= delete(hive, &proxy, "Mode") & delete(hive, &proxy, "Locked");
        }
        ok &= delete_noted(hive, &proxy, "Locked");
        delete_if_empty(hive, &proxy);
    }
    ok
}

/// Sets a value to 1, and notes it if it was not 1 already.
fn write_noted(hive: HKEY, key: &str, name: &str) -> Result<(), RegError> {
    if create_and_write_dword(hive, key, name, 1)? {
        create_and_write_dword(hive, OURS, &format!(r"{key}\{name}"), 1)?;
    }
    Ok(())
}

fn delete_noted(hive: HKEY, key: &str, name: &str) -> bool {
    let note = format!(r"{key}\{name}");
    if read_dword(hive, OURS, &note).is_none() {
        return true;
    }
    let ok = delete(hive, key, name);
    // At uninstall this is refused, and the note goes with the service.
    delete(hive, OURS, &note);
    ok
}

/// Returns true if the value is not there any more.
fn delete(hive: HKEY, key: &str, name: &str) -> bool {
    let result: WIN32_ERROR = unsafe { RegDeleteKeyValueW(hive, &HSTRING::from(key), &HSTRING::from(name)) };
    result.is_ok() || result == ERROR_FILE_NOT_FOUND
}

fn delete_if_empty(hive: HKEY, key: &str) {
    let name = HSTRING::from(key);
    let (mut opened, mut keys, mut values) = (HKEY::default(), 0, 0);
    unsafe {
        if RegOpenKeyExW(hive, &name, 0, KEY_READ, &mut opened).is_err() {
            return;
        }
        let counted = RegQueryInfoKeyW(
            opened, windows::core::PWSTR::null(), None, None, Some(&mut keys), None, None, Some(&mut values), None, None, None, None,
        );
        let _ = RegCloseKey(opened);
        if counted.is_ok() && keys == 0 && values == 0 {
            let _ = RegDeleteKeyW(hive, &name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::guard::tests::PrivateHive;

    const CHROME: &str = CHROMIUM[0];
    const EDGE: &str = CHROMIUM[1];

    fn set(hive: HKEY, key: &str, values: &[(&str, &str)]) {
        for (name, text) in values {
            create_and_write_string(hive, key, name, text).unwrap();
        }
    }

    fn texts(hive: HKEY, key: &str, names: &[&str]) -> Vec<Option<String>> {
        names.iter().map(|name| read_string(hive, key, name)).collect()
    }

    #[test]
    fn the_proxy_of_another_product_stays_while_page_checking_is_off() {
        let test = PrivateHive::new("proxy-others");
        let hive = test.key;
        let firefox = format!(r"{}\Proxy", FIREFOX[0]);
        let certificates = format!(r"{}\Certificates", FIREFOX[0]);
        set(hive, CHROME, &[("ProxyMode", "fixed_servers"), ("ProxyServer", "proxy.example:8080"), ("ProxyBypassList", ".example")]);
        set(hive, EDGE, &[("ProxySettings", r#"{"ProxyMode":"pac_script","ProxyPacUrl":"https://proxy.example/a.pac"}"#)]);
        set(hive, &firefox, &[("Mode", "manual"), ("HTTPProxy", "proxy.example:8080")]);
        set(hive, &format!(r"{certificates}\Install"), &[("1", "other.crt")]);
        create_and_write_dword(hive, &certificates, "ImportEnterpriseRoots", 1).unwrap();

        let is_untouched = || {
            assert_eq!(texts(hive, CHROME, &["ProxyMode", "ProxyServer", "ProxyBypassList"]), ["fixed_servers", "proxy.example:8080", ".example"].map(|t| Some(t.into())));
            assert_eq!(texts(hive, EDGE, &["ProxyMode"]), [None]);
            assert_eq!(texts(hive, &firefox, &["Mode", "HTTPProxy"]), ["manual", "proxy.example:8080"].map(|t| Some(t.into())));
            assert_eq!(read_dword(hive, &certificates, "ImportEnterpriseRoots"), Some(1));
            assert!(read_string(hive, &format!(r"{certificates}\Install"), "1").is_some());
        };
        lock_in(hive).unwrap();
        is_untouched();
        assert_eq!(read_dword(hive, &firefox, "Locked"), Some(1), "or users could choose another one in Firefox");
        assert!(cleanup_in(hive));
        is_untouched();
        assert_eq!(read_dword(hive, &firefox, "Locked"), None);

        // Turned on it wins, and turned off again it still leaves the certificates alone.
        use_in(hive).unwrap();
        lock_in(hive).unwrap();
        assert_eq!(texts(hive, CHROME, &["ProxyMode", "ProxyServer"]), [Some("system".into()), None]);
        assert_eq!(read_dword(hive, &certificates, "ImportEnterpriseRoots"), Some(1));
    }

    #[test]
    fn nobody_can_choose_a_proxy_when_no_policy_decides_it() {
        for values in [
            &[][..],
            // Chromium ignores each of these, so users could choose.
            &[("ProxyServer", "proxy.example:8080")],
            &[("ProxyMode", "fixed_servers")],
            &[("ProxyMode", "system"), ("ProxyServer", "proxy.example:8080")],
            &[("ProxyMode", "fixed_servers"), ("ProxyServer", "a.example:1"), ("ProxyPacUrl", "https://a.example/a.pac")],
            &[("ProxyMode", "anything")],
            &[("ProxySettings", r#"{"ProxyMode":"fixed_servers"}"#)],
            &[("ProxySettings", "not json")],
        ] {
            let test = PrivateHive::new("proxy-free");
            set(test.key, CHROME, values);
            lock_in(test.key).unwrap();
            let now = texts(test.key, CHROME, &["ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxyBypassList"]);
            assert_eq!(now, [Some("system".into()), None, None, None], "{values:?}");
            let firefox = format!(r"{}\Proxy", FIREFOX[0]);
            assert_eq!((texts(test.key, &firefox, &["Mode"]), read_dword(test.key, &firefox, "Locked")), (vec![Some("system".into())], Some(1)));
        }
    }

    #[test]
    fn nothing_of_ours_is_left_after_turning_off_and_uninstall() {
        let test = PrivateHive::new("proxy-ours");
        let hive = test.key;
        let firefox = format!(r"{}\Proxy", FIREFOX[0]);
        let certificates = format!(r"{}\Certificates", FIREFOX[0]);
        use_in(hive).unwrap();
        assert_eq!(texts(hive, CHROME, &["ProxyMode", "ProxyServer"]), ["fixed_servers", PROXY_ADDR].map(|t| Some(t.into())));
        assert_eq!(read_dword(hive, &certificates, "ImportEnterpriseRoots"), Some(1));
        lock_in(hive).unwrap();
        assert_eq!(texts(hive, &firefox, &["Mode", "HTTPProxy", "Passthrough"]), [Some("system".into()), None, None]);
        let exists = |key: &str| unsafe {
            let mut opened = HKEY::default();
            RegOpenKeyExW(hive, &HSTRING::from(key), 0, KEY_READ, &mut opened).is_ok() && RegCloseKey(opened).is_ok()
        };
        assert!(!exists(&certificates) && exists(&firefox));
        for on in [true, false] {
            if on {
                use_in(hive).unwrap();
            } else {
                lock_in(hive).unwrap();
            }
            assert!(cleanup_in(hive));
            assert_eq!(texts(hive, CHROME, &["ProxyMode", "ProxyServer", "ProxyBypassList"]), [None, None, None]);
            assert!(!exists(&firefox) && !exists(&certificates));
        }
    }
}
