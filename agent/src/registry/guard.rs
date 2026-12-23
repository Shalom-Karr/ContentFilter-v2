use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tracing::{error, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::*;

const HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";
const POLL_INTERVAL: Duration = Duration::from_secs(3);

const TCPIP_INTERFACES_PATH: &str =
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
const INTERNET_SETTINGS_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[derive(Debug)]
struct RegError(WIN32_ERROR);

impl fmt::Display for RegError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Registry error: {}", self.0 .0)
    }
}

impl std::error::Error for RegError {}

#[derive(Clone, Debug)]
struct DnsBaseline {
    nameservers: HashMap<String, String>,
}

#[derive(Clone, Debug)]
struct ProxyBaseline {
    proxy_enable: u32,
    proxy_server: String,
}

pub struct RegistryGuard {
    dns_baseline: DnsBaseline,
    proxy_baseline: ProxyBaseline,
    hosts_hash: String,
    hosts_backup: Vec<u8>,
}

fn win32_ok(err: WIN32_ERROR) -> Result<(), RegError> {
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(RegError(err))
    }
}

impl RegistryGuard {
    pub fn capture_baseline() -> Result<Self, Box<dyn std::error::Error>> {
        let dns_baseline = capture_dns_baseline()?;
        let proxy_baseline = capture_proxy_baseline()?;

        let hosts_data = fs::read(HOSTS_PATH).unwrap_or_default();
        let hosts_hash = sha256_bytes(&hosts_data);

        enforce_browser_policies();

        info!(
            "Registry baseline captured: {} DNS interfaces, proxy_enable={}, hosts_hash={}",
            dns_baseline.nameservers.len(),
            proxy_baseline.proxy_enable,
            &hosts_hash[..16],
        );

        Ok(Self {
            dns_baseline,
            proxy_baseline,
            hosts_hash,
            hosts_backup: hosts_data,
        })
    }

    pub async fn run(&self, shutdown_rx: &mut watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(POLL_INTERVAL);

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    self.check_dns();
                    self.check_proxy();
                    self.check_hosts();
                    enforce_browser_policies();
                }
                _ = shutdown_rx.changed() => {
                    info!("Registry guard shutting down");
                    return;
                }
            }
        }
    }

    fn check_dns(&self) {
        let current = match capture_dns_baseline() {
            Ok(b) => b,
            Err(e) => {
                warn!("Failed to read DNS registry: {e}");
                return;
            }
        };

        for (iface, expected_value) in &self.dns_baseline.nameservers {
            let current_value = current.nameservers.get(iface);
            if current_value.map(|v| v.as_str()) != Some(expected_value.as_str()) {
                warn!(
                    "DNS tamper detected on interface {iface}: {:?} -> {:?}, reverting",
                    expected_value, current_value,
                );
                if let Err(e) = set_interface_nameserver(iface, expected_value) {
                    error!("Failed to revert DNS for {iface}: {e}");
                } else {
                    info!("Reverted DNS for interface {iface}");
                }
                log_bypass("dns_registry_tamper", &format!("interface={iface}"));
            }
        }
    }

    fn check_proxy(&self) {
        let current = match capture_proxy_baseline() {
            Ok(b) => b,
            Err(e) => {
                warn!("Failed to read proxy registry: {e}");
                return;
            }
        };

        if current.proxy_enable != self.proxy_baseline.proxy_enable {
            warn!(
                "Proxy enable tampered: {} -> {}, reverting",
                self.proxy_baseline.proxy_enable, current.proxy_enable
            );
            set_proxy_dword("ProxyEnable", self.proxy_baseline.proxy_enable);
            log_bypass(
                "proxy_enable_tamper",
                &format!(
                    "was={} now={}",
                    self.proxy_baseline.proxy_enable, current.proxy_enable
                ),
            );
        }

        if current.proxy_server != self.proxy_baseline.proxy_server {
            warn!(
                "Proxy server tampered: {:?} -> {:?}, reverting",
                self.proxy_baseline.proxy_server, current.proxy_server
            );
            set_proxy_string("ProxyServer", &self.proxy_baseline.proxy_server);
            log_bypass(
                "proxy_server_tamper",
                &format!(
                    "was={:?} now={:?}",
                    self.proxy_baseline.proxy_server, current.proxy_server
                ),
            );
        }
    }

    fn check_hosts(&self) {
        let data = match fs::read(HOSTS_PATH) {
            Ok(d) => d,
            Err(e) => {
                warn!("Failed to read hosts file: {e}");
                return;
            }
        };

        let hash = sha256_bytes(&data);
        if hash != self.hosts_hash {
            warn!("Hosts file tampered (hash mismatch), restoring backup");
            if let Err(e) = fs::write(HOSTS_PATH, &self.hosts_backup) {
                error!("Failed to restore hosts file: {e}");
            } else {
                info!("Hosts file restored");
            }
            log_bypass("hosts_file_tamper", &format!("new_hash={}", &hash[..16]));
        }
    }
}

// --- DNS registry helpers ---

fn capture_dns_baseline() -> Result<DnsBaseline, Box<dyn std::error::Error>> {
    let mut nameservers = HashMap::new();

    unsafe {
        let mut interfaces_key = HKEY::default();
        let subkey_wide = to_wide(TCPIP_INTERFACES_PATH);
        win32_ok(RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR::from_raw(subkey_wide.as_ptr()),
            0,
            KEY_READ,
            &mut interfaces_key,
        ))?;

        let mut index = 0u32;
        loop {
            let mut name_buf = vec![0u16; 256];
            let mut name_len = name_buf.len() as u32;

            let result = RegEnumKeyExW(
                interfaces_key,
                index,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            );

            if result == ERROR_NO_MORE_ITEMS {
                break;
            }
            if result != ERROR_SUCCESS {
                index += 1;
                continue;
            }

            let iface_name = wide_to_string(&name_buf[..name_len as usize]);

            let subkey_path = format!("{TCPIP_INTERFACES_PATH}\\{iface_name}");
            if let Ok(value) = read_reg_string(HKEY_LOCAL_MACHINE, &subkey_path, "NameServer") {
                if !value.is_empty() {
                    nameservers.insert(iface_name, value);
                }
            }

            index += 1;
        }

        let _ = RegCloseKey(interfaces_key);
    }

    Ok(DnsBaseline { nameservers })
}

fn set_interface_nameserver(iface: &str, value: &str) -> Result<(), RegError> {
    let subkey = format!("{TCPIP_INTERFACES_PATH}\\{iface}");
    write_reg_string(HKEY_LOCAL_MACHINE, &subkey, "NameServer", value)
}

// --- Proxy registry helpers ---

fn capture_proxy_baseline() -> Result<ProxyBaseline, Box<dyn std::error::Error>> {
    let proxy_enable =
        read_reg_dword(HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, "ProxyEnable").unwrap_or(0);
    let proxy_server =
        read_reg_string(HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, "ProxyServer")
            .unwrap_or_default();

    Ok(ProxyBaseline {
        proxy_enable,
        proxy_server,
    })
}

fn set_proxy_dword(name: &str, value: u32) {
    if let Err(e) = write_reg_dword(HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, name, value) {
        error!("Failed to revert proxy {name}: {e}");
    }
}

fn set_proxy_string(name: &str, value: &str) {
    if let Err(e) = write_reg_string(HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, name, value) {
        error!("Failed to revert proxy {name}: {e}");
    }
}

// --- Generic registry read/write ---

fn read_reg_string(hive: HKEY, subkey: &str, value_name: &str) -> Result<String, RegError> {
    unsafe {
        let mut key = HKEY::default();
        let subkey_wide = to_wide(subkey);
        win32_ok(RegOpenKeyExW(
            hive,
            PCWSTR::from_raw(subkey_wide.as_ptr()),
            0,
            KEY_READ,
            &mut key,
        ))?;

        let value_wide = to_wide(value_name);
        let mut data_type = REG_VALUE_TYPE::default();
        let mut data_size = 0u32;

        win32_ok(RegQueryValueExW(
            key,
            PCWSTR::from_raw(value_wide.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut data_size),
        ))?;

        let mut buffer = vec![0u8; data_size as usize];
        win32_ok(RegQueryValueExW(
            key,
            PCWSTR::from_raw(value_wide.as_ptr()),
            None,
            None,
            Some(buffer.as_mut_ptr()),
            Some(&mut data_size),
        ))?;

        let _ = RegCloseKey(key);

        let wide: &[u16] =
            std::slice::from_raw_parts(buffer.as_ptr() as *const u16, data_size as usize / 2);
        Ok(wide_to_string(wide))
    }
}

fn read_reg_dword(hive: HKEY, subkey: &str, value_name: &str) -> Result<u32, RegError> {
    unsafe {
        let mut key = HKEY::default();
        let subkey_wide = to_wide(subkey);
        win32_ok(RegOpenKeyExW(
            hive,
            PCWSTR::from_raw(subkey_wide.as_ptr()),
            0,
            KEY_READ,
            &mut key,
        ))?;

        let value_wide = to_wide(value_name);
        let mut value: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;

        win32_ok(RegQueryValueExW(
            key,
            PCWSTR::from_raw(value_wide.as_ptr()),
            None,
            None,
            Some(&mut value as *mut u32 as *mut u8),
            Some(&mut size),
        ))?;

        let _ = RegCloseKey(key);
        Ok(value)
    }
}

fn write_reg_string(hive: HKEY, subkey: &str, value_name: &str, data: &str) -> Result<(), RegError> {
    unsafe {
        let mut key = HKEY::default();
        let subkey_wide = to_wide(subkey);
        win32_ok(RegOpenKeyExW(
            hive,
            PCWSTR::from_raw(subkey_wide.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut key,
        ))?;

        let value_name_wide = to_wide(value_name);
        let data_wide = to_wide(data);
        let bytes: &[u8] = std::slice::from_raw_parts(
            data_wide.as_ptr() as *const u8,
            data_wide.len() * 2,
        );

        win32_ok(RegSetValueExW(
            key,
            PCWSTR::from_raw(value_name_wide.as_ptr()),
            0,
            REG_SZ,
            Some(bytes),
        ))?;

        let _ = RegCloseKey(key);
        Ok(())
    }
}

fn write_reg_dword(hive: HKEY, subkey: &str, value_name: &str, data: u32) -> Result<(), RegError> {
    unsafe {
        let mut key = HKEY::default();
        let subkey_wide = to_wide(subkey);
        win32_ok(RegOpenKeyExW(
            hive,
            PCWSTR::from_raw(subkey_wide.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut key,
        ))?;

        let value_name_wide = to_wide(value_name);
        let bytes = data.to_le_bytes();

        win32_ok(RegSetValueExW(
            key,
            PCWSTR::from_raw(value_name_wide.as_ptr()),
            0,
            REG_DWORD,
            Some(&bytes),
        ))?;

        let _ = RegCloseKey(key);
        Ok(())
    }
}

// --- Utilities ---

fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_to_string(wide: &[u16]) -> String {
    let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    OsString::from_wide(&wide[..len])
        .to_string_lossy()
        .into_owned()
}

fn create_and_write_string(hive: HKEY, subkey: &str, value_name: &str, data: &str) -> Result<(), RegError> {
    unsafe {
        let mut key = HKEY::default();
        let subkey_wide = to_wide(subkey);
        let mut disposition = REG_CREATE_KEY_DISPOSITION::default();
        win32_ok(RegCreateKeyExW(
            hive,
            PCWSTR::from_raw(subkey_wide.as_ptr()),
            0,
            windows::core::PWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut key,
            Some(&mut disposition),
        ))?;

        let value_name_wide = to_wide(value_name);
        let data_wide = to_wide(data);
        let bytes: &[u8] = std::slice::from_raw_parts(
            data_wide.as_ptr() as *const u8,
            data_wide.len() * 2,
        );

        win32_ok(RegSetValueExW(
            key,
            PCWSTR::from_raw(value_name_wide.as_ptr()),
            0,
            REG_SZ,
            Some(bytes),
        ))?;

        let _ = RegCloseKey(key);
        Ok(())
    }
}

fn create_and_write_dword(hive: HKEY, subkey: &str, value_name: &str, data: u32) -> Result<(), RegError> {
    unsafe {
        let mut key = HKEY::default();
        let subkey_wide = to_wide(subkey);
        let mut disposition = REG_CREATE_KEY_DISPOSITION::default();
        win32_ok(RegCreateKeyExW(
            hive,
            PCWSTR::from_raw(subkey_wide.as_ptr()),
            0,
            windows::core::PWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut key,
            Some(&mut disposition),
        ))?;

        let value_name_wide = to_wide(value_name);
        let bytes = data.to_le_bytes();

        win32_ok(RegSetValueExW(
            key,
            PCWSTR::from_raw(value_name_wide.as_ptr()),
            0,
            REG_DWORD,
            Some(&bytes),
        ))?;

        let _ = RegCloseKey(key);
        Ok(())
    }
}

fn enforce_browser_policies() {
    // Chrome
    if let Err(e) = create_and_write_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Google\Chrome",
        "DnsOverHttpsMode",
        "off",
    ) {
        warn!("Failed to set Chrome DoH policy: {e}");
    }

    // Edge
    if let Err(e) = create_and_write_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Edge",
        "DnsOverHttpsMode",
        "off",
    ) {
        warn!("Failed to set Edge DoH policy: {e}");
    }

    // Firefox
    if let Err(e) = create_and_write_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
        "Enabled",
        0,
    ) {
        warn!("Failed to set Firefox DoH Enabled policy: {e}");
    }
    if let Err(e) = create_and_write_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
        "Locked",
        1,
    ) {
        warn!("Failed to set Firefox DoH Locked policy: {e}");
    }

    // Brave
    if let Err(e) = create_and_write_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\BraveSoftware\Brave",
        "DnsOverHttpsMode",
        "off",
    ) {
        warn!("Failed to set Brave DoH policy: {e}");
    }

    // Vivaldi
    if let Err(e) = create_and_write_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Vivaldi",
        "DnsOverHttpsMode",
        "off",
    ) {
        warn!("Failed to set Vivaldi DoH policy: {e}");
    }

    // Opera
    if let Err(e) = create_and_write_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Opera Software\Opera",
        "DnsOverHttpsMode",
        "off",
    ) {
        warn!("Failed to set Opera DoH policy: {e}");
    }

    // Zen (Firefox-based)
    if let Err(e) = create_and_write_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Zen\Zen\DNSOverHTTPS",
        "Enabled",
        0,
    ) {
        warn!("Failed to set Zen DoH Enabled policy: {e}");
    }
    if let Err(e) = create_and_write_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Zen\Zen\DNSOverHTTPS",
        "Locked",
        1,
    ) {
        warn!("Failed to set Zen DoH Locked policy: {e}");
    }

    info!("Browser DoH policies enforced");
}

fn log_bypass(attempt_type: &str, details: &str) {
    if let Some(logger) = crate::logging::logger() {
        logger.log_bypass_attempt(attempt_type, details, true);
    }
}
