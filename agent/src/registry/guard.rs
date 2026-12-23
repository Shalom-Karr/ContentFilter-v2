use std::fmt;
use std::fs;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tracing::{error, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::*;

const HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";
const POLL_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub(crate) struct RegError(WIN32_ERROR);

impl fmt::Display for RegError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Registry error: {}", self.0 .0)
    }
}

impl std::error::Error for RegError {}

pub struct RegistryGuard {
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
        let hosts_data = fs::read(HOSTS_PATH).unwrap_or_default();
        let hosts_hash = sha256_bytes(&hosts_data);

        enforce_browser_policies();

        info!(
            "Registry baseline captured: hosts_hash={}",
            &hosts_hash[..16],
        );

        Ok(Self {
            hosts_hash,
            hosts_backup: hosts_data,
        })
    }

    pub async fn run(&self, shutdown_rx: &mut watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(POLL_INTERVAL);

        loop {
            tokio::select! {
                _ = interval.tick() => {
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

// --- Utilities ---

fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn create_and_write_string(hive: HKEY, subkey: &str, value_name: &str, data: &str) -> Result<(), RegError> {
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

pub(crate) fn create_and_write_dword(hive: HKEY, subkey: &str, value_name: &str, data: u32) -> Result<(), RegError> {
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
