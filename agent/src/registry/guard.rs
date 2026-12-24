use std::fmt;
use std::fs;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::{watch, Notify};
use tracing::{error, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::*;

use super::changes::{self, LOOK_ANYWAY, SETTLE};
use super::{CHROMIUM, FIREFOX};

const HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";
const HOSTS_INTERVAL: Duration = Duration::from_secs(3);
static POLICIES_CHANGED: Notify = Notify::const_new();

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
        let mut hosts = tokio::time::interval(HOSTS_INTERVAL);
        let mut policies = tokio::time::interval(LOOK_ANYWAY);
        changes::follow(r"SOFTWARE\Policies", &POLICIES_CHANGED);

        loop {
            tokio::select! {
                _ = hosts.tick() => self.check_hosts(),
                _ = policies.tick() => enforce_browser_policies(),
                _ = POLICIES_CHANGED.notified() => {
                    tokio::time::sleep(SETTLE).await;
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

/// Returns whether anything had to be written.
pub(crate) fn create_and_write_string(hive: HKEY, subkey: &str, value_name: &str, data: &str) -> Result<bool, RegError> {
    let bytes: Vec<u8> = to_wide(data).into_iter().flat_map(u16::to_le_bytes).collect();
    write_if_different(hive, subkey, value_name, REG_SZ, &bytes)
}

/// Returns whether anything had to be written.
pub(crate) fn create_and_write_dword(hive: HKEY, subkey: &str, value_name: &str, data: u32) -> Result<bool, RegError> {
    write_if_different(hive, subkey, value_name, REG_DWORD, &data.to_le_bytes())
}

/// The text or number of a value. None if there is none, or it is of another type.
pub(crate) fn read_string(hive: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let bytes = read(hive, subkey, value_name, RRF_RT_REG_SZ)?;
    let text: Vec<u16> = bytes.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
    Some(String::from_utf16_lossy(&text).trim_end_matches('\0').to_string())
}

pub(crate) fn read_dword(hive: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    read(hive, subkey, value_name, RRF_RT_REG_DWORD)?.try_into().ok().map(u32::from_le_bytes)
}

fn read(hive: HKEY, subkey: &str, value_name: &str, kind: REG_ROUTINE_FLAGS) -> Option<Vec<u8>> {
    let (subkey, value_name) = (to_wide(subkey), to_wide(value_name));
    let get = |data: Option<*mut std::ffi::c_void>, size: &mut u32| unsafe {
        RegGetValueW(hive, PCWSTR(subkey.as_ptr()), PCWSTR(value_name.as_ptr()), kind, None, data, Some(size)).ok().ok()
    };
    let mut size = 0;
    get(None, &mut size)?;
    let mut data = vec![0u8; size as usize];
    get(Some(data.as_mut_ptr().cast()), &mut size)?;
    data.truncate(size as usize);
    Some(data)
}

fn write_if_different(hive: HKEY, subkey: &str, value_name: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> Result<bool, RegError> {
    let (subkey, value_name) = (to_wide(subkey), to_wide(value_name));
    let (subkey, value_name) = (PCWSTR(subkey.as_ptr()), PCWSTR(value_name.as_ptr()));
    // A longer value does not fit, which fails the read and so counts as different.
    let mut current = vec![0u8; data.len()];
    let mut size = current.len() as u32;
    let mut current_kind = REG_VALUE_TYPE::default();
    unsafe {
        let read = RegGetValueW(
            hive,
            subkey,
            value_name,
            RRF_RT_ANY | RRF_NOEXPAND,
            Some(&mut current_kind),
            Some(current.as_mut_ptr().cast()),
            Some(&mut size),
        );
        if read.is_ok() && current_kind == kind && current[..size as usize] == *data {
            return Ok(false);
        }
        // Opens and closes the key by itself, and creates it if needed.
        win32_ok(RegSetKeyValueW(hive, subkey, value_name, kind.0, Some(data.as_ptr().cast()), data.len() as u32))?;
    }
    Ok(true)
}

fn enforce_browser_policies() {
    let mut written = Vec::new();
    let mut note = |policy: String, result: Result<bool, RegError>| match result {
        Ok(true) => written.push(policy),
        Ok(false) => {}
        Err(e) => warn!("Failed to set {policy}: {e}"),
    };
    for key in CHROMIUM {
        let result = create_and_write_string(HKEY_LOCAL_MACHINE, key, "DnsOverHttpsMode", "off");
        note(format!(r"{key}\DnsOverHttpsMode"), result);
    }
    for key in FIREFOX {
        let key = format!(r"{key}\DNSOverHTTPS");
        for (name, value) in [("Enabled", 0), ("Locked", 1)] {
            note(format!(r"{key}\{name}"), create_and_write_dword(HKEY_LOCAL_MACHINE, &key, name, value));
        }
    }
    if !written.is_empty() {
        info!(?written, "Browser DoH policies set");
    }
}

fn log_bypass(attempt_type: &str, details: &str) {
    if let Some(logger) = crate::logging::logger() {
        logger.log_bypass_attempt(attempt_type, details, true);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A registry file that only this process sees, not the PC's registry.
    pub struct PrivateHive {
        pub key: HKEY,
        file: std::path::PathBuf,
    }

    impl PrivateHive {
        pub fn new(name: &str) -> Self {
            let file = std::env::temp_dir().join(format!("{name}-test-{}.hiv", std::process::id()));
            let mut key = HKEY::default();
            let path = windows::core::HSTRING::from(file.as_path());
            unsafe { RegLoadAppKeyW(&path, &mut key, KEY_ALL_ACCESS.0, REG_PROCESS_APPKEY, 0).ok().unwrap() };
            Self { key, file }
        }
    }

    impl Drop for PrivateHive {
        fn drop(&mut self) {
            let _ = unsafe { RegCloseKey(self.key) };
            for end in ["", ".LOG1", ".LOG2"] {
                let _ = fs::remove_file(format!("{}{end}", self.file.display()));
            }
        }
    }

    #[test]
    fn writes_only_what_differs_and_creates_missing_keys() {
        let hive = PrivateHive::new("guard");
        let text = |data| create_and_write_string(hive.key, r"Policies\Maker\Browser", "Mode", data).unwrap();
        assert!(text("off"));
        assert!(!text("off"), "the same text again is not a change");
        assert!(text("on") && text("automatic") && text("off") && !text("off"));
        let number = |data| create_and_write_dword(hive.key, r"Policies\Maker\Browser", "Mode", data).unwrap();
        assert!(number(1), "another type is a change");
        assert!(!number(1) && number(0));
    }
}
