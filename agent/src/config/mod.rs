use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tracing::{info, warn};
use windows::core::{BSTR, VARIANT};
use windows::Win32::Foundation::RPC_E_TOO_LATE;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoInitializeSecurity, CoSetProxyBlanket,
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_DEFAULT,
    RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Wmi::{
    IWbemLocator, IWbemServices, WbemLocator, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY,
};

const CONFIG_DIR: &str = r"C:\ProgramData\ContentFilter";
const CONFIG_FILE: &str = "config.enc";
const PLAINTEXT_FILE: &str = "config.json";
const PBKDF2_ROUNDS: u32 = 600_000;
const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterConfig {
    pub device_id: String,
    pub account_id: String,
    pub api_endpoint: String,
    pub dns_upstream: String,
    pub categories: Vec<FilterCategory>,
    pub whitelisted_domains: Vec<String>,
    pub blacklisted_domains: Vec<String>,
    pub blocked_apps: Vec<String>,
    pub schedules: Vec<Schedule>,
    pub pin_hash: Option<String>,
    pub max_pause_minutes: u32,
    pub pin_permissions: Vec<String>,
    /// The manager's time zone: any user can change the PC's own.
    #[serde(default)]
    pub utc_offset_minutes: i32,
    #[serde(default = "on")]
    pub safe_search: bool,
    #[serde(default)]
    pub whitelist_only: bool,
    /// Nothing is blocked; what would have been is recorded. Only the dashboard can turn this on.
    /// Never saved: after a restart the PC blocks until the server says otherwise.
    #[serde(skip)]
    pub watch_only: bool,
    /// Changes when someone presses "Check for updates" on the dashboard.
    #[serde(default)]
    pub update_requested: Option<String>,
    #[serde(default)]
    pub inspect_https: bool,
    /// `host/path` starts.
    #[serde(default)]
    pub blocked_pages: Vec<String>,
    /// Any of `video`, `audio`, `images`, `programs`.
    #[serde(default)]
    pub blocked_files: Vec<String>,
    /// Sites the manager does not want inspected.
    #[serde(default)]
    pub private_sites: Vec<String>,
    #[serde(default)]
    pub device_token: String,
    #[serde(default)]
    pub revision: String,
}

#[derive(Debug, Clone, Default)]
pub struct PauseState {
    pub active: bool,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Hours without internet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Schedule {
    /// 0=Sun .. 6=Sat, the day the hours start on.
    pub days: Vec<u8>,
    /// Minutes after midnight. An end before the start means the next morning.
    pub start: u16,
    pub end: u16,
}

impl Schedule {
    fn covers(&self, day: u8, minute: u16) -> bool {
        if self.start < self.end {
            return self.days.contains(&day) && (self.start..self.end).contains(&minute);
        }
        let started_today = self.days.contains(&day) && minute >= self.start;
        let started_yesterday = self.days.contains(&((day + 6) % 7)) && minute < self.end;
        started_today || started_yesterday
    }
}

/// Why a site is blocked. A site on several lists is reported under the first of them here, so the order
/// matters: most harmful first, general topics last. Malware leads because the public adult, gambling and
/// social media lists repeat the whole malware list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FilterCategory {
    Malware,
    Adult,
    Gambling,
    Drugs,
    Violence,
    Proxy,
    Dating,
    Chat,
    SocialMedia,
    Gaming,
    Streaming,
    /// Blocked because it is a no-internet hour, not because of a list.
    OffHours,
    /// Blocked because only listed sites are allowed.
    NotListed,
    /// On the manager's own list of blocked sites.
    BlockedByManager,
}

fn on() -> bool {
    true
}

impl FilterConfig {
    pub fn safe_defaults() -> Self {
        Self {
            device_id: String::new(),
            account_id: String::new(),
            api_endpoint: "https://filter.shalomkarr.com".into(),
            dns_upstream: "1.1.1.3".into(),
            // Must match DEFAULT_CATEGORIES in workers/src/policy.ts: used offline and before the first sync.
            categories: vec![
                FilterCategory::Adult,
                FilterCategory::Gambling,
                FilterCategory::Malware,
                FilterCategory::Drugs,
                FilterCategory::Proxy,
                FilterCategory::Dating,
                FilterCategory::Violence,
            ],
            whitelisted_domains: Vec::new(),
            blacklisted_domains: Vec::new(),
            blocked_apps: Vec::new(),
            schedules: Vec::new(),
            pin_hash: None,
            max_pause_minutes: 0,
            pin_permissions: Vec::new(),
            utc_offset_minutes: 0,
            safe_search: true,
            whitelist_only: false,
            watch_only: false,
            update_requested: None,
            inspect_https: false,
            blocked_pages: Vec::new(),
            blocked_files: Vec::new(),
            private_sites: Vec::new(),
            device_token: String::new(),
            revision: String::new(),
        }
    }

    pub fn is_off_hours(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        use chrono::{Datelike, Timelike};
        let local = now + chrono::Duration::minutes(self.utc_offset_minutes as i64);
        let day = local.weekday().num_days_from_sunday() as u8;
        let minute = (local.hour() * 60 + local.minute()) as u16;
        self.schedules.iter().any(|s| s.covers(day, minute))
    }

    pub fn config_path() -> PathBuf {
        Path::new(CONFIG_DIR).join(CONFIG_FILE)
    }

    fn plaintext_path() -> PathBuf {
        Path::new(CONFIG_DIR).join(PLAINTEXT_FILE)
    }

    pub fn load() -> Result<Self, ConfigError> {
        let enc_path = Self::config_path();
        if enc_path.exists() {
            let data = fs::read(&enc_path).map_err(|e| ConfigError::Io(e.to_string()))?;
            let key = derive_key()?;
            let json = decrypt(&data, &key)?;
            let config: Self = serde_json::from_slice(&json)
                .map_err(|e| ConfigError::Parse(e.to_string()))?;
            return Ok(config);
        }

        let plain_path = Self::plaintext_path();
        if plain_path.exists() {
            let data = fs::read(&plain_path).map_err(|e| ConfigError::Io(e.to_string()))?;
            let config: Self = serde_json::from_str(
                &String::from_utf8(data).map_err(|e| ConfigError::Parse(e.to_string()))?
            ).map_err(|e| ConfigError::Parse(e.to_string()))?;
            // Losing encryption is recoverable; dropping the policy would silently unfilter the PC.
            match config.save() {
                Ok(()) => {
                    info!("Encrypted plaintext config from installer");
                    let _ = fs::remove_file(&plain_path);
                }
                Err(e) => warn!("Using plaintext config, encryption failed: {e}"),
            }
            return Ok(config);
        }

        Err(ConfigError::Io("No config file found".into()))
    }

    pub fn save(&self) -> Result<(), ConfigError> {
        fs::create_dir_all(CONFIG_DIR).map_err(|e| ConfigError::Io(e.to_string()))?;
        let json = serde_json::to_vec(self).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let key = derive_key()?;
        let encrypted = encrypt(&json, &key)?;
        fs::write(Self::config_path(), encrypted).map_err(|e| ConfigError::Io(e.to_string()))?;
        Ok(())
    }

    pub fn ensure_device_id(&mut self) -> Result<bool, ConfigError> {
        if !self.device_id.is_empty() {
            return Ok(false);
        }
        let fp = hardware_fingerprint()?;
        self.device_id = fingerprint_to_device_id(&fp);
        info!("Generated device_id from hardware fingerprint: {}", self.device_id);
        self.save()?;
        Ok(true)
    }

    pub fn load_or_create() -> Result<Self, ConfigError> {
        match Self::load() {
            Ok(c) => Ok(c),
            Err(_) => {
                let mut config = Self::safe_defaults();
                let fp = hardware_fingerprint()?;
                config.device_id = fingerprint_to_device_id(&fp);
                config.save()?;
                info!("Created new config with device_id: {}", config.device_id);
                Ok(config)
            }
        }
    }
}

fn fingerprint_to_device_id(fingerprint: &str) -> String {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(b"ContentFilter-device-id-");
    hasher.update(fingerprint.as_bytes());
    let hash = hasher.finalize();
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        u32::from_be_bytes(hash[0..4].try_into().unwrap()),
        u16::from_be_bytes(hash[4..6].try_into().unwrap()),
        u16::from_be_bytes(hash[6..8].try_into().unwrap()),
        u16::from_be_bytes(hash[8..10].try_into().unwrap()),
        u64::from_be_bytes({
            let mut buf = [0u8; 8];
            buf[2..8].copy_from_slice(&hash[10..16]);
            buf
        }),
    )
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("IO: {0}")]
    Io(String),
    #[error("Parse: {0}")]
    Parse(String),
    #[error("Crypto: {0}")]
    Crypto(String),
    #[error("WMI: {0}")]
    Wmi(String),
}

// --- Encryption / Decryption ---

fn encrypt(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, ConfigError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| ConfigError::Crypto(e.to_string()))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| ConfigError::Crypto(e.to_string()))?;

    // Format: nonce || ciphertext
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, ConfigError> {
    if data.len() < NONCE_LEN {
        return Err(ConfigError::Crypto("Data too short".into()));
    }

    let (nonce_bytes, ciphertext) = data.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| ConfigError::Crypto(e.to_string()))?;
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| ConfigError::Crypto(e.to_string()))
}

// --- Key Derivation ---

fn derive_key() -> Result<[u8; 32], ConfigError> {
    let fingerprint = hardware_fingerprint()?;
    info!("Derived hardware fingerprint ({} bytes)", fingerprint.len());

    // Use a fixed application-specific salt combined with fingerprint for PBKDF2
    let salt = compute_salt(&fingerprint);
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(fingerprint.as_bytes(), &salt, PBKDF2_ROUNDS, &mut key);
    Ok(key)
}

fn compute_salt(fingerprint: &str) -> [u8; SALT_LEN] {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(b"ContentFilter-v2-salt-");
    hasher.update(fingerprint.as_bytes());
    let result = hasher.finalize();
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&result);
    salt
}

// --- Hardware Fingerprint via WMI COM ---

static FINGERPRINT: Mutex<Option<String>> = Mutex::new(None);

fn hardware_fingerprint() -> Result<String, ConfigError> {
    let mut cached = FINGERPRINT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(fp) = cached.as_ref() {
        return Ok(fp.clone());
    }
    let fp = unsafe { hardware_fingerprint_inner() }?;
    *cached = Some(fp.clone());
    Ok(fp)
}

unsafe fn hardware_fingerprint_inner() -> Result<String, ConfigError> {
    CoInitializeEx(None, COINIT_MULTITHREADED)
        .ok()
        .map_err(|e| ConfigError::Wmi(format!("CoInitializeEx: {e}")))?;

    // COM security is process-wide and settable once; RPC_E_TOO_LATE means it is already set.
    match CoInitializeSecurity(
        None,
        -1,
        None,
        None,
        RPC_C_AUTHN_LEVEL_DEFAULT,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        None,
        EOAC_NONE,
        None,
    ) {
        Err(e) if e.code() != RPC_E_TOO_LATE => {
            return Err(ConfigError::Wmi(format!("CoInitializeSecurity: {e}")));
        }
        _ => {}
    }

    let locator: IWbemLocator =
        CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| ConfigError::Wmi(format!("WbemLocator: {e}")))?;

    let server = locator
        .ConnectServer(
            &BSTR::from("ROOT\\CIMV2"),
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None,
        )
        .map_err(|e| ConfigError::Wmi(format!("ConnectServer: {e}")))?;

    CoSetProxyBlanket(
        &server,
        0xFFFFFFFF, // RPC_C_AUTHN_DEFAULT
        0,          // RPC_C_AUTHZ_NONE
        None,
        RPC_C_AUTHN_LEVEL_DEFAULT,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        None,
        EOAC_NONE,
    )
    .map_err(|e| ConfigError::Wmi(format!("SetProxyBlanket: {e}")))?;

    let cpu = wmi_query_first(&server, "SELECT ProcessorId FROM Win32_Processor", "ProcessorId")?;
    let disk = wmi_query_first(&server, "SELECT SerialNumber FROM Win32_DiskDrive WHERE Index=0", "SerialNumber")?;
    let board = wmi_query_first(&server, "SELECT SerialNumber FROM Win32_BaseBoard", "SerialNumber")?;

    Ok(format!("{cpu}|{disk}|{board}"))
}

unsafe fn wmi_query_first(
    server: &IWbemServices,
    query: &str,
    property: &str,
) -> Result<String, ConfigError> {
    let enumerator = server
        .ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(query),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
        .map_err(|e| ConfigError::Wmi(format!("ExecQuery({query}): {e}")))?;

    let mut rows = [None; 1];
    let mut returned = 0u32;
    let hr = enumerator.Next(-1, &mut rows, &mut returned);
    hr.ok().map_err(|e| ConfigError::Wmi(format!("Next: {e}")))?;

    let obj = rows[0]
        .take()
        .ok_or_else(|| ConfigError::Wmi(format!("No results for {query}")))?;

    let mut value = VARIANT::default();
    obj.Get(
        &BSTR::from(property),
        0,
        &mut value,
        None,
        None,
    )
    .map_err(|e| ConfigError::Wmi(format!("Get({property}): {e}")))?;

    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overnight_hours_belong_to_the_day_they_start() {
        let mut config = FilterConfig::safe_defaults();
        config.utc_offset_minutes = -300;
        config.schedules = vec![Schedule { days: vec![1], start: 22 * 60, end: 6 * 60 }];
        let at = |time: &str| config.is_off_hours(time.parse().unwrap());
        // 2026-12-21 is a Monday; times below are UTC, five hours ahead of the PC.
        assert!(!at("2026-12-22T02:59:00Z"));
        assert!(at("2026-12-22T03:00:00Z"));
        assert!(at("2026-12-22T10:59:00Z"));
        assert!(!at("2026-12-22T11:00:00Z"));
        assert!(!at("2026-12-23T03:00:00Z"));
        assert!(!at("2026-12-21T06:00:00Z"));
    }

    #[test]
    fn offline_defaults_match_the_server() {
        // workers/src/policy.ts DEFAULT_CATEGORIES. These apply with no config and before the first sync.
        assert_eq!(
            FilterConfig::safe_defaults().categories,
            vec![
                FilterCategory::Adult,
                FilterCategory::Gambling,
                FilterCategory::Malware,
                FilterCategory::Drugs,
                FilterCategory::Proxy,
                FilterCategory::Dating,
                FilterCategory::Violence,
            ]
        );
    }

    #[test]
    fn key_derivation_is_repeatable_within_one_process() {
        let first = derive_key().expect("first derivation");
        let second = derive_key().expect("second derivation");
        assert_eq!(first, second);
    }
}
