use std::fs;
use std::path::Path;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use pbkdf2::pbkdf2_hmac;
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
const CONFIG_FILE: &str = "config.dat";
/// From versions before 0.5.0, encrypted with a key made from this PC's serial numbers.
const OLD_CONFIG_FILE: &str = "config.enc";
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
    /// Leave out the firewall rules for SSH, IKEv2 and L2TP, for git and a VPN from work.
    #[serde(default)]
    pub allow_work_tools: bool,
    /// Also stop UDP to addresses our DNS server did not hand out. Breaks most calls and many games.
    #[serde(default)]
    pub strict_udp: bool,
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
            allow_work_tools: false,
            strict_udp: false,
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

    pub fn load() -> Result<Self, ConfigError> {
        Self::load_from(Path::new(CONFIG_DIR))
    }

    fn load_from(dir: &Path) -> Result<Self, ConfigError> {
        // First, because it is only there while an update can still be undone, or after it was. The version
        // that was put back may then have changed it.
        if dir.join(OLD_CONFIG_FILE).exists() {
            match Self::load_old(dir) {
                Ok(config) => {
                    if let Err(e) = config.save_to(dir) {
                        warn!("Using the old config file, the new one failed: {e}");
                    }
                    return Ok(config);
                }
                Err(e) => warn!("The old config file cannot be read: {e}"),
            }
        }

        let path = dir.join(CONFIG_FILE);
        if path.exists() {
            let json = crate::secret::read(&path).map_err(|e| ConfigError::Io(e.to_string()))?;
            return serde_json::from_slice(&json).map_err(|e| ConfigError::Parse(e.to_string()));
        }

        let plain_path = dir.join(PLAINTEXT_FILE);
        if plain_path.exists() {
            let data = fs::read(&plain_path).map_err(|e| ConfigError::Io(e.to_string()))?;
            let config: Self = serde_json::from_slice(&data).map_err(|e| ConfigError::Parse(e.to_string()))?;
            // Losing encryption is recoverable; dropping the policy would silently unfilter the PC.
            match config.save_to(dir) {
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

    fn load_old(dir: &Path) -> Result<Self, ConfigError> {
        let data = fs::read(dir.join(OLD_CONFIG_FILE)).map_err(|e| ConfigError::Io(e.to_string()))?;
        let json = decrypt(&data, &derive_key()?)?;
        serde_json::from_slice(&json).map_err(|e| ConfigError::Parse(e.to_string()))
    }

    pub fn save(&self) -> Result<(), ConfigError> {
        self.save_to(Path::new(CONFIG_DIR))
    }

    fn save_to(&self, dir: &Path) -> Result<(), ConfigError> {
        fs::create_dir_all(dir).map_err(|e| ConfigError::Io(e.to_string()))?;
        let json = serde_json::to_vec(self).map_err(|e| ConfigError::Parse(e.to_string()))?;
        crate::secret::write(&dir.join(CONFIG_FILE), &json).map_err(|e| ConfigError::Io(e.to_string()))
    }

    /// Call once this version will not be replaced by the previous one, which can only read the old file.
    pub fn remove_old_file() {
        Self::remove_old_file_in(Path::new(CONFIG_DIR));
    }

    fn remove_old_file_in(dir: &Path) {
        let old = dir.join(OLD_CONFIG_FILE);
        if old.exists() && crate::secret::read(&dir.join(CONFIG_FILE)).is_ok() {
            if let Err(e) = fs::remove_file(old) {
                warn!("Could not remove the old config file: {e}");
            }
        }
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

// --- Reading the config of versions before 0.5.0 ---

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

    /// How versions before 0.5.0 wrote the file.
    fn encrypt(plaintext: &[u8], key: &[u8; 32]) -> Vec<u8> {
        let nonce: [u8; NONCE_LEN] = rand::random();
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        [nonce.to_vec(), cipher.encrypt(Nonce::from_slice(&nonce), plaintext).unwrap()].concat()
    }

    #[test]
    fn the_config_of_an_older_version_moves_to_the_new_file() {
        let dir = std::env::temp_dir().join(format!("config-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut config = FilterConfig::safe_defaults();
        config.device_token = "token-of-this-pc".into();
        let write_old = |config: &FilterConfig| {
            fs::write(dir.join(OLD_CONFIG_FILE), encrypt(&serde_json::to_vec(config).unwrap(), &derive_key().unwrap())).unwrap();
        };
        write_old(&config);
        let token = || FilterConfig::load_from(&dir).unwrap().device_token;
        assert_eq!(token(), "token-of-this-pc");
        assert!(dir.join(OLD_CONFIG_FILE).exists(), "the previous version needs it if the update is undone");

        // The update was undone, and the previous version saved something newer.
        config.device_token = "newer".into();
        write_old(&config);
        assert_eq!(token(), "newer");

        FilterConfig::remove_old_file_in(&dir);
        assert!(!dir.join(OLD_CONFIG_FILE).exists());
        assert_eq!(token(), "newer");

        // Never removed while it is the only one that can be read.
        write_old(&config);
        fs::write(dir.join(CONFIG_FILE), "damaged").unwrap();
        FilterConfig::remove_old_file_in(&dir);
        assert_eq!(token(), "newer");
        fs::remove_dir_all(&dir).unwrap();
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
