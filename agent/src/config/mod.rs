pub mod recovery;

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tracing::{error, info, warn};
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
/// The last settings that could be read, for when the file above cannot.
const COPY_FILE: &str = "config-copy.dat";
const DAMAGED_FILE: &str = "config-damaged.dat";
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
    #[serde(deserialize_with = "known_categories")]
    pub categories: Vec<FilterCategory>,
    /// The kinds that open in `Mode::Kinds`.
    #[serde(default, deserialize_with = "known_categories")]
    pub allowed_categories: Vec<FilterCategory>,
    /// Missing in settings from before 0.5.0, see `mode()`.
    #[serde(default)]
    pub mode: Option<Mode>,
    pub whitelisted_domains: Vec<String>,
    /// Which of these are open for a time only. A version before 0.5.2 does not know this and leaves them open until the server
    /// takes them out of the list.
    #[serde(default)]
    pub site_ends: Vec<SiteEnd>,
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
    /// What `mode` was before 0.5.0. Still kept, so that a version put back by an undone update stays strict.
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
    /// Only programs that an administrator put on this PC reach any network, see `wfp::programs`.
    #[serde(default)]
    pub only_installed: bool,
    /// Programs that may go online although the person can change their files.
    #[serde(default)]
    pub online_programs: Vec<OnlineProgram>,
    /// Nothing on this PC reaches the internet but the filter itself. A pause lifts it. Never on together with watch-only.
    #[serde(default)]
    pub full_block: bool,
    /// The only programs people may open while `full_block` is on, as file names. Empty: no program is closed for it.
    #[serde(default)]
    pub allowed_programs: Vec<String>,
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

/// When a site that was opened on request closes again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteEnd {
    pub site: String,
    pub until: chrono::DateTime<chrono::Utc>,
}

/// A program, known by who signed it and by the name inside what was signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlineProgram {
    pub program: String,
    pub publisher: String,
}

/// How it is decided whether a site opens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Only the sites on the manager's list.
    Sites,
    /// Only the allowed kinds of sites and the manager's list. A site that is on no list is blocked.
    Kinds,
    /// Everything except what is blocked.
    #[default]
    All,
}

#[derive(Debug, Clone, Default)]
pub struct PauseState {
    pub active: bool,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// What opens during set hours. Where several apply, the strictest counts, so the order matters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Opens {
    /// Only the manager's list, as in `Mode::Sites`.
    List,
    /// Hours saved without a choice, as before 0.5.1: the list stays open in `Mode::All` only. Where the list is what
    /// makes everyday sites open, these hours would otherwise change little.
    #[default]
    ByMode,
    Nothing,
}

impl Opens {
    /// Whether the manager's list stays open.
    pub fn list_opens(self, mode: Mode) -> bool {
        self == Opens::List || self == Opens::ByMode && mode == Mode::All
    }
}

/// Hours in which less opens, or nothing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Schedule {
    /// 0=Sun .. 6=Sat, the day the hours start on.
    pub days: Vec<u8>,
    /// Minutes after midnight. An end before the start means the next morning.
    pub start: u16,
    pub end: u16,
    #[serde(default)]
    pub opens: Opens,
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
    Weapons,
    AlcoholTobacco,
    Proxy,
    RemoteControl,
    Piracy,
    Dating,
    Chat,
    Ai,
    SocialMedia,
    Gaming,
    Videos,
    Music,
    Comics,
    Astrology,
    Gossip,
    Sports,
    Forums,
    Webmail,
    FileSharing,
    Crypto,
    Money,
    Jobs,
    Travel,
    Food,
    Shopping,
    News,
    Health,
    Education,
    Religion,
    ShortLinks,
    Ads,
    /// Blocked because of the hour, not because of a list.
    OffHours,
    /// Blocked because only listed sites are allowed.
    NotListed,
    /// On the manager's own list of blocked sites.
    BlockedByManager,
    /// Only some kinds of sites are allowed, and this one is not on any of their lists.
    Unknown,
    /// Full Internet Block is on.
    FullBlock,
}

/// Leaves out names this version does not know, so a category added later cannot make the settings unreadable.
pub fn known_categories<'de, D: serde::Deserializer<'de>>(names: D) -> Result<Vec<FilterCategory>, D::Error> {
    let mut known = Vec::new();
    for name in Vec::<String>::deserialize(names)? {
        // Videos and music were one category before 0.5.0.
        let names = if name == "Streaming" { vec!["Videos", "Music"] } else { vec![name.as_str()] };
        for name in names {
            match serde_json::from_value(name.into()) {
                Ok(category) if !known.contains(&category) => known.push(category),
                Ok(_) => {}
                Err(_) => warn!("This version does not know the category {name}"),
            }
        }
    }
    Ok(known)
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
            site_ends: Vec::new(),
            blacklisted_domains: Vec::new(),
            blocked_apps: Vec::new(),
            schedules: Vec::new(),
            pin_hash: None,
            max_pause_minutes: 0,
            pin_permissions: Vec::new(),
            utc_offset_minutes: 0,
            safe_search: true,
            whitelist_only: false,
            mode: Some(Mode::All),
            allowed_categories: Vec::new(),
            watch_only: false,
            allow_work_tools: false,
            strict_udp: false,
            only_installed: false,
            online_programs: Vec::new(),
            full_block: false,
            allowed_programs: Vec::new(),
            update_requested: None,
            inspect_https: false,
            blocked_pages: Vec::new(),
            blocked_files: Vec::new(),
            private_sites: Vec::new(),
            device_token: String::new(),
            revision: String::new(),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode.unwrap_or(if self.whitelist_only { Mode::Sites } else { Mode::All })
    }

    /// The manager's list without the sites whose time is over. `now` is `SharedConfig::now`, not the PC's clock.
    pub fn open_sites(&self, now: chrono::DateTime<chrono::Utc>) -> Vec<&String> {
        let ended: std::collections::HashSet<&String> = self.site_ends.iter().filter(|end| end.until <= now).map(|end| &end.site).collect();
        self.whitelisted_domains.iter().filter(|site| !ended.contains(site)).collect()
    }

    /// Until when this site is open, if that is for a time only.
    pub fn open_until(&self, site: &str, now: chrono::DateTime<chrono::Utc>) -> Option<chrono::DateTime<chrono::Utc>> {
        let covers = |end: &&SiteEnd| end.until > now && crate::dns::matcher::matches_any(site, |name| name == end.site);
        self.site_ends.iter().filter(covers).map(|end| end.until).max()
    }

    /// Every category whose list this PC needs.
    pub fn listed_categories(&self) -> Vec<FilterCategory> {
        let allowed = if self.mode() == Mode::Kinds { self.allowed_categories.as_slice() } else { &[] };
        self.categories.iter().chain(allowed).copied().collect()
    }

    /// What opens at this hour. None outside every set hour.
    pub fn hours_at(&self, now: chrono::DateTime<chrono::Utc>) -> Option<Opens> {
        use chrono::{Datelike, Timelike};
        let local = now + chrono::Duration::minutes(self.utc_offset_minutes as i64);
        let day = local.weekday().num_days_from_sunday() as u8;
        let minute = (local.hour() * 60 + local.minute()) as u16;
        self.schedules.iter().filter(|s| s.covers(day, minute)).map(|s| s.opens).max()
    }

    pub fn is_off_hours(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        self.hours_at(now).is_some()
    }

    /// Whether the manager's list opens in the hours that are on now, and when that changes within a week.
    pub fn hours_now(&self, now: chrono::DateTime<chrono::Utc>) -> Option<(bool, Option<chrono::DateTime<chrono::Utc>>)> {
        use chrono::{Duration, DurationRound};
        let list_opens = |time| self.hours_at(time).map(|opens| opens.list_opens(self.mode()));
        let current = list_opens(now)?;
        let minute = now.duration_trunc(Duration::minutes(1)).unwrap_or(now);
        let end = (1..=7 * 24 * 60).map(|m| minute + Duration::minutes(m)).find(|time| list_opens(*time) != Some(current));
        Some((current, end))
    }

    fn load_from(dir: &Path) -> Result<Self, ConfigError> {
        let mut problem = ConfigError::Missing;
        // Written by setup for a new activation, so it is newer than anything left by an earlier install.
        match Self::read_file(dir, PLAINTEXT_FILE) {
            Ok(config) => {
                config.keep_from(dir, PLAINTEXT_FILE);
                return Ok(config);
            }
            Err(ConfigError::Missing) => {}
            Err(e) => {
                error!("{PLAINTEXT_FILE} cannot be read: {e}");
                problem = e;
            }
        }
        // Before the new file, because it is only there while an update can still be undone, or after it was. The version
        // that was put back may then have changed it.
        if dir.join(OLD_CONFIG_FILE).exists() {
            match Self::load_old(dir) {
                Ok(config) => {
                    if let Err(e) = config.save_to(dir) {
                        warn!("Using the old config file, the new one failed: {e}");
                    }
                    return Ok(config);
                }
                Err(e) => {
                    warn!("The old config file cannot be read: {e}");
                    problem = e;
                }
            }
        }

        for name in [CONFIG_FILE, COPY_FILE] {
            match Self::read_file(dir, name) {
                Ok(config) => {
                    config.keep_from(dir, name);
                    return Ok(config);
                }
                Err(ConfigError::Missing) => {}
                Err(e) => {
                    error!("{name} cannot be read: {e}");
                    problem = e;
                }
            }
        }
        Err(problem)
    }

    fn read_file(dir: &Path, name: &str) -> Result<Self, ConfigError> {
        let path = dir.join(name);
        let data = if name == PLAINTEXT_FILE { fs::read(path) } else { crate::secret::read(&path) };
        let json = data.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => ConfigError::Missing,
            _ => ConfigError::Io(e.to_string()),
        })?;
        serde_json::from_slice(&json).map_err(|e| ConfigError::Parse(e.to_string()))
    }

    /// Brings the settings file and its copy in line with what was read from `name`.
    fn keep_from(&self, dir: &Path, name: &str) {
        if name == CONFIG_FILE {
            return self.write_copy(dir);
        }
        if Self::read_file(dir, CONFIG_FILE).is_err() {
            let _ = fs::rename(dir.join(CONFIG_FILE), dir.join(DAMAGED_FILE));
        }
        // Losing encryption is recoverable; dropping the policy would silently unfilter the PC.
        if let Err(e) = self.save_to(dir) {
            warn!("Using {name}, the settings file could not be written: {e}");
        } else if name == PLAINTEXT_FILE {
            info!("Encrypted plaintext config from installer");
        }
        if name == COPY_FILE {
            crate::update::report("settings_restored", "The settings file was missing or damaged. The last good copy is in use");
        }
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
        self.write_file(&dir.join(CONFIG_FILE))?;
        self.write_copy(dir);
        // Saved now, maybe with newer settings. A plain file of another activation is not ours to remove.
        if Self::read_file(dir, PLAINTEXT_FILE).is_ok_and(|plain| plain.device_token == self.device_token) {
            // The plain file goes last: until then it wins again at the next start.
            for old in [OLD_CONFIG_FILE, PLAINTEXT_FILE] {
                match fs::remove_file(dir.join(old)) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        warn!("Could not remove {old}: {e}");
                        break;
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn write_file(&self, path: &Path) -> Result<(), ConfigError> {
        let json = serde_json::to_vec(self).map_err(|e| ConfigError::Parse(e.to_string()))?;
        crate::secret::write(path, &json).map_err(|e| ConfigError::Io(e.to_string()))
    }

    fn write_copy(&self, dir: &Path) {
        if let Err(e) = self.write_file(&dir.join(COPY_FILE)) {
            warn!("Could not write the copy of the settings: {e}");
        }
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

    pub fn load_or_create() -> Self {
        Self::load_or_create_in(Path::new(CONFIG_DIR))
    }

    fn load_or_create_in(dir: &Path) -> Self {
        let (mut config, may_save) = match Self::load_from(dir) {
            Ok(config) => (config, true),
            Err(ConfigError::Missing) => (Self::safe_defaults(), true),
            // Saving would put defaults over the only record of whose PC this is.
            Err(e) => {
                error!("No settings file can be read: {e}");
                crate::update::report("settings_unreadable", "The settings and their copy cannot be read. Basic blocking is on, and the files were left as they are");
                (Self::safe_defaults(), false)
            }
        };
        if config.device_id.is_empty() {
            match hardware_fingerprint() {
                Ok(fingerprint) => {
                    config.device_id = fingerprint_to_device_id(&fingerprint);
                    info!("Generated device_id from hardware fingerprint: {}", config.device_id);
                    if may_save {
                        if let Err(e) = config.save_to(dir) {
                            warn!("Could not save the new settings: {e}");
                        }
                    }
                }
                Err(e) => warn!("No device_id: {e}"),
            }
        }
        config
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
    #[error("No config file found")]
    Missing,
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
        config.schedules = vec![Schedule { days: vec![1], start: 22 * 60, end: 6 * 60, opens: Opens::ByMode }];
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
    fn the_stricter_of_two_hours_counts_and_the_end_is_when_that_changes() {
        let mut config = FilterConfig::safe_defaults();
        config.utc_offset_minutes = -300;
        let set = |config: &mut FilterConfig, rows: serde_json::Value| config.schedules = serde_json::from_value(rows).unwrap();
        let time = |time: &str| format!("2026-12-{time}:00Z").parse::<chrono::DateTime<chrono::Utc>>().unwrap();
        // 2026-12-21 is a Monday. 4 to 6 PM there is 21:00 to 23:00 UTC.
        set(&mut config, serde_json::json!([
            { "days": [1], "start": 960, "end": 1080, "opens": "list" },
            { "days": [1], "start": 1020, "end": 1050, "opens": "nothing" },
            { "days": [1], "start": 1320, "end": 360, "opens": "nothing" },
        ]));
        for mode in [Mode::Sites, Mode::Kinds, Mode::All] {
            config.mode = Some(mode);
            for (at, expected) in [
                ("21T20:59", None),
                ("21T21:00", Some((true, "21T22:00"))),
                ("21T21:59", Some((true, "21T22:00"))),
                ("21T22:00", Some((false, "21T22:30"))),
                ("21T22:30", Some((true, "21T23:00"))),
                ("21T23:00", None),
                ("22T03:00", Some((false, "22T11:00"))),
                ("22T10:59", Some((false, "22T11:00"))),
                ("22T11:00", None),
                ("22T21:00", None),
            ] {
                assert_eq!(config.hours_now(time(at)), expected.map(|(list, end)| (list, Some(time(end)))), "{mode:?} {at}");
            }
        }

        // Saved without a choice: as before, by the mode. A choice for the same hours counts only where it is stricter.
        let old = serde_json::json!({ "days": [1], "start": 960, "end": 1080 });
        let at = time("21T21:30");
        for (mode, alone, with_list, with_nothing) in [(Mode::All, true, true, false), (Mode::Kinds, false, false, false), (Mode::Sites, false, false, false)] {
            config.mode = Some(mode);
            let mut list_opens = |rows| { set(&mut config, rows); config.hours_now(at).unwrap().0 };
            let chosen = |opens: &str| serde_json::json!({ "days": [1], "start": 960, "end": 1080, "opens": opens });
            assert_eq!(list_opens(serde_json::json!([old])), alone, "{mode:?}");
            assert_eq!(list_opens(serde_json::json!([old, chosen("list")])), with_list, "{mode:?}");
            assert_eq!(list_opens(serde_json::json!([chosen("nothing"), old])), with_nothing, "{mode:?}");
        }
        set(&mut config, serde_json::json!([{ "days": [0, 1, 2, 3, 4, 5, 6], "start": 0, "end": 1440, "opens": "list" }]));
        assert_eq!(config.hours_now(at), Some((true, None)), "it never ends");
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
    fn a_new_activation_wins_over_what_an_earlier_install_left() {
        let dir = std::env::temp_dir().join(format!("config-new-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let with_token = |token: &str| FilterConfig { device_token: token.into(), ..FilterConfig::safe_defaults() };
        let json = |token: &str| serde_json::to_vec(&with_token(token)).unwrap();
        let load = || FilterConfig::load_from(&dir).unwrap().device_token;
        with_token("old").save_to(&dir).unwrap();
        fs::write(dir.join(OLD_CONFIG_FILE), encrypt(&json("older"), &derive_key().unwrap())).unwrap();
        fs::write(dir.join(PLAINTEXT_FILE), json("new")).unwrap();

        // Saving fails while a folder is in the way. Nothing is lost, and the next start tries again.
        let blocker = dir.join("config.new");
        fs::create_dir(&blocker).unwrap();
        assert_eq!(load(), "new");
        assert!(dir.join(PLAINTEXT_FILE).exists() && dir.join(OLD_CONFIG_FILE).exists());
        assert_eq!(FilterConfig::read_file(&dir, CONFIG_FILE).unwrap().device_token, "old");
        fs::remove_dir(&blocker).unwrap();

        assert_eq!(load(), "new");
        assert!(!dir.join(PLAINTEXT_FILE).exists() && !dir.join(DAMAGED_FILE).exists());
        assert_eq!(load(), "new", "nothing older comes back at the next start");
        for name in [CONFIG_FILE, COPY_FILE] {
            assert_eq!(FilterConfig::read_file(&dir, name).unwrap().device_token, "new");
        }

        // The first save failed, and a later one of newer settings worked.
        fs::write(dir.join(PLAINTEXT_FILE), json("new")).unwrap();
        FilterConfig { revision: "2".into(), ..with_token("new") }.save_to(&dir).unwrap();
        assert_eq!(FilterConfig::load_from(&dir).unwrap().revision, "2");

        fs::write(dir.join(PLAINTEXT_FILE), "cut sho").unwrap();
        assert_eq!(load(), "new", "an unreadable plain file changes nothing");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn damaged_settings_come_back_from_the_copy_and_are_never_replaced_by_defaults() {
        let dir = std::env::temp_dir().join(format!("config-copy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let start = || FilterConfig::load_or_create_in(&dir);
        let first = start();
        assert!(!first.device_id.is_empty() && dir.join(CONFIG_FILE).exists(), "a first install saves its defaults");

        let enrolled = FilterConfig { device_token: "token-of-this-pc".into(), ..first };
        enrolled.save_to(&dir).unwrap();
        fs::write(dir.join(CONFIG_FILE), "damaged").unwrap();
        assert_eq!(start().device_token, "token-of-this-pc");
        assert_eq!(fs::read(dir.join(DAMAGED_FILE)).unwrap(), b"damaged");
        assert_eq!(FilterConfig::read_file(&dir, CONFIG_FILE).unwrap().device_token, "token-of-this-pc");

        // Encrypted correctly, but not settings.
        crate::secret::write(&dir.join(CONFIG_FILE), b"{}").unwrap();
        assert_eq!(start().device_token, "token-of-this-pc");
        fs::remove_file(dir.join(CONFIG_FILE)).unwrap();
        assert_eq!(start().device_token, "token-of-this-pc");

        // A PC from before there was a copy gets one at its first start.
        fs::remove_file(dir.join(COPY_FILE)).unwrap();
        start();
        assert_eq!(FilterConfig::read_file(&dir, COPY_FILE).unwrap().device_token, "token-of-this-pc");

        for name in [CONFIG_FILE, COPY_FILE] {
            fs::write(dir.join(name), "damaged").unwrap();
        }
        let blocking = start();
        assert_eq!((blocking.categories, blocking.device_token.as_str()), (FilterConfig::safe_defaults().categories, ""));
        for name in [CONFIG_FILE, COPY_FILE] {
            assert_eq!(fs::read(dir.join(name)).unwrap(), b"damaged");
        }

        // Setup was run again: its file is newer than everything else.
        enrolled.write_copy(&dir);
        let again = FilterConfig { device_token: "new-token".into(), ..enrolled.clone() };
        fs::write(dir.join(PLAINTEXT_FILE), serde_json::to_vec(&again).unwrap()).unwrap();
        assert_eq!((start().device_token.as_str(), start().device_token.as_str()), ("new-token", "new-token"));
        assert!(!dir.join(PLAINTEXT_FILE).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unknown_categories_are_left_out_and_old_settings_keep_theirs() {
        use FilterCategory::*;
        let read = |names: &str| {
            let mut settings = serde_json::to_value(FilterConfig::safe_defaults()).unwrap();
            settings["categories"] = serde_json::from_str(names).unwrap();
            serde_json::from_value::<FilterConfig>(settings).unwrap().categories
        };
        assert_eq!(read(r#"["Adult","Gambling","Malware","Drugs","Proxy"]"#), [Adult, Gambling, Malware, Drugs, Proxy]);
        assert_eq!(read(r#"["Adult","FromTheFuture","Religion"]"#), [Adult, Religion]);
        assert_eq!(read(r#"["Music","Streaming","Chat"]"#), [Music, Videos, Chat]);
    }

    #[test]
    fn settings_from_before_there_were_modes_keep_their_meaning() {
        let read = |change: fn(&mut serde_json::Value)| {
            let mut settings = serde_json::to_value(FilterConfig::safe_defaults()).unwrap();
            settings.as_object_mut().unwrap().remove("mode");
            settings.as_object_mut().unwrap().remove("allowed_categories");
            change(&mut settings);
            serde_json::from_value::<FilterConfig>(settings).unwrap()
        };
        assert_eq!(read(|_| {}).mode(), Mode::All);
        assert_eq!(read(|s| s["whitelist_only"] = true.into()).mode(), Mode::Sites);
        let kinds = read(|s| {
            s["whitelist_only"] = true.into();
            s["mode"] = "kinds".into();
            s["categories"] = serde_json::json!(["Adult"]);
            s["allowed_categories"] = serde_json::json!(["Education", "FromTheFuture"]);
        });
        assert_eq!(kinds.mode(), Mode::Kinds);
        assert_eq!(kinds.listed_categories(), [FilterCategory::Adult, FilterCategory::Education]);
        let other = FilterConfig { mode: Some(Mode::All), ..kinds };
        assert_eq!(other.listed_categories(), [FilterCategory::Adult], "lists nobody uses are not loaded");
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
