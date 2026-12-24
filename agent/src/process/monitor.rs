use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::{Duration, SystemTime};

use tokio::sync::watch;
use tracing::{debug, error, info, warn};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, TerminateProcess, PROCESS_QUERY_INFORMATION, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
};

use super::hasher::FileHasher;
use super::identity;
use crate::config::FilterConfig;

const POLL_INTERVAL: Duration = Duration::from_secs(2);

const DEFAULT_BLOCKED_EXES: &[&str] = &[
    "tor.exe",
    "openvpn.exe",
    "wireguard.exe",
    "nordvpn.exe",
    "expressvpn.exe",
    "proxifier.exe",
    "psiphon.exe",
    "psiphon3.exe",
    "psiphon-tunnel-core.exe",
    "lyrebird.exe",
    "ultrasurf.exe",
    "lantern.exe",
    "dnscrypt-proxy.exe",
    "stubby.exe",
    "cloudflared.exe",
];

/// Part of the company name in the signature. These programs reach the internet through addresses shared
/// with ordinary sites, so the firewall cannot tell them apart, and their files are easily renamed.
const BLOCKED_SIGNERS: &[&str] = &[
    "psiphon", "ultrareach", "tor project", "nordvpn", "expressvpn", "mullvad", "surfshark", "openvpn", "wireguard",
    "windscribe", "private internet access", "cyberghost", "tunnelbear", "ipvanish", "anchorfree",
];

/// Closing one of these stops Windows itself, or the filter.
const NEVER_CLOSE: &[&str] = &[
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe", "sihost.exe", "logonui.exe", "userinit.exe",
    "content-filter-agent.exe", "content-filter-watchdog.exe", "shalomkarrfiltertray.exe",
    "shalomkarrfiltersetup.exe",
];

pub struct ProcessMonitor {
    blocked_exes: RwLock<HashSet<String>>,
    blocked_paths: RwLock<Vec<String>>,
    blocked_hashes: RwLock<HashSet<String>>,
    hasher: FileHasher,
    seen_pids: RwLock<HashSet<u32>>,
    /// Only record programs that would be closed.
    watch_only: bool,
    /// Files already looked into: when they were changed, their size, and whether they are Tor.
    looked_into: RwLock<HashMap<PathBuf, (SystemTime, u64, bool)>>,
}

impl ProcessMonitor {
    pub fn new(config: &FilterConfig) -> Self {
        let mut exes = HashSet::new();
        for name in DEFAULT_BLOCKED_EXES {
            exes.insert(name.to_lowercase());
        }
        exes.extend(config.blocked_apps.iter().map(|app| app.to_lowercase()));
        exes.retain(|exe| !NEVER_CLOSE.contains(&exe.as_str()));

        let blocked_paths = vec![
            r"c:\program files\openvpn".to_string(),
            r"c:\program files\nordvpn".to_string(),
            r"c:\program files\expressvpn".to_string(),
            r"c:\program files\tor browser".to_string(),
            r"c:\program files (x86)\tor browser".to_string(),
        ];

        Self {
            blocked_exes: RwLock::new(exes),
            blocked_paths: RwLock::new(blocked_paths),
            blocked_hashes: RwLock::new(HashSet::new()),
            hasher: FileHasher::new(),
            seen_pids: RwLock::new(HashSet::new()),
            watch_only: config.watch_only,
            looked_into: RwLock::new(HashMap::new()),
        }
    }

    pub fn add_blocked_exe(&self, name: &str) {
        if let Ok(mut exes) = self.blocked_exes.write() {
            exes.insert(name.to_lowercase());
        }
    }

    pub fn add_blocked_path(&self, path: &str) {
        if let Ok(mut paths) = self.blocked_paths.write() {
            paths.push(path.to_lowercase());
        }
    }

    pub fn add_blocked_hash(&self, hash: &str) {
        if let Ok(mut hashes) = self.blocked_hashes.write() {
            hashes.insert(hash.to_lowercase());
        }
    }

    pub async fn run(&self, shutdown_rx: &mut watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(POLL_INTERVAL);

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    self.scan_processes();
                }
                _ = shutdown_rx.changed() => {
                    info!("Process monitor shutting down");
                    return;
                }
            }
        }
    }

    fn scan_processes(&self) {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        let snapshot = match snapshot {
            Ok(h) => h,
            Err(e) => {
                error!("CreateToolhelp32Snapshot failed: {e}");
                return;
            }
        };

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut current_pids = HashSet::new();

        unsafe {
            if Process32FirstW(snapshot, &mut entry).is_ok() {
                loop {
                    let pid = entry.th32ProcessID;
                    current_pids.insert(pid);

                    let is_new = if let Ok(seen) = self.seen_pids.read() {
                        !seen.contains(&pid)
                    } else {
                        true
                    };

                    if is_new {
                        self.check_process(&entry);
                    }

                    if Process32NextW(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }

            let _ = CloseHandle(snapshot);
        }

        // Update seen PIDs
        if let Ok(mut seen) = self.seen_pids.write() {
            *seen = current_pids;
        }
    }

    fn is_tor(&self, path: &PathBuf) -> bool {
        let Some((modified, size)) = std::fs::metadata(path).ok().and_then(|m| Some((m.modified().ok()?, m.len()))) else {
            return false;
        };
        if let Some(known) = self.looked_into.read().ok().and_then(|known| known.get(path).copied()) {
            if (known.0, known.1) == (modified, size) {
                return known.2;
            }
        }
        let Ok(found) = identity::is_tor(path) else { return false };
        if let Ok(mut known) = self.looked_into.write() {
            known.insert(path.clone(), (modified, size, found));
        }
        found
    }

    fn check_process(&self, entry: &PROCESSENTRY32W) {
        let exe_name = wchar_to_string(&entry.szExeFile);
        let exe_lower = exe_name.to_lowercase();
        let pid = entry.th32ProcessID;

        // Check exe name
        if let Ok(exes) = self.blocked_exes.read() {
            if exes.contains(&exe_lower) {
                info!("Blocked process by name: {exe_name} (PID {pid})");
                self.kill_process(pid, &exe_name, "blocked exe name");
                return;
            }
        }

        // Get full path for deeper checks
        let full_path = match get_process_path(pid) {
            Some(p) => p,
            None => return,
        };

        let path_lower = full_path.to_string_lossy().to_lowercase();

        // Check path patterns
        if let Ok(paths) = self.blocked_paths.read() {
            for blocked_path in paths.iter() {
                if path_lower.contains(blocked_path) {
                    info!("Blocked process by path: {exe_name} at {} (PID {pid})", full_path.display());
                    self.kill_process(pid, &exe_name, "blocked path pattern");
                    return;
                }
            }
        }

        if let Some(name) = identity::original_name(&full_path) {
            if self.blocked_exes.read().is_ok_and(|exes| exes.contains(&name)) {
                info!("Blocked renamed process: {exe_name} is {name} (PID {pid})");
                self.kill_process(pid, &exe_name, &format!("renamed {name}"));
                return;
            }
        }

        if let Some(company) = identity::signer(&full_path) {
            if BLOCKED_SIGNERS.iter().any(|blocked| company.to_lowercase().contains(blocked)) {
                info!("Blocked process by maker: {exe_name} from {company} (PID {pid})");
                self.kill_process(pid, &exe_name, &format!("made by {company}"));
                return;
            }
        }

        if self.is_tor(&full_path) {
            info!("Blocked Tor under another name: {exe_name} (PID {pid})");
            self.kill_process(pid, &exe_name, "Tor under another name");
            return;
        }

        // Check SHA-256 hash
        if let Ok(hashes) = self.blocked_hashes.read() {
            if !hashes.is_empty() {
                if let Some(hash) = self.hasher.sha256(&full_path) {
                    if hashes.contains(&hash) {
                        info!("Blocked process by hash: {exe_name} hash={hash} (PID {pid})");
                        self.kill_process(pid, &exe_name, "blocked hash");
                        return;
                    }
                }
            }
        }

        debug!("Process allowed: {exe_name} (PID {pid})");
    }

    fn kill_process(&self, pid: u32, exe_name: &str, reason: &str) {
        if self.watch_only {
            if let Some(logger) = crate::logging::logger() {
                logger.log_would_block("would_block_app", exe_name, reason);
            }
            return;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, false, pid);
            match handle {
                Ok(h) => {
                    if let Err(e) = TerminateProcess(h, 1) {
                        warn!("TerminateProcess failed for {exe_name} (PID {pid}): {e}");
                    } else {
                        info!("Terminated {exe_name} (PID {pid}), reason: {reason}");
                    }
                    let _ = CloseHandle(h);
                }
                Err(e) => {
                    warn!("OpenProcess failed for {exe_name} (PID {pid}): {e}");
                }
            }
        }

        // Log to activity logger
        if let Some(logger) = crate::logging::logger() {
            logger.log_blocked_app(exe_name, None, None, reason);
        }
    }
}

fn get_process_path(pid: u32) -> Option<PathBuf> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid).ok()?;
        // Longer than MAX_PATH, or a program in a deep folder would escape every check.
        let mut buffer = vec![0u16; 32 * 1024];
        let mut size = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(buffer.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);
        result.ok()?;
        let os_string = OsString::from_wide(&buffer[..size as usize]);
        Some(PathBuf::from(os_string))
    }
}

/// Each running program once, with how many copies are open.
pub fn running_programs() -> Vec<String> {
    let mut counts: BTreeMap<String, (String, u32)> = BTreeMap::new();
    let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else { return Vec::new() };
    let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    unsafe {
        let mut more = Process32FirstW(snapshot, &mut entry).is_ok();
        while more {
            let name = wchar_to_string(&entry.szExeFile);
            counts.entry(name.to_lowercase()).or_insert((name, 0)).1 += 1;
            more = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);
    }
    counts.into_values().map(|(name, count)| if count > 1 { format!("{name} ({count})") } else { name }).collect()
}

fn wchar_to_string(chars: &[u16]) -> String {
    let len = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
    OsString::from_wide(&chars[..len])
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_only_mode_closes_nothing() {
        // Only the program this test starts is touched.
        let mut child = std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut config = FilterConfig::safe_defaults();
        config.watch_only = true;
        ProcessMonitor::new(&config).kill_process(child.id(), "ping.exe", "test");
        std::thread::sleep(Duration::from_millis(300));
        assert!(child.try_wait().unwrap().is_none(), "still running");
        config.watch_only = false;
        ProcessMonitor::new(&config).kill_process(child.id(), "ping.exe", "test");
        assert!(!child.wait().unwrap().success());
    }
}
