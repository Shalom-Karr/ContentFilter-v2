use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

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

use super::allowed::{self, Program};
use super::identity;
use crate::config::FilterConfig;

const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Some programs start again and again after they are closed.
const RECORD_AGAIN: Duration = Duration::from_secs(60 * 60);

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
    seen_pids: RwLock<HashSet<u32>>,
    /// Only record programs that would be closed.
    watch_only: bool,
    /// Files already looked into: when they were changed, their size, and whether they are Tor.
    looked_into: RwLock<HashMap<PathBuf, (SystemTime, u64, bool)>>,
    /// Full Internet Block: the only programs people may open. Empty means that nothing is closed for it.
    only: Vec<String>,
    /// When a program that is not in `only` was last recorded.
    recorded: Mutex<HashMap<PathBuf, Instant>>,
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
            seen_pids: RwLock::new(HashSet::new()),
            watch_only: config.watch_only,
            looked_into: RwLock::new(HashMap::new()),
            only: if config.full_block { config.allowed_programs.iter().map(|name| name.to_lowercase()).collect() } else { Vec::new() },
            recorded: Mutex::new(HashMap::new()),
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

        if !self.only.is_empty() && identity::is_opened_by_a_person(pid) {
            let path = allowed::full_path(&full_path);
            if !Program::read(&path, &|| identity::verified_signer(&path)).may_run(&self.only) {
                info!("Closed a program that is not on the list: {} (PID {pid})", path.display());
                let record = self.is_worth_recording(path, Instant::now());
                self.close(pid, &exe_name, "not on the list of Full Internet Block", record);
                return;
            }
        }

        debug!("Process allowed: {exe_name} (PID {pid})");
    }

    fn is_worth_recording(&self, path: PathBuf, now: Instant) -> bool {
        let mut recorded = self.recorded.lock().unwrap();
        let worth = recorded.get(&path).is_none_or(|last| now.duration_since(*last) >= RECORD_AGAIN);
        if worth {
            recorded.insert(path, now);
        }
        worth
    }

    fn kill_process(&self, pid: u32, exe_name: &str, reason: &str) {
        self.close(pid, exe_name, reason, true);
    }

    fn close(&self, pid: u32, exe_name: &str, reason: &str, record: bool) {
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
        if let Some(logger) = crate::logging::logger().filter(|_| record) {
            logger.log_blocked_app(exe_name, reason);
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
pub fn first_pid(name: &str) -> Option<u32> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
    let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    unsafe {
        let mut more = Process32FirstW(snapshot, &mut entry).is_ok();
        while more && !wchar_to_string(&entry.szExeFile).eq_ignore_ascii_case(name) {
            more = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);
        more.then_some(entry.th32ProcessID)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Looks only at the program that the test started, never at the others on this PC.
    fn check(monitor: &ProcessMonitor, pid: u32, name: &str) {
        let mut entry = PROCESSENTRY32W { th32ProcessID: pid, ..Default::default() };
        name.encode_utf16().enumerate().for_each(|(n, c)| entry.szExeFile[n] = c);
        monitor.check_process(&entry);
        std::thread::sleep(Duration::from_millis(300));
    }

    #[test]
    fn full_block_closes_a_program_that_is_not_listed() {
        // A copy outside the Windows folder, so it counts as a program someone brought.
        let copy = std::env::temp_dir().join(format!("brought-{}.exe", std::process::id()));
        std::fs::copy(r"C:\Windows\System32\ping.exe", &copy).unwrap();
        let mut child = std::process::Command::new(&copy)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let config = |full_block, list: &[&str]| FilterConfig {
            full_block,
            allowed_programs: list.iter().map(|name| name.to_string()).collect(),
            ..FilterConfig::safe_defaults()
        };
        for (config, why) in [(config(true, &[]), "an empty list closes nothing"), (config(false, &["winword.exe"]), "the block is off")] {
            check(&ProcessMonitor::new(&config), child.id(), "brought.exe");
            assert!(child.try_wait().unwrap().is_none(), "{why}");
        }
        // Where tests run as a service, as on a build server, no program counts as opened by a person.
        if identity::is_opened_by_a_person(child.id()) {
            check(&ProcessMonitor::new(&config(true, &["winword.exe"])), child.id(), "brought.exe");
            let start = Instant::now();
            while child.try_wait().unwrap().is_none() {
                assert!(start.elapsed() < Duration::from_secs(10), "still running");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        // A virus scanner can hold the copy for a moment.
        let _ = std::fs::remove_file(&copy);
    }

    #[test]
    fn a_program_that_starts_again_and_again_is_recorded_once_an_hour() {
        let monitor = ProcessMonitor::new(&FilterConfig::safe_defaults());
        let (start, minute) = (Instant::now(), Duration::from_secs(60));
        let worth = |path: &str, minutes| monitor.is_worth_recording(path.into(), start + minute * minutes);
        assert!(worth("a.exe", 0) && worth("b.exe", 0) && !worth("a.exe", 59) && worth("a.exe", 60) && !worth("a.exe", 61));
    }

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
