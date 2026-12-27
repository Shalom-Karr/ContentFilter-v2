use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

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
use super::identity::{self, Image};
use crate::config::FilterConfig;

const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// How often the file of a program may fail to open, so about 10 seconds.
const TRIES: u32 = 5;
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
    // Not xray.exe and clash.exe, which are also names of harmless programs. What is inside tells them apart.
    "v2ray.exe",
    "v2rayn.exe",
    "sing-box.exe",
    "mihomo.exe",
    "verge-mihomo.exe",
    "clash-verge.exe",
    "clash for windows.exe",
    "nekoray.exe",
    "nekobox.exe",
];

/// Part of the company name in the signature. These programs reach the internet through addresses shared
/// with ordinary sites, so the firewall cannot tell them apart, and their files are easily renamed.
const BLOCKED_SIGNERS: &[&str] = &[
    "psiphon", "ultrareach", "tor project", "nordvpn", "expressvpn", "mullvad", "surfshark", "openvpn", "wireguard",
    "windscribe", "private internet access", "cyberghost", "tunnelbear", "ipvanish", "anchorfree",
];

/// Part of the file names, the signatures and the folder of the VPN programs that "Work tools" allows.
const WORK_VPNS: [&str; 2] = ["openvpn", "wireguard"];

/// Closing one of these stops Windows itself, or the filter.
const NEVER_CLOSE: &[&str] = &[
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe", "sihost.exe", "logonui.exe", "userinit.exe",
    "content-filter-agent.exe", "content-filter-watchdog.exe", "shalomkarrfiltertray.exe",
    "shalomkarrfiltersetup.exe",
];

/// What was found in each file, for as long as the file stays the same.
pub(crate) struct Found<T>(Mutex<HashMap<PathBuf, (identity::Change, T)>>);

impl<T: Clone> Found<T> {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    /// Asks `look` only when it has to, because that reads the whole file. An answer of None is not kept.
    pub(crate) fn get(&self, image: &Image, look: impl FnOnce() -> Option<T>) -> Option<T> {
        let path = &image.path;
        let change = identity::last_change(&image.file);
        if let Some((known, found)) = self.0.lock().unwrap().get(path) {
            if Some(*known) == change {
                return Some(found.clone());
            }
        }
        let found = look()?;
        // Some questions go by the path, where another file can have stood meanwhile unless this one is held. So what lets a
        // program do something must be asked with a held file.
        if let Some(change) = change.filter(|change| identity::last_change(&image.file) == Some(*change)) {
            self.0.lock().unwrap().insert(path.to_path_buf(), (change, found.clone()));
        }
        Some(found)
    }
}

pub struct ProcessMonitor {
    blocked_exes: RwLock<HashSet<String>>,
    blocked_paths: RwLock<Vec<String>>,
    blocked_signers: Vec<&'static str>,
    /// With the time each began, because a new process can get the number of an ended one.
    seen_pids: RwLock<HashSet<(u32, Option<u64>)>>,
    /// How often the file of a running program could not be looked at.
    failed: Mutex<HashMap<(u32, Option<u64>), u32>>,
    /// Only record programs that would be closed.
    watch_only: bool,
    allow_work_tools: bool,
    /// Which way around the filter a file is, if any.
    looked_into: Found<Option<&'static str>>,
    /// The company whose signature Windows found valid, if any.
    verified: Found<Option<String>>,
    /// Full Internet Block: the only programs people may open. Empty means that nothing is closed for it.
    only: Vec<String>,
    /// When a program that is not in `only` was last recorded.
    recorded: Mutex<HashMap<PathBuf, Instant>>,
}

impl ProcessMonitor {
    pub fn new(config: &FilterConfig) -> Self {
        let is_blocked = |text: &str| !config.allow_work_tools || !WORK_VPNS.iter().any(|vpn| text.contains(vpn));
        let mut exes = HashSet::new();
        for name in DEFAULT_BLOCKED_EXES.iter().filter(|name| is_blocked(name)) {
            exes.insert(name.to_lowercase());
        }
        exes.extend(config.blocked_apps.iter().map(|app| app.to_lowercase()));
        exes.retain(|exe| !NEVER_CLOSE.contains(&exe.as_str()));

        let mut blocked_paths = vec![
            r"c:\program files\openvpn".to_string(),
            r"c:\program files\nordvpn".to_string(),
            r"c:\program files\expressvpn".to_string(),
            r"c:\program files\tor browser".to_string(),
            r"c:\program files (x86)\tor browser".to_string(),
        ];
        blocked_paths.retain(|path| is_blocked(path));

        Self {
            blocked_exes: RwLock::new(exes),
            blocked_paths: RwLock::new(blocked_paths),
            blocked_signers: BLOCKED_SIGNERS.iter().copied().filter(|company| is_blocked(company)).collect(),
            seen_pids: RwLock::new(HashSet::new()),
            failed: Mutex::new(HashMap::new()),
            watch_only: config.watch_only,
            allow_work_tools: config.allow_work_tools,
            looked_into: Found::new(),
            verified: Found::new(),
            only: if config.full_block { config.allowed_programs.iter().map(|name| name.to_lowercase()).collect() } else { Vec::new() },
            recorded: Mutex::new(HashMap::new()),
        }
    }

    pub async fn run(&self, shutdown_rx: &mut watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(POLL_INTERVAL);

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    // Reading a large program takes a while, and names must go on being answered.
                    tokio::task::block_in_place(|| self.scan_processes());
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
                    let pid = (pid, identity::began(pid));
                    let is_new = if let Ok(seen) = self.seen_pids.read() {
                        !seen.contains(&pid)
                    } else {
                        true
                    };

                    // One that could not be looked at is tried again the next time.
                    if !is_new || self.check_process(&entry) {
                        current_pids.insert(pid);
                    }

                    if Process32NextW(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }

            let _ = CloseHandle(snapshot);
        }

        self.failed.lock().unwrap().retain(|(pid, _), _| !identity::has_ended(*pid));
        // Update seen PIDs
        if let Ok(mut seen) = self.seen_pids.write() {
            *seen = current_pids;
        }
    }

    /// None when the file could not be read to its end.
    fn way_around(&self, image: &Image) -> Option<Option<&'static str>> {
        let blocked = |name: &str| !self.allow_work_tools || !WORK_VPNS.contains(&name.to_lowercase().as_str());
        self.looked_into.get(image, || identity::way_around(&image.file, blocked).ok())
    }

    /// None when the file could not be held: another one could stand in its place while Windows looks.
    fn verified_signer(&self, image: &Image) -> Option<String> {
        image.is_held.then(|| self.verified.get(image, || Some(identity::verified_signer(&image.path)))).flatten().flatten()
    }

    /// Returns whether it was looked at, so that it need not be again.
    fn check_process(&self, entry: &PROCESSENTRY32W) -> bool {
        let exe_name = wchar_to_string(&entry.szExeFile);
        let exe_lower = exe_name.to_lowercase();
        let pid = entry.th32ProcessID;

        // Check exe name
        if let Ok(exes) = self.blocked_exes.read() {
            if exes.contains(&exe_lower) {
                info!("Blocked process by name: {exe_name} (PID {pid})");
                self.kill_process(pid, &exe_name, "blocked exe name");
                return true;
            }
        }

        // Get full path for deeper checks
        let full_path = match get_process_path(pid) {
            Some(p) => p,
            None => return true,
        };

        let path_lower = full_path.to_string_lossy().to_lowercase();

        // Check path patterns
        if let Ok(paths) = self.blocked_paths.read() {
            for blocked_path in paths.iter() {
                if path_lower.contains(blocked_path) {
                    info!("Blocked process by path: {exe_name} at {} (PID {pid})", full_path.display());
                    self.kill_process(pid, &exe_name, "blocked path pattern");
                    return true;
                }
            }
        }

        let Some(image) = Image::of(pid) else { return self.could_not_look(pid, &exe_name, full_path) };

        if let Some(name) = identity::original_name(&image.file) {
            if self.blocked_exes.read().is_ok_and(|exes| exes.contains(&name)) {
                info!("Blocked renamed process: {exe_name} is {name} (PID {pid})");
                self.kill_process(pid, &exe_name, &format!("renamed {name}"));
                return true;
            }
        }

        if let Some(company) = identity::signer(&image.path) {
            if self.blocked_signers.iter().any(|blocked| company.to_lowercase().contains(blocked)) {
                info!("Blocked process by maker: {exe_name} from {company} (PID {pid})");
                self.kill_process(pid, &exe_name, &format!("made by {company}"));
                return true;
            }
        }

        // Someone can lock what is in a file and still let everyone open it.
        let Some(way_around) = self.way_around(&image) else { return self.could_not_look(pid, &exe_name, full_path) };
        if let Some(name) = way_around {
            info!("Blocked by what is inside: {exe_name} is {name} (PID {pid})");
            self.kill_process(pid, &exe_name, &format!("recognised as {name}"));
            return true;
        }

        if !self.only.is_empty() && identity::is_opened_by_a_person(pid) {
            // The full spelling, without short names such as `PROGRA~1`.
            let path = allowed::full_path(&image).unwrap_or(full_path);
            if !Program::read(&image, &path, &|| self.verified_signer(&image)).may_run(&self.only) {
                info!("Closed a program that is not on the list: {} (PID {pid})", path.display());
                let record = self.is_worth_recording(path, Instant::now());
                self.close(pid, &exe_name, "not on the list of Full Internet Block", record);
                return true;
            }
        }

        debug!("Process allowed: {exe_name} (PID {pid})");
        true
    }

    /// Someone can keep the file of a running program for themselves, or move its folder. A virus scanner or a backup does so
    /// for a moment, so the program is closed only when that goes on, and never where only an administrator could have put
    /// it. Returns whether that is all there is to do.
    fn could_not_look(&self, pid: u32, exe_name: &str, path: PathBuf) -> bool {
        let started = identity::started_from(pid).unwrap_or_default();
        // Programs on another PC cannot be opened by a service at all.
        if started.is_empty() || started.to_lowercase().starts_with(r"\device\mup\") || identity::has_ended(pid) || !identity::is_opened_by_a_person(pid) {
            return true;
        }
        let tries = {
            let mut failed = self.failed.lock().unwrap();
            let tries = failed.entry((pid, identity::began(pid))).or_default();
            *tries += 1;
            *tries
        };
        if tries < TRIES {
            return false;
        }
        if !identity::can_people_put_it_there(Path::new(&format!(r"\\?\{}", path.display()))) {
            let program = Program { path: &path, original_name: None, from_administrator: true, signer: &|| None, exists: &|_| false };
            if self.only.is_empty() || program.may_run(&self.only) {
                return true;
            }
        }
        info!("Closed a program whose file cannot be looked at: {} (PID {pid})", path.display());
        let record = self.is_worth_recording(path, Instant::now());
        self.close(pid, exe_name, "its file cannot be checked", record);
        true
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

pub(crate) fn get_process_path(pid: u32) -> Option<PathBuf> {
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

/// Number and file name of everything that runs. None if Windows does not say.
pub(crate) fn running() -> Option<Vec<(u32, String)>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
    let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    let mut found = Vec::new();
    unsafe {
        let mut more = Process32FirstW(snapshot, &mut entry).is_ok();
        while more {
            found.push((entry.th32ProcessID, wchar_to_string(&entry.szExeFile)));
            more = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);
    }
    Some(found)
}

/// Each running program once, with how many copies are open.
pub fn running_programs() -> Vec<String> {
    let mut counts: BTreeMap<String, (String, u32)> = BTreeMap::new();
    for (_, name) in running().unwrap_or_default() {
        counts.entry(name.to_lowercase()).or_insert((name, 0)).1 += 1;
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
    fn a_clash_program_is_closed_under_any_name() {
        let name = format!("notes-{}.exe", std::process::id());
        let copy = std::env::temp_dir().join(&name);
        let mark: Vec<u8> = b"/omohim/xebucatem/moc.buhtig".iter().rev().copied().collect();
        for (inside, closed) in [(vec![], false), (mark, true)] {
            // Windows still starts a program with something added at its end.
            std::fs::write(&copy, [std::fs::read(r"C:\Windows\System32\ping.exe").unwrap(), inside].concat()).unwrap();
            let mut child = std::process::Command::new(&copy)
                .args(["-n", "30", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            check(&ProcessMonitor::new(&FilterConfig::safe_defaults()), child.id(), &name);
            let ended = child.try_wait().unwrap().is_some();
            let _ = child.kill();
            let _ = child.wait();
            assert_eq!(ended, closed);
        }
        // A virus scanner can hold the copy for a moment.
        let _ = std::fs::remove_file(&copy);
    }

    /// The ordinary path of the second one leads to the first, which is harmless.
    #[test]
    fn a_program_in_a_folder_with_a_dot_at_its_end_is_looked_into() {
        let folder = format!(r"\\?\{}", std::env::temp_dir().join(format!("dotted-{}", std::process::id())).display());
        let program = std::fs::read(r"C:\Windows\System32\ping.exe").unwrap();
        let mark: Vec<u8> = b"/omohim/xebucatem/moc.buhtig".iter().rev().copied().collect();
        let dotted = format!(r"{folder}.\notes.exe");
        for (path, inside) in [(format!(r"{folder}\notes.exe"), vec![]), (dotted.clone(), mark)] {
            std::fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
            std::fs::write(&path, [program.clone(), inside].concat()).unwrap();
        }
        let mut child = std::process::Command::new(&dotted).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        check(&ProcessMonitor::new(&FilterConfig::safe_defaults()), child.id(), "notes.exe");
        let ended = child.try_wait().unwrap().is_some();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&folder);
        let _ = std::fs::remove_dir_all(format!("{folder}."));
        assert!(ended);
    }

    #[test]
    fn a_program_whose_file_someone_keeps_for_themselves_is_closed_after_a_while() {
        let folder = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("locked-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let program = folder.join("notes.exe");
        std::fs::copy(r"C:\Windows\System32\ping.exe", &program).unwrap();
        let start = |program: &Path| std::process::Command::new(program).args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        let look = |monitor: &ProcessMonitor, pid| {
            let mut entry = PROCESSENTRY32W { th32ProcessID: pid, ..Default::default() };
            "notes.exe".encode_utf16().enumerate().for_each(|(n, c)| entry.szExeFile[n] = c);
            monitor.check_process(&entry)
        };
        let monitor = ProcessMonitor::new(&FilterConfig::safe_defaults());
        let mut child = start(&program);
        let locked = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::File::options().read(true).share_mode(0).open(&program).unwrap()
        };
        let by_a_person = identity::is_opened_by_a_person(child.id());
        let first: Vec<bool> = (1..TRIES).map(|_| look(&monitor, child.id())).collect();
        let runs_until_then = child.try_wait().unwrap().is_none();
        let last = look(&monitor, child.id());
        std::thread::sleep(Duration::from_millis(300));
        let closed = child.try_wait().unwrap().is_some();
        // It has ended, but this test still holds its handle.
        let again = look(&monitor, child.id());
        drop(locked);
        let _ = child.kill();
        let _ = child.wait();

        // The same when everyone may open the file, and only what is in it is locked.
        let mut child = start(&program);
        let locked = std::fs::File::open(&program).unwrap();
        locked.lock().unwrap();
        let contents: Vec<bool> = (0..TRIES).map(|_| look(&monitor, child.id())).collect();
        std::thread::sleep(Duration::from_millis(300));
        let contents = (contents, child.try_wait().unwrap().is_some());
        drop(locked);
        let _ = child.kill();
        let _ = child.wait();

        // Only for a moment, as a virus scanner does.
        let mut child = start(&program);
        let locked = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::File::options().read(true).share_mode(0).open(&program).unwrap()
        };
        look(&monitor, child.id());
        drop(locked);
        let then = (look(&monitor, child.id()), child.try_wait().unwrap().is_none());
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&folder);
        assert!(runs_until_then && last && again);
        assert_eq!(then, (true, true));
        // Where tests run as a service, as on a build server, no program counts as opened by a person.
        assert_eq!((first.contains(&true), closed), (!by_a_person, by_a_person));
        assert_eq!(contents, (if by_a_person { vec![false, false, false, false, true] } else { vec![true; 5] }, by_a_person));
    }

    #[test]
    fn only_a_place_that_people_can_change_makes_a_locked_program_suspicious() {
        let can = |path: &str| identity::can_people_put_it_there(Path::new(&format!(r"\\?\{path}")));
        let locked = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::File::options().read(true).share_mode(0).open(r"C:\Windows\System32\winver.exe")
        };
        assert!(!can(r"C:\Windows\System32\winver.exe"), "also while someone keeps it for themselves");
        drop(locked);
        assert!(!can(r"C:\Program Files\an app that was just updated\app.exe") && !can(r"C:\Windows\System32\gone.exe"));
        let mine = std::env::temp_dir().join("gone.exe");
        assert!(can(mine.to_str().unwrap()) && can(r"C:\a folder of someone\app.exe") && can(r"C:\Windows\Temp\app.exe"));
    }

    #[test]
    fn a_program_with_the_size_and_time_of_a_harmless_one_is_looked_into_again() {
        let file = std::env::temp_dir().join(format!("swapped-{}.exe", std::process::id()));
        let mark: Vec<u8> = b"/omohim/xebucatem/moc.buhtig".iter().rev().copied().collect();
        let monitor = ProcessMonitor::new(&FilterConfig::safe_defaults());
        std::fs::write(&file, vec![b'x'; mark.len()]).unwrap();
        let time = std::fs::metadata(&file).unwrap().modified().unwrap();
        let way_around = |path: &Path| monitor.way_around(&Image::hold(path.into()).unwrap()).unwrap();
        assert_eq!((way_around(&file), way_around(&file)), (None, None));
        std::fs::write(&file, &mark).unwrap();
        std::fs::File::options().write(true).open(&file).unwrap().set_modified(time).unwrap();
        let found = way_around(&file);
        std::fs::remove_file(&file).unwrap();
        assert_eq!(found, Some("Clash"));
    }

    #[test]
    fn a_file_is_read_again_only_after_a_change() {
        let file = std::env::temp_dir().join(format!("remembered-{}.bin", std::process::id()));
        let found = Found::new();
        std::fs::write(&file, "one").unwrap();
        // A drive without a journal has no number, and then each look is a new one.
        let open = || Image::hold(file.clone()).unwrap();
        let journal = identity::last_change(&open().file).is_some();
        assert_eq!(found.get(&open(), || Some(1)), Some(1));
        assert_eq!(found.get(&open(), || Some(2)), Some(if journal { 1 } else { 2 }));
        std::fs::write(&file, "two").unwrap();
        assert_eq!((found.get(&open(), || None), found.get(&open(), || Some(3))), (None, Some(3)));
        // Also without holding it, or a large file would be read at every try. Not when it changes meanwhile.
        std::fs::write(&file, "three").unwrap();
        let shared = || Image::open(file.clone()).unwrap();
        let changed = found.get(&shared(), || std::fs::write(&file, "four").ok().map(|()| 4));
        assert_eq!((changed, found.get(&shared(), || Some(5))), (Some(4), Some(5)));
        assert_eq!(found.get(&shared(), || Some(6)), Some(if journal { 5 } else { 6 }));
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn a_repacked_wireguard_or_openvpn_is_known_unless_work_tools_allow_it() {
        let file = std::env::temp_dir().join(format!("repacked-{}.exe", std::process::id()));
        for (name, reversed) in [("OpenVPN", &b"txetnoc SLT/LSS gnisu-eR"[..]), ("WireGuard", b"reganam/swodniw/draugeriw/moc.4c2xz.gnalog")] {
            std::fs::write(&file, reversed.iter().rev().copied().collect::<Vec<u8>>()).unwrap();
            for (allow_work_tools, found) in [(false, Some(name)), (true, None)] {
                let monitor = ProcessMonitor::new(&FilterConfig { allow_work_tools, ..FilterConfig::safe_defaults() });
                assert_eq!(monitor.way_around(&Image::hold(file.clone()).unwrap()), Some(found));
            }
        }
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn programs_that_get_around_the_filter_are_known_by_name() {
        let monitor = ProcessMonitor::new(&FilterConfig::safe_defaults());
        let exes = monitor.blocked_exes.read().unwrap();
        for name in ["v2ray.exe", "v2rayn.exe", "sing-box.exe", "mihomo.exe", "clash-verge.exe", "nekoray.exe"] {
            assert!(exes.contains(name), "{name}");
        }
        assert!(!exes.contains("clash.exe") && !exes.contains("xray.exe"), "also a compiler and a cloud tool");
    }

    #[test]
    fn work_tools_allow_wireguard_and_openvpn_and_no_other_vpn() {
        let blocks = |allow_work_tools, blocked_apps: &[&str]| {
            let blocked_apps = blocked_apps.iter().map(|name| name.to_string()).collect();
            let monitor = ProcessMonitor::new(&FilterConfig { allow_work_tools, blocked_apps, ..FilterConfig::safe_defaults() });
            let mut all: Vec<String> = monitor.blocked_exes.read().unwrap().iter().cloned().collect();
            all.extend(monitor.blocked_paths.read().unwrap().iter().cloned());
            all.extend(monitor.blocked_signers.iter().map(|company| company.to_string()));
            all.sort();
            all
        };
        let (off, on) = (blocks(false, &[]), blocks(true, &[]));
        let opened: Vec<&str> = off.iter().filter(|name| !on.contains(name)).map(String::as_str).collect();
        assert_eq!(opened, [r"c:\program files\openvpn", "openvpn", "openvpn.exe", "wireguard", "wireguard.exe"]);
        assert!(blocks(true, &["WireGuard.exe"]).contains(&"wireguard.exe".to_string()), "the manager blocked it by name");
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
