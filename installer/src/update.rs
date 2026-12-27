//! Replaces the installed programs with the ones next to this file, started by the agent as SYSTEM.
//! The old programs come back if the new ones do not filter or cannot reach the internet. A journal and a
//! service that looks for one each time the PC starts finish the work after a power loss.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use content_filter_watchdog::files;
use filter_release::{is_newer, Manifest, FILES, MANIFEST, SIGNATURE};
use serde::{Deserialize, Serialize};
use windows::core::HSTRING;
use windows::Win32::System::Registry::{RegCloseKey, RegFlushKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::health::{self, Limits, Verdict};
use crate::{run_sc, set_recovery, stop_service, DATA_DIR, INSTALL_DIR, UNINSTALL_KEY};

/// Made once by setup and kept. An update that registered a program of its own to start with Windows, from the data
/// folder, looked like malware: Microsoft Defender removed setup in the middle of one.
pub const RESUME_SERVICE: &str = "ContentFilterUpdate";
const RESUME_PROGRAM: &str = "finish.exe";
const HEALTHY_WITHIN: Duration = Duration::from_secs(90);
/// Shorter when nothing answers, because no new site opens until the old version is back.
const ANSWERS_WITHIN: Duration = Duration::from_secs(60);
/// The network can be slow to come up when the PC starts.
const HEALTHY_WITHIN_AFTER_BOOT: Duration = Duration::from_secs(5 * 60);
/// Going back does not help when the connection is down, so it gets time to return.
const ONLINE_WITHIN: Duration = Duration::from_secs(5 * 60);
const MAX_RESUMES: u32 = 5;
const JOURNAL: &str = "journal.json";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug, Default)]
enum Stage {
    #[default]
    /// Some of the installed programs may be new and others old.
    Replacing,
    /// All are new, and not yet known to work.
    Checking,
    /// Some may be old again.
    GoingBack,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
struct Outcome {
    /// What the agent tells the dashboard.
    event: String,
    /// None if the new version works.
    error: Option<String>,
}

impl Outcome {
    fn updated() -> Self {
        Self { event: "updated".into(), error: None }
    }

    /// The old version works.
    fn failed(reason: String) -> Self {
        Self { event: "update_failed".into(), error: Some(reason) }
    }

    /// Nobody knows whether this PC is filtered.
    fn unconfirmed(reason: String) -> Self {
        Self { event: "update_unconfirmed".into(), error: Some(reason) }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Journal {
    version: String,
    stage: Stage,
    /// How often the PC started with this journal.
    resumes: u32,
    /// Of the old version, if it answered before the update.
    #[serde(default)]
    old_version: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    /// What the old version said was wrong before the update. None if it did not say.
    #[serde(default)]
    old_problems: Option<Vec<String>>,
    /// Only here when the result file could not be written.
    #[serde(default)]
    outcome: Option<Outcome>,
}

/// Tries for two seconds, because a virus scanner may have the file open for a moment.
fn patiently(write: impl Fn() -> std::io::Result<()>) -> std::io::Result<()> {
    let mut result = write();
    for _ in 0..10 {
        if result.is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(200));
        result = write();
    }
    result
}

impl Journal {
    fn load(folder: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(folder.join(JOURNAL)).ok()?).ok()
    }

    /// The file is complete at all times, also when the power fails here.
    fn save(&self, folder: &Path) -> Result<(), String> {
        let new = folder.join("journal.new");
        patiently(|| {
            files::save(&new, serde_json::json!(self).to_string().as_bytes())
                .and_then(|()| std::fs::rename(&new, folder.join(JOURNAL)))
        })
        .map_err(|e| format!("The update journal could not be written: {e}"))
    }

    /// The right version answers, and it still has the settings of this PC.
    fn expects(&self, status: &serde_json::Value, new: bool) -> Result<(), &'static str> {
        let right = match (&self.old_version, new) {
            (_, true) => status["version"] == self.version,
            (Some(old), false) => status["version"] == *old,
            (None, false) => status["version"] != self.version,
        };
        if !right {
            return Err("another version is running");
        }
        if self.device_id.as_ref().is_some_and(|id| status["device_id"] != *id) {
            return Err("it lost the settings of this PC");
        }
        // Only what the old version could do, or going back would not help.
        let fresh = |problem: &str, before: &str| {
            let old_had_none = self.old_problems.as_ref().is_some_and(|old| !old.iter().any(|p| p == before));
            new && old_had_none && health::has_problem(status, problem)
        };
        if fresh("settings_not_saved", "settings_not_saved") {
            return Err("it could not save its settings");
        }
        // Lists that are only missing are still being downloaded, and that does not count against it.
        if fresh("lists_unreadable", "lists") {
            return Err("it cannot read its lists of sites");
        }
        Ok(())
    }
}

#[derive(PartialEq, Debug)]
enum Next {
    CleanUp,
    Report(Outcome),
    Check,
    GoBack,
    GiveUp,
}

/// What to do about a journal found when the PC starts. `finished` means the result is already known.
fn next(journal: Option<&Journal>, finished: bool) -> Next {
    match journal {
        Some(Journal { outcome: Some(outcome), .. }) => Next::Report(outcome.clone()),
        Some(j) if !finished => match j.stage {
            _ if j.resumes >= MAX_RESUMES => Next::GiveUp,
            // Only once: the new version may be what keeps bringing the PC down.
            Stage::Checking if j.resumes == 0 => Next::Check,
            _ => Next::GoBack,
        },
        _ => Next::CleanUp,
    }
}

fn result_file() -> PathBuf {
    Path::new(DATA_DIR).join("update-result.json")
}

fn is_finished(result: &Path, version: &str) -> bool {
    std::fs::read(result)
        .ok()
        .and_then(|data| serde_json::from_slice::<serde_json::Value>(&data).ok())
        .is_some_and(|r| r["version"] == version)
}

fn copy_all(from: &Path, to: &Path, suffix: &str) -> Result<(), String> {
    copy_checked(from, to, suffix, &|_, _| Ok(()))
}

type Check<'a> = &'a dyn Fn(&str, &[u8]) -> Result<(), String>;

/// Microsoft Defender has blocked or removed this file on working PCs. Such a PC must still get a new filter, so an
/// update goes on without it, and puts the new one in its place when that is possible.
const UNINSTALLER: &str = "ShalomKarrFilterSetup.exe";

/// What is written is what was checked, whatever happens to the file meanwhile.
fn copy_checked(from: &Path, to: &Path, suffix: &str, check: Check) -> Result<(), String> {
    for name in FILES {
        let copy = to.join(format!("{name}{suffix}"));
        let result = match std::fs::read(from.join(name)) {
            Ok(data) => {
                check(name, &data)?;
                files::save(&copy, &data).map_err(|e| format!("{name} could not be copied: {e}"))
            }
            Err(e) => Err(format!("{name} could not be read: {e}")),
        };
        if name == UNINSTALLER && result.is_err() {
            // Not an older or a broken one instead.
            let _ = std::fs::remove_file(&copy);
            continue;
        }
        result?;
    }
    Ok(())
}

/// The first version whose agent leaves the signed list beside the programs.
const LEAVES_THE_LIST: &str = "0.5.1";

/// The signed list of the programs in this folder. None if the running version is too old to leave one.
fn staged(folder: &Path, version: &str, running: Option<&str>, verify: fn(&[u8], &[u8]) -> Result<Manifest, String>) -> Result<Option<Manifest>, String> {
    let read = |name: &str| std::fs::read(folder.join(name)).ok();
    match (read(MANIFEST), read(SIGNATURE)) {
        (Some(list), Some(signature)) => {
            let release = verify(&list, &signature)?;
            if release.version != version {
                return Err(format!("The files are of version {}, not {version}", release.version));
            }
            Ok(Some(release))
        }
        _ if running.is_some_and(|running| is_newer(LEAVES_THE_LIST, running)) => Ok(None),
        _ => Err("The update has no signed list of its files".into()),
    }
}

/// Puts each `name.new` in place of an installed program, which may be running.
fn replace_all(dir: &Path) -> Result<(), String> {
    for name in FILES {
        let result = files::replace(&dir.join(format!("{name}.new")), &dir.join(name));
        if name != UNINSTALLER {
            result.map_err(|e| format!("{name} could not be replaced: {e}"))?;
        }
    }
    Ok(())
}

/// Names cannot be looked up while the agent is stopped, so everything slow happens before that. `note` is written right
/// before the first program is replaced: a note without a change would only keep the PC from updating.
fn swap(folder: &Path, check: Check, note: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    copy_checked(folder, Path::new(INSTALL_DIR), ".new", check)?;
    let stop_watchdog = || stop_service("ContentFilterWatchdog", "content-filter-watchdog.exe");
    // The watchdog would take the new agent file for tampering.
    stop_watchdog()?;
    note()?;
    replace_all(Path::new(INSTALL_DIR))?;
    // Windows may have started it meanwhile, when the PC is starting. It would put the replaced file back.
    stop_watchdog()?;
    // Microsoft Defender has ended this program in the middle of an update. The watchdog waits while setup runs, and
    // starts the agent when setup is gone. Without it the PC would have no filter and no internet until a restart.
    let _ = run_sc(&["start", "ContentFilterWatchdog"]);
    stop_service("ContentFilterAgent", "content-filter-agent.exe")
}

fn start() {
    let _ = run_sc(&["start", "ContentFilterAgent"]);
    let _ = run_sc(&["start", "ContentFilterWatchdog"]);
    set_recovery();
}

fn start_and_check(journal: &Journal, silent: Duration, bad: Duration) -> Result<(), String> {
    // Before the start, because Windows can take a minute to give up on a program that hangs.
    let begun = Instant::now();
    start();
    match health::wait(begun, &Limits { silent, bad, offline: ONLINE_WITHIN }, || {
        health::check(|status| journal.expects(status, true))
    }) {
        Verdict::Working(_) => Ok(()),
        // It filters, and the missing internet is not its fault.
        Verdict::NoInternet(_) if health::no_network() => Ok(()),
        Verdict::NoInternet(_) => Err("The new version could not reach the internet".to_string()),
        Verdict::Silent(why) | Verdict::Bad(why) => Err(format!("The new version did not work: {why}")),
    }
}

fn start_and_check_old(journal: &Journal) -> Verdict {
    let begun = Instant::now();
    start();
    // Not longer: version 0.4.0 reads the result 150 seconds after it starts.
    let limits = Limits { silent: ANSWERS_WITHIN, bad: HEALTHY_WITHIN, offline: Duration::ZERO };
    health::wait(begun, &limits, || health::check(|status| journal.expects(status, false)))
}

fn after_going_back(reason: String, old: Verdict) -> Outcome {
    match old {
        Verdict::Working(_) => Outcome::failed(reason),
        Verdict::NoInternet(_) => {
            Outcome::failed(format!("{reason}. The old version has no internet either, so the connection may be down"))
        }
        Verdict::Silent(why) | Verdict::Bad(why) => {
            Outcome::unconfirmed(format!("{reason}. The old files are back, but it is not confirmed that they work: {why}"))
        }
    }
}

/// Quoted, because Windows would otherwise also try C:\Program.exe.
fn resume_command() -> String {
    format!(r#""{INSTALL_DIR}\{RESUME_PROGRAM}" /finish-update"#)
}

/// Makes Windows start a copy of this program after a power loss. In an update it is the one new program that has
/// already shown that it runs, so this does not depend on the agent or watchdog being replaced.
fn register_resume() -> Result<(), String> {
    let program = Path::new(INSTALL_DIR).join(RESUME_PROGRAM);
    let new = program.with_extension("exe.new");
    std::env::current_exe()
        .and_then(std::fs::read)
        .and_then(|data| files::save(&new, &data))
        .and_then(|()| files::replace(&new, &program))
        .map_err(|e| format!("Setup could not be copied: {e}"))?;
    let is_there = health::service(RESUME_SERVICE).is_ok_and(|service| service.is_some());
    // One left by 0.5.0 starts a program in the data folder.
    let (action, command) = (if is_there { "config" } else { "create" }, resume_command());
    run_sc(&[action, RESUME_SERVICE, "binPath=", &command, "start=", "auto", "DisplayName=", "ShalomKarr Content Filter Update"])?;
    flush(&format!(r"SYSTEM\CurrentControlSet\Services\{RESUME_SERVICE}")).map_err(|e| format!("The update service could not be saved: {e}"))
}

/// Windows writes changes of the registry to the disk seconds later, which may be too late.
pub fn flush(path: &str) -> windows::core::Result<()> {
    unsafe {
        let mut key = HKEY::default();
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, &HSTRING::from(path), 0, KEY_READ, &mut key).ok()?;
        let result = RegFlushKey(key).ok();
        let _ = RegCloseKey(key);
        result
    }
}

/// After an Err the programs may be mixed, and the journal stays for the next start of the PC.
fn apply(folder: &Path, journal: &mut Journal) -> Result<Outcome, String> {
    let release = match staged(folder, &journal.version, journal.old_version.as_deref(), filter_release::verify) {
        Ok(release) => release,
        Err(e) => return Ok(Outcome::failed(e)),
    };
    let check = |name: &str, data: &[u8]| release.as_ref().map_or(Ok(()), |release| release.check_file(name, data));
    let backup = folder.join("previous");
    let prepared = std::fs::create_dir_all(&backup)
        .map_err(|e| e.to_string())
        .and_then(|()| copy_all(Path::new(INSTALL_DIR), &backup, ""));
    if let Err(e) = prepared {
        return Ok(Outcome::failed(e));
    }
    // It is only needed when the power fails, and Microsoft Defender may block its program as well.
    let _ = register_resume();

    let result = swap(folder, &check, || journal.save(folder))
        .and_then(|()| {
            journal.stage = Stage::Checking;
            journal.save(folder)
        })
        .and_then(|()| start_and_check(journal, ANSWERS_WITHIN, HEALTHY_WITHIN));
    match result {
        Ok(()) => Ok(Outcome::updated()),
        Err(e) => go_back(folder, journal, e),
    }
}

fn go_back(folder: &Path, journal: &mut Journal, reason: String) -> Result<Outcome, String> {
    journal.stage = Stage::GoingBack;
    // Going back matters more than the note about it. An older note also leads back here.
    let _ = journal.save(folder);
    let swapped = swap(&folder.join("previous"), &|_, _| Ok(()), || Ok(()));
    // An older version knows neither these rules, which would leave every new program offline, nor these policies. One that
    // does puts them back.
    content_filter_agent::inspect::keep_scripts_out_of_browsers(false);
    content_filter_agent::inspect::keep_sites_off_this_pc(false);
    let left = patiently(remove_program_rules).is_err();
    let marker = Path::new(INSTALL_DIR).join(RULES_LEFT);
    if left {
        let _ = files::save(&marker, b"");
    }
    let reason = if left { format!("{reason}. {RULES_LEFT_TEXT}") } else { reason };
    if let Err(e) = swapped {
        start();
        return Err(format!("{reason}. Going back also failed: {e}"));
    }
    Ok(after_going_back(reason, start_and_check_old(journal)))
}

/// There while the rules for programs could not be removed for an older version.
const RULES_LEFT: &str = "program-rules-left";
const RULES_LEFT_TEXT: &str = "The firewall rules for programs could not be removed, so new programs stay offline. This is tried again at each start of the PC";

fn remove_program_rules() -> std::io::Result<()> {
    content_filter_agent::wfp::programs::remove().map(drop).map_err(std::io::Error::other)
}

/// At the start of the PC. The marker stays until it has worked.
fn remove_left_rules(marker: &Path, remove: impl Fn() -> std::io::Result<()>) {
    if marker.exists() && patiently(remove).is_ok() {
        let _ = std::fs::remove_file(marker);
    }
}

/// Returns false if the result could not be written. The journal then keeps it for the next start of the
/// PC, or if that fails too, the stage, from which the outcome is worked out again.
fn record(folder: &Path, journal: &mut Journal, result: &Path, outcome: Outcome) -> bool {
    let text = serde_json::json!({ "version": journal.version, "error": outcome.error, "event": outcome.event }).to_string();
    if patiently(|| files::save(result, text.as_bytes())).is_ok() {
        return true;
    }
    journal.outcome = Some(outcome);
    let _ = journal.save(folder);
    false
}

/// The result comes first: a journal that is still there after it is known to be finished.
fn finish(folder: &Path, journal: &mut Journal, outcome: Outcome) {
    if outcome.error.is_none() {
        crate::write_uninstall_entry(UNINSTALL_KEY, &journal.version);
        let _ = crate::create_start_menu_shortcut();
        // The new version keeps these rules itself.
        let _ = std::fs::remove_file(Path::new(INSTALL_DIR).join(RULES_LEFT));
        // The extension ID can change between versions.
        crate::install_extension_policy();
    }
    if record(folder, journal, &result_file(), outcome) {
        clean_up(folder);
    }
}

fn clean_up(folder: &Path) {
    let _ = std::fs::remove_file(folder.join(JOURNAL));
    for name in FILES {
        let _ = std::fs::remove_file(Path::new(INSTALL_DIR).join(format!("{name}.old")));
    }
}

/// Only the locked folder the agent fills, and only what it already checked.
fn own_folder() -> Option<PathBuf> {
    let folder = std::env::current_exe().ok()?.parent()?.to_path_buf();
    folder.starts_with(DATA_DIR).then_some(folder)
}

pub fn run(version: &str) {
    let (Some(folder), Some(_lock)) = (own_folder(), files::hold_setup_lock()) else { return };
    let _ = std::fs::remove_file(result_file());
    let before = health::status().unwrap_or_default();
    let known = |name: &str| before[name].as_str().filter(|text| !text.is_empty()).map(String::from);
    let (old_version, device_id) = (known("version"), known("device_id"));
    let old_problems = serde_json::from_value(before["problems"].clone()).ok();
    let mut journal = Journal { version: version.to_string(), old_version, device_id, old_problems, ..Journal::default() };
    if let Ok(outcome) = apply(&folder, &mut journal) {
        finish(&folder, &mut journal, outcome);
    }
}

/// Where the agent puts an update.
fn update_folder() -> PathBuf {
    Path::new(DATA_DIR).join("update")
}

fn resume() {
    remove_left_rules(&Path::new(INSTALL_DIR).join(RULES_LEFT), remove_program_rules);
    let folder = update_folder();
    // Nearly every start of the PC. The watchdog pauses while someone holds the lock, so not even that.
    if !folder.join(JOURNAL).exists() {
        return;
    }
    let Some(_lock) = files::hold_setup_lock() else { return };
    let journal = Journal::load(&folder);
    let next = next(journal.as_ref(), journal.as_ref().is_some_and(|j| is_finished(&result_file(), &j.version)));
    let Some(mut journal) = journal else { return clean_up(&folder) };
    journal.resumes += 1;
    let _ = journal.save(&folder);

    let interrupted = || "The PC was switched off during the update".to_string();
    let outcome = match next {
        Next::CleanUp => return clean_up(&folder),
        Next::Report(outcome) => Ok(outcome),
        Next::GiveUp => {
            start();
            Ok(Outcome::unconfirmed(format!("The update could not be finished or undone in {MAX_RESUMES} starts of the PC")))
        }
        Next::GoBack => go_back(&folder, &mut journal, interrupted()),
        Next::Check => match start_and_check(&journal, HEALTHY_WITHIN_AFTER_BOOT, HEALTHY_WITHIN_AFTER_BOOT) {
            Ok(()) => Ok(Outcome::updated()),
            Err(e) => go_back(&folder, &mut journal, format!("{}. {e}", interrupted())),
        },
    };
    if let Ok(outcome) = outcome {
        finish(&folder, &mut journal, outcome);
    }
}

define_windows_service!(ffi_resume_main, resume_main);

/// Started by Windows as RESUME_SERVICE.
pub fn run_resume_service() {
    let _ = service_dispatcher::start(RESUME_SERVICE, ffi_resume_main);
}

fn resume_main(_args: Vec<std::ffi::OsString>) {
    let handler = |control| match control {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(RESUME_SERVICE, handler) else { return };
    let report = |current_state| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        });
    };
    report(ServiceState::Running);
    resume();
    report(ServiceState::Stopped);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal(stage: Stage, resumes: u32) -> Journal {
        Journal { version: "1.2.3".into(), stage, resumes, ..Journal::default() }
    }

    #[test]
    fn a_result_that_cannot_be_written_is_kept_for_the_next_start() {
        let dir = std::env::temp_dir().join(format!("filter-result-{}", std::process::id()));
        let result = dir.join("result.json");
        // A folder with that name cannot be written as a file.
        std::fs::create_dir_all(&result).unwrap();
        let outcome = Outcome::unconfirmed("why".into());
        journal(Stage::GoingBack, 0).save(&dir).unwrap();
        assert!(!record(&dir, &mut journal(Stage::GoingBack, 0), &result, outcome.clone()));

        let mut kept = Journal::load(&dir).unwrap();
        // Also after many starts, and when an older result for the same version is there.
        kept.resumes = MAX_RESUMES;
        assert_eq!(next(Some(&kept), true), Next::Report(outcome.clone()));

        std::fs::remove_dir(&result).unwrap();
        assert!(record(&dir, &mut kept, &result, outcome));
        assert!(is_finished(&result, "1.2.3"));
        let written: serde_json::Value = serde_json::from_slice(&std::fs::read(&result).unwrap()).unwrap();
        assert_eq!(written, serde_json::json!({"version": "1.2.3", "error": "why", "event": "update_unconfirmed"}));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn going_back_counts_only_when_the_old_version_is_seen_to_filter() {
        use crate::health::Mode;
        let after = |old| after_going_back("why".into(), old);
        assert_eq!(after(Verdict::Working(Mode::Blocking)), Outcome::failed("why".into()));
        assert_eq!(after(Verdict::NoInternet(Mode::Blocking)).event, "update_failed");
        let unconfirmed = after(Verdict::Bad("it does not block"));
        assert_eq!(unconfirmed.event, "update_unconfirmed");
        assert_eq!(after(Verdict::Silent("x")).event, "update_unconfirmed");
        assert!(unconfirmed.error.unwrap().ends_with("it does not block"));
    }

    #[test]
    fn the_right_version_must_answer_with_the_settings_of_this_pc() {
        let status = |version: &str, id: &str| serde_json::json!({"version": version, "device_id": id});
        let known = Journal { old_version: Some("1.0.0".into()), device_id: Some("pc".into()), ..journal(Stage::Checking, 0) };
        assert!(known.expects(&status("1.2.3", "pc"), true).is_ok() && known.expects(&status("1.0.0", "pc"), false).is_ok());
        assert!(known.expects(&status("1.0.0", "pc"), true).is_err() && known.expects(&status("1.2.3", "pc"), false).is_err());
        assert!(known.expects(&status("1.2.3", "other"), true).is_err());
        // The old version did not answer before the update.
        let unknown = journal(Stage::Checking, 0);
        assert!(unknown.expects(&status("1.0.0", "pc"), false).is_ok() && unknown.expects(&status("1.2.3", "pc"), false).is_err());
    }

    #[test]
    fn an_update_that_loses_the_lists_or_cannot_save_is_undone_and_one_that_waits_for_a_download_is_not() {
        let after = |old: Option<&[&str]>, problems: &[&str], new: bool| {
            let old_problems = old.map(|old| old.iter().map(|p| p.to_string()).collect());
            let version = if new { "1.2.3" } else { "1.0.0" };
            let journal = Journal { old_version: Some("1.0.0".into()), old_problems, ..journal(Stage::Checking, 0) };
            journal.expects(&serde_json::json!({"version": version, "problems": problems}), new)
        };
        assert_eq!(after(Some(&[]), &["settings_not_saved"], true), Err("it could not save its settings"));
        assert_eq!(after(Some(&["pages"]), &["lists", "lists_unreadable"], true), Err("it cannot read its lists of sites"));
        assert_eq!(after(Some(&[]), &["lists"], true), Ok(()), "a download that failed");
        assert_eq!(after(Some(&["lists", "settings_not_saved"]), &["lists", "lists_unreadable", "settings_not_saved"], true), Ok(()), "not new");
        assert_eq!(after(None, &["settings_not_saved"], true), Ok(()), "version 0.4.0 does not say");
        assert_eq!(after(Some(&[]), &["settings_not_saved"], false), Ok(()), "the old version is back");
    }

    #[test]
    fn the_names_of_the_problems_are_those_of_the_agent() {
        use content_filter_agent::shared_config::Problem;
        let names = serde_json::json!([Problem::SettingsNotSaved, Problem::Lists, Problem::ListsUnreadable]);
        assert_eq!(names, serde_json::json!(["settings_not_saved", "lists", "lists_unreadable"]));
    }

    #[test]
    fn rules_that_could_not_be_removed_are_tried_again_until_they_are_gone() {
        let marker = std::env::temp_dir().join(format!("rules-left-{}", std::process::id()));
        let tries = std::cell::Cell::new(0);
        let remove = |works: bool| {
            let tries = &tries;
            move || {
                tries.set(tries.get() + 1);
                if works { Ok(()) } else { Err(std::io::Error::other("busy")) }
            }
        };
        remove_left_rules(&marker, remove(true));
        assert_eq!(tries.get(), 0, "an ordinary start");
        std::fs::write(&marker, b"").unwrap();
        remove_left_rules(&marker, remove(false));
        assert!(marker.exists() && tries.get() > 1);
        remove_left_rules(&marker, remove(true));
        assert!(!marker.exists());
    }

    #[test]
    fn an_unfinished_update_is_checked_once_and_otherwise_undone() {
        assert_eq!(next(Some(&journal(Stage::Checking, 0)), false), Next::Check);
        assert_eq!(next(Some(&journal(Stage::Checking, 1)), false), Next::GoBack);
        for resumes in 0..MAX_RESUMES {
            assert_eq!(next(Some(&journal(Stage::Replacing, resumes)), false), Next::GoBack);
            assert_eq!(next(Some(&journal(Stage::GoingBack, resumes)), false), Next::GoBack);
        }
    }

    #[test]
    fn the_program_that_starts_with_windows_is_in_the_locked_program_folder() {
        assert_eq!(resume_command(), r#""C:\Program Files\ShalomKarr Filter\finish.exe" /finish-update"#);
        assert_eq!(update_folder(), Path::new(r"C:\ProgramData\ContentFilter\update"));
        let source = include_str!("update.rs");
        assert!(!source.contains(&format!("\"delete\", {}", "RESUME_SERVICE")), "an update makes no service of its own");
        // Microsoft Defender once stopped setup at that copy of itself, before the filter's services were there.
        assert!(!include_str!("main.rs").contains("register_resume("), "an install does not depend on it, the first update makes it");
    }

    #[test]
    fn the_filter_comes_back_when_setup_is_ended_in_the_middle_of_an_update() {
        let source = include_str!("update.rs");
        let body = |name: &str| source.split(&format!("\nfn {name}(")).nth(1).unwrap().split("\n}").next().unwrap().to_string();
        let swap = body("swap");
        let at = |text: &str| swap.find(text).unwrap_or_else(|| panic!("{text} is gone"));
        assert!(at("copy_checked(") < at("note()?") && at("note()?") < at("replace_all("));
        assert!(at("replace_all(") < at(r#""start", "ContentFilterWatchdog""#), "the watchdog must be the new one");
        assert!(at(r#""start", "ContentFilterWatchdog""#) < at(r#"stop_service("ContentFilterAgent""#));
        assert!(!body("apply").split("let result").next().unwrap().contains("journal.save("), "nothing is replaced yet");
    }

    #[test]
    fn a_file_that_was_changed_after_the_download_is_not_installed() {
        let root = std::env::temp_dir().join(format!("filter-staged-{}", std::process::id()));
        let (from, to) = (root.join("update"), root.join("installed"));
        for folder in [&from, &to] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let verify = |list: &[u8], signature: &[u8]| {
            if signature == b"ours" { serde_json::from_slice(list).map_err(|e| e.to_string()) } else { Err("not ours".into()) }
        };
        FILES.iter().for_each(|name| std::fs::write(from.join(name), name).unwrap());
        assert!(staged(&from, "0.5.2", Some("0.5.0"), verify).unwrap().is_none(), "0.5.0 leaves no list");
        assert!(staged(&from, "0.5.2", Some("0.5.1"), verify).is_err(), "someone took the list away");
        assert!(staged(&from, "0.5.2", None, verify).is_err());

        let files = FILES.map(|name| (name.to_string(), filter_release::sha384(name.as_bytes()))).into();
        std::fs::write(from.join(MANIFEST), serde_json::to_vec(&Manifest { version: "0.5.2".into(), files }).unwrap()).unwrap();
        std::fs::write(from.join(SIGNATURE), "theirs").unwrap();
        assert!(staged(&from, "0.5.2", Some("0.5.0"), verify).is_err(), "a list that is there must be ours");
        std::fs::write(from.join(SIGNATURE), "ours").unwrap();
        assert!(staged(&from, "0.5.3", Some("0.5.1"), verify).is_err(), "another version");
        let release = staged(&from, "0.5.2", Some("0.5.1"), verify).unwrap().unwrap();
        let check = |name: &str, data: &[u8]| release.check_file(name, data);
        copy_checked(&from, &to, ".new", &check).unwrap();
        std::fs::write(from.join(FILES[1]), "changed").unwrap();
        assert!(copy_checked(&from, &to, ".new", &check).unwrap_err().contains("was changed"));
        assert_eq!(std::fs::read_to_string(to.join(format!("{}.new", FILES[1]))).unwrap(), FILES[1], "the changed file was written");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_update_works_when_the_uninstaller_is_missing_or_blocked() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = std::env::temp_dir().join(format!("filter-removed-{}", std::process::id()));
        let (installed, backup, new) = (root.join("installed"), root.join("previous"), root.join("update"));
        for folder in [&installed, &backup, &new] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let setup = installed.join(UNINSTALLER);
        let fill = |folder: &Path, text: &str| FILES.iter().for_each(|name| std::fs::write(folder.join(name), text).unwrap());
        let all = |folder: &Path| FILES.map(|name| std::fs::read_to_string(folder.join(name)).unwrap_or_default());
        fill(&new, "new");

        // Missing: the new one takes its place.
        fill(&installed, "old");
        std::fs::remove_file(&setup).unwrap();
        copy_all(&installed, &backup, "").unwrap();
        assert_eq!(all(&backup), ["old", "old", "old", ""]);
        copy_all(&new, &installed, ".new").unwrap();
        replace_all(&installed).unwrap();
        assert_eq!(all(&installed), ["new"; 4]);
        // Going back keeps the newer one, which can uninstall the old filter.
        copy_all(&backup, &installed, ".new").unwrap();
        replace_all(&installed).unwrap();
        assert_eq!(all(&installed), ["old", "old", "old", "new"]);

        // Blocked: nobody else can open it, as when an antivirus program holds it.
        let blocked = |path: &Path| std::fs::OpenOptions::new().read(true).share_mode(0).open(path).unwrap();
        let held = blocked(&setup);
        copy_all(&installed, &backup, "").unwrap();
        copy_all(&new, &installed, ".new").unwrap();
        replace_all(&installed).unwrap();
        assert_eq!(all(&installed), ["new", "new", "new", ""]);
        drop(held);

        // The same for the one in the update, but no other program may be left out.
        fill(&installed, "old");
        let held = blocked(&new.join(UNINSTALLER));
        copy_all(&new, &installed, ".new").unwrap();
        replace_all(&installed).unwrap();
        assert_eq!(all(&installed), ["new", "new", "new", "old"]);
        drop(held);
        let held = blocked(&new.join(FILES[0]));
        assert!(copy_all(&new, &installed, ".new").is_err());
        drop(held);
        assert!(replace_all(&installed).is_err(), "the agent has no new file");
        std::fs::remove_dir_all(&root).unwrap();

        let source = include_str!("update.rs");
        let body = |name: &str| source.split(&format!("fn {name}(")).nth(1).unwrap().split("\n}").next().unwrap().to_string();
        assert!(body("apply").contains("let _ = register_resume();"));
        assert!(body("finish").contains("write_uninstall_entry(") && body("finish").contains("create_start_menu_shortcut("));
    }

    #[test]
    fn it_ends_after_a_few_starts_and_a_finished_update_is_left_alone() {
        for stage in [Stage::Replacing, Stage::Checking, Stage::GoingBack] {
            assert_eq!(next(Some(&journal(stage, MAX_RESUMES)), false), Next::GiveUp);
            assert_eq!(next(Some(&journal(stage, 0)), true), Next::CleanUp);
        }
        assert_eq!(next(None, false), Next::CleanUp);
    }

    #[test]
    fn going_back_works_from_every_point_where_the_power_can_fail() {
        let root = std::env::temp_dir().join(format!("filter-update-{}", std::process::id()));
        let (new, installed, backup) = (root.join("new"), root.join("installed"), root.join("previous"));
        let write = |dir: &Path, text: &str| {
            std::fs::create_dir_all(dir).unwrap();
            for name in FILES {
                std::fs::write(dir.join(name), format!("{text} {name}")).unwrap();
            }
        };
        let holds = |text: &str| {
            FILES.iter().all(|name| std::fs::read_to_string(installed.join(name)).unwrap() == format!("{text} {name}"))
        };
        for replaced in 0..=FILES.len() {
            for moved_aside in [false, true] {
                let _ = std::fs::remove_dir_all(&root);
                write(&new, "new");
                write(&installed, "old");
                std::fs::create_dir_all(&backup).unwrap();
                copy_all(&installed, &backup, "").unwrap();

                // The update, cut off after `replaced` files.
                copy_all(&new, &installed, ".new").unwrap();
                for name in &FILES[..replaced] {
                    files::replace(&installed.join(format!("{name}.new")), &installed.join(name)).unwrap();
                }
                if let (true, Some(name)) = (moved_aside, FILES.get(replaced)) {
                    std::fs::rename(installed.join(name), installed.join(format!("{name}.old"))).unwrap();
                }
                // Going back, cut off after one file and in the middle of a copy, then done again.
                copy_all(&backup, &installed, ".new").unwrap();
                files::replace(&installed.join(format!("{}.new", FILES[0])), &installed.join(FILES[0])).unwrap();
                std::fs::write(installed.join(format!("{}.new", FILES[1])), "ol").unwrap();
                copy_all(&backup, &installed, ".new").unwrap();
                replace_all(&installed).unwrap();
                assert!(holds("old"), "{replaced} {moved_aside}");
            }
        }
        write(&new, "new");
        copy_all(&new, &installed, ".new").unwrap();
        replace_all(&installed).unwrap();
        assert!(holds("new"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_journal_survives_and_a_result_belongs_to_one_version() {
        let dir = std::env::temp_dir().join(format!("filter-journal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(Journal::load(&dir).is_none());
        journal(Stage::Replacing, 0).save(&dir).unwrap();
        journal(Stage::GoingBack, 2).save(&dir).unwrap();
        // Cut off while the next one was written.
        std::fs::write(dir.join("journal.new"), "{\"ver").unwrap();
        let found = Journal::load(&dir).unwrap();
        assert_eq!((found.version.as_str(), found.stage, found.resumes), ("1.2.3", Stage::GoingBack, 2));

        let result = dir.join("result.json");
        assert!(!is_finished(&result, "1.2.3"));
        std::fs::write(&result, r#"{"version":"1.2.3","error":null}"#).unwrap();
        assert!(is_finished(&result, "1.2.3") && !is_finished(&result, "1.2.4"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
