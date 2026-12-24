//! Replaces the installed programs with the ones next to this file, started by the agent as SYSTEM.
//! The old programs come back if the new ones cannot filter and reach the internet. A journal and a
//! service that exists only during an update finish the work after a power loss.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use content_filter_watchdog::files;
use filter_release::{FILES, MANIFEST};
use serde::{Deserialize, Serialize};
use windows::core::HSTRING;
use windows::Win32::System::Registry::{RegCloseKey, RegFlushKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{hidden_command, run_sc, set_recovery, stop_service, DATA_DIR, DOWNLOAD_BASE, INSTALL_DIR, UNINSTALL_KEY};

/// Exists only while an update is not finished.
pub const RESUME_SERVICE: &str = "ContentFilterUpdate";
const HEALTHY_WITHIN: Duration = Duration::from_secs(90);
/// The network can be slow to come up when the PC starts.
const HEALTHY_WITHIN_AFTER_BOOT: Duration = Duration::from_secs(5 * 60);
const MAX_RESUMES: u32 = 5;
const JOURNAL: &str = "journal.json";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
enum Stage {
    /// Some of the installed programs may be new and others old.
    Replacing,
    /// All are new, and not yet known to work.
    Checking,
    /// Some may be old again.
    GoingBack,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    version: String,
    stage: Stage,
    /// How often the PC started with this journal.
    resumes: u32,
}

impl Journal {
    fn load(folder: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(folder.join(JOURNAL)).ok()?).ok()
    }

    /// The file is complete at all times, also when the power fails here.
    fn save(&self, folder: &Path) -> Result<(), String> {
        let new = folder.join("journal.new");
        let write = || {
            files::save(&new, serde_json::json!(self).to_string().as_bytes())
                .and_then(|()| std::fs::rename(&new, folder.join(JOURNAL)))
        };
        // A virus scanner may have the file open for a moment.
        let mut result = write();
        for _ in 0..10 {
            if result.is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(200));
            result = write();
        }
        result.map_err(|e| format!("The update journal could not be written: {e}"))
    }
}

#[derive(PartialEq, Debug)]
enum Next {
    CleanUp,
    Check,
    GoBack,
    GiveUp,
}

/// What to do about a journal found when the PC starts. `finished` means the result is already known.
fn next(journal: Option<&Journal>, finished: bool) -> Next {
    match journal {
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
    for name in FILES {
        std::fs::read(from.join(name))
            .and_then(|data| files::save(&to.join(format!("{name}{suffix}")), &data))
            .map_err(|e| format!("{name} could not be copied: {e}"))?;
    }
    Ok(())
}

/// Puts each `name.new` in place of an installed program, which may be running.
fn replace_all(dir: &Path) -> Result<(), String> {
    for name in FILES {
        files::replace(&dir.join(format!("{name}.new")), &dir.join(name))
            .map_err(|e| format!("{name} could not be replaced: {e}"))?;
    }
    Ok(())
}

/// The new version answers, and a download works through its DNS and firewall.
fn is_healthy(version: &str) -> bool {
    let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).no_proxy().build();
    let Ok(client) = client else { return false };
    let get = |url: &str| client.get(url).send().and_then(|r| r.error_for_status()).and_then(|r| r.text()).ok();
    let answers = get("http://127.0.0.1/api/pause-status")
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .is_some_and(|status| status["version"] == version);
    answers && get(&format!("{DOWNLOAD_BASE}/{MANIFEST}")).is_some()
}

/// Names cannot be looked up while the agent is stopped, so everything slow happens before that.
fn swap(folder: &Path) -> Result<(), String> {
    copy_all(folder, Path::new(INSTALL_DIR), ".new")?;
    let stop_watchdog = || stop_service("ContentFilterWatchdog", "content-filter-watchdog.exe");
    // The watchdog would take the new agent file for tampering.
    stop_watchdog()?;
    replace_all(Path::new(INSTALL_DIR))?;
    // Windows may have started it meanwhile, when the PC is starting. It would put the replaced file back.
    stop_watchdog()?;
    stop_service("ContentFilterAgent", "content-filter-agent.exe")
}

fn start() {
    let _ = run_sc(&["start", "ContentFilterAgent"]);
    let _ = run_sc(&["start", "ContentFilterWatchdog"]);
    set_recovery();
}

fn start_and_check(version: &str, within: Duration) -> Result<(), String> {
    // Before the start, because Windows can take a minute to give up on a program that hangs.
    let begun = Instant::now();
    start();
    while begun.elapsed() < within {
        thread::sleep(Duration::from_secs(3));
        if is_healthy(version) {
            // Twice, so a version that starts and then stops does not count.
            thread::sleep(Duration::from_secs(15));
            if is_healthy(version) {
                return Ok(());
            }
        }
    }
    Err("The new version did not start or could not reach the internet".to_string())
}

/// Makes Windows start this program again after a power loss. It is the one new program that has
/// already shown that it runs, so this does not depend on the agent or watchdog being replaced.
fn register_resume(folder: &Path) -> Result<(), String> {
    let program = folder.join("finish.exe");
    std::env::current_exe()
        .and_then(std::fs::read)
        .and_then(|data| files::save(&program, &data))
        .map_err(|e| format!("Setup could not be copied: {e}"))?;
    let command = format!("{} /finish-update", program.display());
    run_sc(&["create", RESUME_SERVICE, "binPath=", &command, "start=", "auto", "DisplayName=", "ShalomKarr Content Filter Update"])?;
    // Windows writes new services to the disk seconds later, which may be too late.
    unsafe {
        let mut key = HKEY::default();
        let path = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Services\{RESUME_SERVICE}"));
        let flushed = RegOpenKeyExW(HKEY_LOCAL_MACHINE, &path, 0, KEY_READ, &mut key).ok().and_then(|()| {
            let result = RegFlushKey(key).ok();
            let _ = RegCloseKey(key);
            result
        });
        flushed.map_err(|e| format!("The update service could not be saved: {e}"))
    }
}

/// Ok(None) if the new version works, Ok(reason) if the old one is back. After an Err the programs may
/// be mixed, and the journal stays for the next start of the PC.
fn apply(folder: &Path, version: &str) -> Result<Option<String>, String> {
    let mut journal = Journal { version: version.to_string(), stage: Stage::Replacing, resumes: 0 };
    let backup = folder.join("previous");
    let prepared = std::fs::create_dir_all(&backup)
        .map_err(|e| e.to_string())
        .and_then(|()| copy_all(Path::new(INSTALL_DIR), &backup, ""))
        .and_then(|()| register_resume(folder))
        .and_then(|()| journal.save(folder));
    if let Err(e) = prepared {
        return Ok(Some(e));
    }

    let result = swap(folder)
        .and_then(|()| {
            journal.stage = Stage::Checking;
            journal.save(folder)
        })
        .and_then(|()| start_and_check(version, HEALTHY_WITHIN));
    match result {
        Ok(()) => Ok(None),
        Err(e) => go_back(folder, &mut journal, e),
    }
}

fn go_back(folder: &Path, journal: &mut Journal, reason: String) -> Result<Option<String>, String> {
    journal.stage = Stage::GoingBack;
    // Going back matters more than the note about it. An older note also leads back here.
    let _ = journal.save(folder);
    let restored = swap(&folder.join("previous"));
    start();
    match restored {
        Ok(()) => Ok(Some(reason)),
        Err(e) => Err(format!("{reason}. Going back also failed: {e}")),
    }
}

/// The result comes first: a journal that is still there after it is known to be finished.
fn finish(folder: &Path, version: &str, error: Option<String>) {
    if error.is_none() {
        let _ = hidden_command("reg")
            .args(["add", UNINSTALL_KEY, "/v", "DisplayVersion", "/t", "REG_SZ", "/d", version, "/f"])
            .output();
        // The extension ID can change between versions.
        let _ = crate::install_extension_policy();
    }
    let result = serde_json::json!({ "version": version, "error": error });
    let _ = files::save(&result_file(), result.to_string().as_bytes());
    clean_up(folder);
}

fn clean_up(folder: &Path) {
    let _ = std::fs::remove_file(folder.join(JOURNAL));
    let _ = run_sc(&["delete", RESUME_SERVICE]);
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
    if let Ok(error) = apply(&folder, version) {
        finish(&folder, version, error);
    }
}

fn resume() {
    let (Some(folder), Some(_lock)) = (own_folder(), files::hold_setup_lock()) else { return };
    let journal = Journal::load(&folder);
    let next = next(journal.as_ref(), journal.as_ref().is_some_and(|j| is_finished(&result_file(), &j.version)));
    let Some(mut journal) = journal else { return clean_up(&folder) };
    journal.resumes += 1;
    let _ = journal.save(&folder);

    let interrupted = || "The PC was switched off during the update".to_string();
    let outcome = match next {
        Next::CleanUp => return clean_up(&folder),
        Next::GiveUp => {
            start();
            Ok(Some(format!("The update could not be finished or undone in {MAX_RESUMES} starts of the PC")))
        }
        Next::GoBack => go_back(&folder, &mut journal, interrupted()),
        Next::Check => match start_and_check(&journal.version, HEALTHY_WITHIN_AFTER_BOOT) {
            Ok(()) => Ok(None),
            Err(e) => go_back(&folder, &mut journal, format!("{}. {e}", interrupted())),
        },
    };
    if let Ok(error) = outcome {
        finish(&folder, &journal.version, error);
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
        Journal { version: "1.2.3".into(), stage, resumes }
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
