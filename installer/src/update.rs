//! Replaces the installed programs with the ones next to this file, started by the agent as SYSTEM.
//! The old programs come back if the new ones cannot filter and reach the internet.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use filter_release::{FILES, MANIFEST};

use crate::{hidden_command, run_sc, set_recovery, stop_service, DATA_DIR, DOWNLOAD_BASE, INSTALL_DIR, UNINSTALL_KEY};

const HEALTHY_WITHIN: Duration = Duration::from_secs(90);

fn installed(name: &str) -> PathBuf {
    Path::new(INSTALL_DIR).join(name)
}

/// Puts `name.new` in place of an installed program, which may be running. There is a complete file
/// under that name at all times, except for a moment when a running program is moved aside.
fn replace(name: &str) -> Result<(), String> {
    let (target, new, old) = (installed(name), installed(&format!("{name}.new")), installed(&format!("{name}.old")));
    let failed = |e: std::io::Error| format!("{name} could not be replaced: {e}");
    if std::fs::rename(&new, &target).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&old);
    std::fs::rename(&target, &old).map_err(failed)?;
    std::fs::rename(&new, &target).map_err(|e| {
        let _ = std::fs::rename(&old, &target);
        failed(e)
    })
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
    for name in FILES {
        std::fs::copy(folder.join(name), installed(&format!("{name}.new")))
            .map_err(|e| format!("{name} could not be copied: {e}"))?;
    }
    // The watchdog would take the new agent file for tampering.
    stop_service("ContentFilterWatchdog", "content-filter-watchdog.exe")?;
    for name in FILES {
        replace(name)?;
    }
    stop_service("ContentFilterAgent", "content-filter-agent.exe")
}

fn start() {
    let _ = run_sc(&["start", "ContentFilterAgent"]);
    let _ = run_sc(&["start", "ContentFilterWatchdog"]);
    set_recovery();
}

fn apply(folder: &Path, version: &str) -> Result<(), String> {
    let backup = folder.join("previous");
    std::fs::create_dir_all(&backup).map_err(|e| e.to_string())?;
    for name in FILES {
        std::fs::copy(installed(name), backup.join(name)).map_err(|e| format!("{name} could not be kept: {e}"))?;
    }

    let result = swap(folder).and_then(|()| {
        // Before the start, because Windows can take a minute to give up on a program that hangs.
        let begun = Instant::now();
        start();
        while begun.elapsed() < HEALTHY_WITHIN {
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
    });
    if let Err(e) = result {
        let restored = swap(&backup);
        start();
        return Err(restored.err().map_or(e.clone(), |r| format!("{e}. Going back also failed: {r}")));
    }
    let _ = hidden_command("reg")
        .args(["add", UNINSTALL_KEY, "/v", "DisplayVersion", "/t", "REG_SZ", "/d", version, "/f"])
        .output();
    // The extension ID can change between versions.
    let _ = crate::install_extension_policy();
    Ok(())
}

pub fn run(version: &str) {
    let Some(folder) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) else { return };
    // Only the locked folder the agent fills, and only what it already checked.
    if !folder.starts_with(DATA_DIR) {
        return;
    }
    let error = apply(&folder, version).err();
    let result = serde_json::json!({ "version": version, "error": error });
    let _ = std::fs::write(Path::new(DATA_DIR).join("update-result.json"), result.to_string());
    for name in FILES {
        let _ = std::fs::remove_file(installed(&format!("{name}.old")));
    }
}
