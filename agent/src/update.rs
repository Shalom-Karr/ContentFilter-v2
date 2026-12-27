//! Looks for a newer signed release and hands it to its own setup program, which swaps the files and
//! puts the old ones back if the new version does not work.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use filter_release::{is_newer, Manifest, FILES, MANIFEST, SIGNATURE, VERSION};
use serde::Deserialize;
use tokio::sync::watch;
use tracing::{info, warn};

use content_filter_watchdog::files::setup_is_running;

use crate::shared_config::SharedConfig;

const DOWNLOAD_BASE: &str = match option_env!("FILTER_DOWNLOADS") {
    Some(url) => url,
    None => "https://github.com/Shalom-Karr/ContentFilter-v2/releases/latest/download",
};
const FOLDER: &str = r"C:\ProgramData\ContentFilter\update";
/// Setup removes it when the update is finished or undone. Until then it needs the files in FOLDER.
const JOURNAL_FILE: &str = r"C:\ProgramData\ContentFilter\update\journal.json";
/// Setup's own service, which finishes or undoes an update that was cut off.
const FINISH_SERVICE: &str = "ContentFilterUpdate";
const FINISH_PROGRAM: &str = r"C:\Program Files\ShalomKarr Filter\finish.exe";
/// Written by setup when it finishes, and read here by whichever version is then running.
const RESULT_FILE: &str = r"C:\ProgramData\ContentFilter\update-result.json";
const FIRST_CHECK: Duration = Duration::from_secs(5 * 60);
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
pub(crate) const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const INSTALL_TIME: Duration = Duration::from_secs(10 * 60);
const RETRY_FAILED_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Deserialize)]
struct Outcome {
    version: String,
    error: Option<String>,
    /// Missing from older setup programs.
    #[serde(default)]
    event: Option<String>,
}

impl Outcome {
    /// What the dashboard is told: the kind of event and its text.
    fn describe(&self) -> (&'static str, String) {
        let version = &self.version;
        match (&self.error, self.event.as_deref()) {
            (error, Some("update_unconfirmed")) => {
                let why = error.as_ref().map(|e| format!(": {e}")).unwrap_or_default();
                ("update_unconfirmed", format!("Version {version} did not work, and it is not confirmed that this PC is filtered{why}"))
            }
            (None, _) => ("updated", format!("Now on version {version}")),
            (Some(e), _) => ("update_failed", format!("Version {version} was not installed, version {VERSION} is running: {e}")),
        }
    }
}

pub(crate) enum Problem {
    /// Not ours, or changed on the way.
    Refused(String),
    Failed(String),
}

impl From<String> for Problem {
    fn from(text: String) -> Self {
        Problem::Failed(text)
    }
}

pub(crate) fn report(kind: &str, text: &str) {
    info!("{kind}: {text}");
    if let Some(logger) = crate::logging::logger() {
        logger.log_service_event(kind, text);
    }
}

fn last_outcome() -> Option<Outcome> {
    serde_json::from_slice(&std::fs::read(RESULT_FILE).ok()?).ok()
}

pub(crate) fn is_unfinished() -> bool {
    Path::new(JOURNAL_FILE).exists() && (setup_is_running() || can_be_finished(Path::new(FINISH_PROGRAM), FINISH_SERVICE))
}

/// An antivirus program may have removed what finishes an update when the PC starts. The next update then replaces
/// every program again. Waiting would keep this PC on its version for good.
fn can_be_finished(program: &Path, service: &str) -> bool {
    use windows_service::{service::ServiceAccess, service_manager::{ServiceManager, ServiceManagerAccess}};
    std::fs::File::open(program).is_ok()
        && ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .and_then(|manager| manager.open_service(service, ServiceAccess::QUERY_STATUS))
            .is_ok()
}

/// Tells the dashboard once how the last update went.
fn report_last_outcome() {
    let marker = Path::new(FOLDER).join("unreported");
    if !marker.exists() {
        return;
    }
    if is_unfinished() {
        return report("update_failed", "The update is not finished. It goes on when the PC starts again");
    }
    match last_outcome() {
        Some(outcome) => {
            let (kind, text) = outcome.describe();
            report(kind, &text);
        }
        None => report("update_failed", "The update stopped before it finished"),
    }
    let _ = std::fs::remove_dir_all(FOLDER);
}

/// A version that was rolled back is left alone for a day, unless someone asks for it.
pub(crate) fn failed_recently(version: &str) -> bool {
    let age = std::fs::metadata(RESULT_FILE).and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok());
    age.is_some_and(|age| age < RETRY_FAILED_AFTER)
        && last_outcome().is_some_and(|o| o.error.is_some() && o.version == version)
}

pub(crate) async fn download(client: &reqwest::Client, name: &str) -> Result<Vec<u8>, String> {
    let fetch = async { client.get(format!("{DOWNLOAD_BASE}/{name}")).send().await?.error_for_status()?.bytes().await };
    fetch.await.map(|b| b.to_vec()).map_err(|e| format!("{name}: {e}"))
}

pub(crate) async fn fetch_release(client: &reqwest::Client) -> Result<Manifest, Problem> {
    fetch_signed(client).await.map(|(release, ..)| release)
}

/// The release with the signed bytes, which setup checks once more.
async fn fetch_signed(client: &reqwest::Client) -> Result<(Manifest, Vec<u8>, Vec<u8>), Problem> {
    let manifest = download(client, MANIFEST).await?;
    let signature = download(client, SIGNATURE).await?;
    let release = filter_release::verify(&manifest, &signature).map_err(Problem::Refused)?;
    Ok((release, manifest, signature))
}

/// Opens a program so that nobody can change or replace it while it is held, and checks it once more.
fn hold_checked(folder: &Path, name: &str, release: &Manifest) -> Result<std::fs::File, String> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    let mut data = Vec::new();
    let mut file = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(folder.join(name)).map_err(|e| format!("{name}: {e}"))?;
    file.read_to_end(&mut data).map_err(|e| format!("{name}: {e}"))?;
    release.check_file(name, &data).map(|()| file)
}

/// Returns true once an update is being installed.
async fn check(client: &reqwest::Client, asked: bool) -> Result<bool, Problem> {
    let (release, manifest, signature) = fetch_signed(client).await?;
    if !is_newer(&release.version, VERSION) {
        if asked {
            report("update_check", &format!("Version {VERSION} is the newest"));
        }
        return Ok(false);
    }
    if !asked && failed_recently(&release.version) {
        return Ok(false);
    }

    if is_unfinished() {
        return Err(Problem::Failed("The last update is not finished. Restart the PC".to_string()));
    }
    let folder = Path::new(FOLDER);
    let _ = std::fs::remove_dir_all(folder);
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    for name in FILES {
        let data = download(client, name).await?;
        release.check_file(name, &data).map_err(Problem::Refused)?;
        std::fs::write(folder.join(name), data).map_err(|e| format!("{name}: {e}"))?;
    }
    for (name, data) in [(MANIFEST, manifest), (SIGNATURE, signature)] {
        std::fs::write(folder.join(name), data).map_err(|e| format!("{name}: {e}"))?;
    }
    // Setup checks the other files itself, right before it uses them.
    let _held = hold_checked(folder, "ShalomKarrFilterSetup.exe", &release).map_err(Problem::Refused)?;
    std::fs::write(folder.join("unreported"), &release.version).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(RESULT_FILE);

    report("updating", &format!("From version {VERSION} to {}", release.version));
    // Setup stops this service, so it must outlive it. Windows does not end a service's child programs.
    std::process::Command::new(folder.join("ShalomKarrFilterSetup.exe"))
        .args(["/apply-update", &release.version])
        .spawn()
        .map(|_| true)
        .map_err(|e| Problem::Failed(format!("The update could not start: {e}")))
}

pub async fn run(shared: Arc<SharedConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    tokio::select! {
        _ = follow(&shared) => {}
        _ = shutdown_rx.changed() => {}
    }
}

async fn follow(shared: &SharedConfig) {
    let client = crate::dns::download_client(DOWNLOAD_TIMEOUT);
    let mut config_rx = shared.subscribe();
    let mut last_request = config_rx.borrow_and_update().update_requested.clone();
    let mut next = tokio::time::Instant::now() + FIRST_CHECK;
    // Setup is still watching this version, and writes its result within two minutes.
    tokio::time::sleep(Duration::from_secs(150)).await;
    // After a power loss it takes longer.
    let waited = tokio::time::Instant::now();
    while is_unfinished() && waited.elapsed() < INSTALL_TIME {
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    report_last_outcome();
    // The previous version can only read the old files, and setup may still put it back.
    if !is_unfinished() {
        crate::config::FilterConfig::remove_old_file();
        crate::blockpage::tls::remove_old_key();
    }
    loop {
        let asked = tokio::select! {
            _ = tokio::time::sleep_until(next) => false,
            _ = crate::blockpage::UPDATE_ASKED.notified() => false,
            changed = config_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                let request = config_rx.borrow_and_update().update_requested.clone();
                if request.is_none() || request == last_request {
                    continue;
                }
                last_request = request;
                true
            }
        };
        match check(&client, asked).await {
            // Another check now would delete the files setup is installing. It is about to stop this service.
            Ok(true) => {
                tokio::time::sleep(INSTALL_TIME).await;
                // Still here: setup gave up before it changed anything.
                report_last_outcome();
            }
            Ok(false) => {}
            Err(Problem::Refused(e)) => report("update_rejected", &e),
            Err(Problem::Failed(e)) if asked => report("update_failed", &e),
            Err(Problem::Failed(e)) => warn!("Update check failed: {e}"),
        }
        next = tokio::time::Instant::now() + CHECK_INTERVAL;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checked_setup_program_cannot_be_changed_before_it_starts() {
        let folder = std::env::temp_dir().join(format!("filter-hold-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("setup.exe");
        std::fs::write(&path, "ours").unwrap();
        let release = Manifest { version: "0.5.2".into(), files: [("setup.exe".to_string(), filter_release::sha384(b"ours"))].into() };
        let held = hold_checked(&folder, "setup.exe", &release).unwrap();
        assert!(std::fs::write(&path, "theirs").is_err() && std::fs::rename(&path, folder.join("aside")).is_err() && std::fs::remove_file(&path).is_err());
        drop(held);
        // Windows must still be able to start it, or no PC would ever update again.
        let program = std::fs::read(r"C:\Windows\System32\whoami.exe").unwrap();
        std::fs::write(folder.join("real.exe"), &program).unwrap();
        let release = Manifest { version: "0.5.2".into(), files: [("real.exe".to_string(), filter_release::sha384(&program)), ("setup.exe".to_string(), filter_release::sha384(b"ours"))].into() };
        let held = hold_checked(&folder, "real.exe", &release).unwrap();
        assert!(std::process::Command::new(folder.join("real.exe")).output().unwrap().status.success());
        drop(held);
        std::fs::write(&path, "theirs").unwrap();
        assert!(hold_checked(&folder, "setup.exe", &release).unwrap_err().contains("was changed"));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn an_update_that_nothing_can_finish_does_not_stop_the_next_one() {
        let there = Path::new(r"C:\Windows\explorer.exe");
        assert!(can_be_finished(there, "EventLog"));
        assert!(!can_be_finished(there, "ContentFilterNoSuchService"));
        assert!(!can_be_finished(Path::new(r"C:\Windows\no-such-program.exe"), "EventLog"));
    }

    #[test]
    fn an_update_that_could_not_be_checked_is_not_called_undone() {
        let told = |json: &str| serde_json::from_str::<Outcome>(json).unwrap().describe();
        let (kind, text) = told(r#"{ "version": "9.0.0", "error": "no internet", "event": "update_unconfirmed" }"#);
        assert_eq!(kind, "update_unconfirmed");
        assert!(text.contains("no internet") && !text.contains("is running"), "{text}");
        assert_eq!(told(r#"{ "version": "9.0.0", "error": null, "event": "update_unconfirmed" }"#).0, "update_unconfirmed");

        assert_eq!(told(r#"{ "version": "9.0.0", "error": null }"#), ("updated", "Now on version 9.0.0".into()));
        let (kind, text) = told(r#"{ "version": "9.0.0", "error": "crashed" }"#);
        assert!(kind == "update_failed" && text.contains("was not installed") && text.contains("is running"), "{text}");
        assert_eq!(told(r#"{ "version": "9.0.0", "error": "crashed", "event": "update_failed" }"#).0, "update_failed");
    }
}
