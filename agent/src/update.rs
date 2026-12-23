//! Looks for a newer signed release and hands it to its own setup program, which swaps the files and
//! puts the old ones back if the new version does not work.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use filter_release::{is_newer, Manifest, FILES, MANIFEST, SIGNATURE, VERSION};
use serde::Deserialize;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::shared_config::SharedConfig;

const DOWNLOAD_BASE: &str = match option_env!("FILTER_DOWNLOADS") {
    Some(url) => url,
    None => "https://github.com/Shalom-Karr/ContentFilter-v2/releases/latest/download",
};
const FOLDER: &str = r"C:\ProgramData\ContentFilter\update";
/// Written by setup when it finishes, and read here by whichever version is then running.
const RESULT_FILE: &str = r"C:\ProgramData\ContentFilter\update-result.json";
const FIRST_CHECK: Duration = Duration::from_secs(5 * 60);
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const RETRY_FAILED_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Deserialize)]
struct Outcome {
    version: String,
    error: Option<String>,
}

fn report(kind: &str, text: &str) {
    info!("{kind}: {text}");
    if let Some(logger) = crate::logging::logger() {
        logger.log_service_event(kind, text);
    }
}

fn last_outcome() -> Option<Outcome> {
    serde_json::from_slice(&std::fs::read(RESULT_FILE).ok()?).ok()
}

/// Tells the dashboard once how the last update went.
fn report_last_outcome() {
    let marker = Path::new(FOLDER).join("unreported");
    if !marker.exists() {
        return;
    }
    match last_outcome() {
        Some(Outcome { version, error: None }) => report("updated", &format!("Now on version {version}")),
        Some(Outcome { version, error: Some(e) }) => {
            report("update_failed", &format!("Version {version} did not work, version {VERSION} is back: {e}"))
        }
        None => report("update_failed", "The update stopped before it finished"),
    }
    let _ = std::fs::remove_dir_all(FOLDER);
}

/// A version that was rolled back is left alone for a day, unless someone asks for it.
fn failed_recently(version: &str) -> bool {
    let age = std::fs::metadata(RESULT_FILE).and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok());
    age.is_some_and(|age| age < RETRY_FAILED_AFTER)
        && last_outcome().is_some_and(|o| o.error.is_some() && o.version == version)
}

async fn download(client: &reqwest::Client, name: &str) -> Result<Vec<u8>, String> {
    let fetch = async { client.get(format!("{DOWNLOAD_BASE}/{name}")).send().await?.error_for_status()?.bytes().await };
    fetch.await.map(|b| b.to_vec()).map_err(|e| format!("{name}: {e}"))
}

async fn fetch_release(client: &reqwest::Client) -> Result<Manifest, String> {
    let manifest = download(client, MANIFEST).await?;
    let signature = download(client, SIGNATURE).await?;
    filter_release::verify(&manifest, &signature).inspect_err(|e| report("update_rejected", e))
}

async fn check(client: &reqwest::Client, asked: bool) -> Result<(), String> {
    let release = fetch_release(client).await?;
    if !is_newer(&release.version, VERSION) {
        if asked {
            report("update_check", &format!("Version {VERSION} is the newest"));
        }
        return Ok(());
    }
    if !asked && failed_recently(&release.version) {
        return Ok(());
    }

    let folder = Path::new(FOLDER);
    let _ = std::fs::remove_dir_all(folder);
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    for name in FILES {
        let data = download(client, name).await?;
        release.check_file(name, &data).inspect_err(|e| report("update_rejected", e))?;
        std::fs::write(folder.join(name), data).map_err(|e| format!("{name}: {e}"))?;
    }
    std::fs::write(folder.join("unreported"), &release.version).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(RESULT_FILE);

    report("updating", &format!("From version {VERSION} to {}", release.version));
    // Setup stops this service, so it must outlive it. Windows does not end a service's child programs.
    std::process::Command::new(folder.join("ShalomKarrFilterSetup.exe"))
        .args(["/apply-update", &release.version])
        .spawn()
        .map(drop)
        .map_err(|e| format!("The update could not start: {e}"))
}

pub async fn run(shared: Arc<SharedConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    tokio::select! {
        _ = follow(&shared) => {}
        _ = shutdown_rx.changed() => {}
    }
}

async fn follow(shared: &SharedConfig) {
    let client = match reqwest::Client::builder().timeout(DOWNLOAD_TIMEOUT).build() {
        Ok(client) => client,
        Err(e) => return warn!("Updates are off: {e}"),
    };
    let mut config_rx = shared.subscribe();
    let mut last_request = config_rx.borrow_and_update().update_requested.clone();
    let mut wait = FIRST_CHECK;
    let mut next = tokio::time::Instant::now() + wait;
    // Setup is still watching this version, and writes its result within two minutes.
    tokio::time::sleep(Duration::from_secs(150)).await;
    report_last_outcome();
    loop {
        let asked = tokio::select! {
            _ = tokio::time::sleep_until(next) => false,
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
        if let Err(e) = check(&client, asked).await {
            warn!("Update check failed: {e}");
            if asked {
                report("update_failed", &e);
            }
        }
        wait = CHECK_INTERVAL;
        next = tokio::time::Instant::now() + wait;
    }
}
