//! Category lists from our own signed channel, the same one updates use.

use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use filter_release::{is_newer, sha384, verify_lists, Manifest, LISTS, LISTS_SIGNATURE};
use tracing::{info, warn};

use crate::update::{download, report, DOWNLOAD_TIMEOUT};

const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

static MANIFEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static LAST_REFUSAL: Mutex<String> = Mutex::new(String::new());

/// The dashboard hears about each problem once, not at every retry.
fn refuse(problem: String) {
    let mut last = LAST_REFUSAL.lock().unwrap();
    if *last != problem {
        report("lists_rejected", &problem);
        *last = problem;
    }
}

/// The newest signed list of files, kept on disk. None if this PC has never seen one.
async fn manifest(client: &reqwest::Client, dir: &Path, now: bool) -> Option<Manifest> {
    let _one_at_a_time = MANIFEST.lock().await;
    let path = dir.join(LISTS);
    let stored: Option<Manifest> = std::fs::read(&path).ok().and_then(|data| serde_json::from_slice(&data).ok());
    let age = std::fs::metadata(&path).and_then(|m| m.modified()).ok().and_then(|m| SystemTime::now().duration_since(m).ok());
    if !now && stored.is_some() && age.is_some_and(|age| age < CHECK_INTERVAL) {
        return stored;
    }
    let (data, signature) = match (download(client, LISTS).await, download(client, LISTS_SIGNATURE).await) {
        (Ok(data), Ok(signature)) => (data, signature),
        (Err(e), _) | (_, Err(e)) => {
            info!("No signed category lists: {e}");
            return stored;
        }
    };
    match verify_lists(&data, &signature) {
        // An old signed copy must not bring back lists we have since corrected.
        Ok(found) if stored.as_ref().is_some_and(|s| is_newer(&s.version, &found.version)) => stored,
        Ok(found) => {
            let _ = std::fs::write(&path, &data);
            Some(found)
        }
        Err(e) => {
            refuse(format!("Category lists: {e}"));
            stored
        }
    }
}

/// Brings these files up to date. Returns whether any changed, or None if there is no signed channel yet.
pub async fn refresh(dir: &Path, names: &[&str], now: bool) -> Option<bool> {
    let _ = std::fs::create_dir_all(dir);
    let client = reqwest::Client::builder().timeout(DOWNLOAD_TIMEOUT).build().ok()?;
    let manifest = manifest(&client, dir, now).await?;
    let mut changed = false;
    for name in names {
        let Some(wanted) = manifest.files.get(*name) else { continue };
        let path = dir.join(name);
        if std::fs::read(&path).is_ok_and(|data| sha384(&data) == *wanted) {
            continue;
        }
        let data = match download(&client, name).await {
            Ok(data) => data,
            Err(e) => {
                warn!("Category list: {e}");
                continue;
            }
        };
        if let Err(e) = manifest.check_file(name, &data) {
            refuse(format!("Category lists: {e}"));
            continue;
        }
        // A list cut short by a power loss would silently unblock sites.
        let new = path.with_extension("new");
        match std::fs::write(&new, &data).and_then(|()| std::fs::rename(&new, &path)) {
            Ok(()) => {
                info!(name, version = manifest.version, "Category list updated");
                changed = true;
            }
            Err(e) => warn!("Could not save {name}: {e}"),
        }
    }
    Some(changed)
}
