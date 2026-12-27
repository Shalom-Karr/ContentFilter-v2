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
    let stored = stored(dir, verify_lists);
    let age = std::fs::metadata(dir.join(LISTS)).and_then(|m| m.modified()).ok().and_then(|m| SystemTime::now().duration_since(m).ok());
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
    accept(dir, stored, &data, &signature, verify_lists)
}

type Verify = fn(&[u8], &[u8]) -> Result<Manifest, String>;

/// Checked again each time: anyone could have put a file here before the filter was installed. Versions up
/// to 0.5.0 kept no signature, so after an update the lists stay in use and the manifest is downloaded again.
fn stored(dir: &Path, verify: Verify) -> Option<Manifest> {
    let read = |name: &str| std::fs::read(dir.join(name)).ok();
    verify(&read(LISTS)?, &read(LISTS_SIGNATURE)?).ok()
}

/// Checks a downloaded manifest and keeps it with its signature. Returns the one to use.
fn accept(dir: &Path, stored: Option<Manifest>, data: &[u8], signature: &[u8], verify: Verify) -> Option<Manifest> {
    match verify(data, signature) {
        // An old signed copy must not bring back lists we have since corrected.
        Ok(found) if stored.as_ref().is_some_and(|s| is_newer(&s.version, &found.version)) => stored,
        Ok(found) => {
            for (name, content) in [(LISTS, data), (LISTS_SIGNATURE, signature)] {
                if let Err(e) = std::fs::write(dir.join(name), content) {
                    warn!("Could not save {name}: {e}");
                }
            }
            Some(found)
        }
        Err(e) => {
            refuse(format!("Category lists: {e}"));
            stored
        }
    }
}

/// Whether this PC ever received signed lists. Until then it has only the starter list of setup.
pub fn received(dir: &Path) -> bool {
    stored(dir, verify_lists).is_some()
}

/// Brings these files up to date. Returns whether any changed, or None if there are no signed lists yet.
pub async fn refresh(dir: &Path, names: &[&str], now: bool) -> Option<bool> {
    let _ = std::fs::create_dir_all(dir);
    let client = crate::dns::download_client(DOWNLOAD_TIMEOUT);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn verify(data: &[u8], signature: &[u8]) -> Result<Manifest, String> {
        if signature != b"ours" {
            return Err("not signed".into());
        }
        serde_json::from_slice(data).map_err(|e| e.to_string())
    }

    #[test]
    fn a_planted_manifest_cannot_keep_the_real_lists_out() {
        let dir = std::env::temp_dir().join(format!("manifest-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = |version: &str| format!(r#"{{ "version": "{version}", "files": {{ "adult.txt": "00" }} }}"#).into_bytes();
        let version = |found: Option<Manifest>| found.map(|m| m.version);
        let take = |new: &str, signature: &[u8]| version(accept(&dir, stored(&dir, verify), &manifest(new), signature, verify));
        // Planted, or left by a version that kept no signature.
        std::fs::write(dir.join(LISTS), manifest("999.0.0")).unwrap();
        std::fs::write(dir.join("adult.txt"), "bet.example").unwrap();
        assert_eq!(take("2026.12.23", b"theirs"), None);
        assert_eq!(std::fs::read(dir.join("adult.txt")).unwrap(), b"bet.example", "the lists stay in use until then");
        assert_eq!(take("2026.12.23", b"ours").as_deref(), Some("2026.12.23"));

        assert_eq!(version(stored(&dir, verify)).as_deref(), Some("2026.12.23"));
        assert_eq!(take("2026.12.22", b"ours").as_deref(), Some("2026.12.23"), "an old signed copy does not win");
        assert_eq!(take("2026.12.24", b"theirs").as_deref(), Some("2026.12.23"));
        assert!(stored(&dir, verify_lists).is_none(), "the real check refuses a made-up signature");
        std::fs::write(dir.join(LISTS), manifest("999.0.0")).unwrap();
        std::fs::write(dir.join(LISTS_SIGNATURE), "theirs").unwrap();
        assert_eq!(take("2026.12.23", b"ours").as_deref(), Some("2026.12.23"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
