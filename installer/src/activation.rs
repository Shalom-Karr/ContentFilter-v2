//! The PC's token is made and saved here before the server hears of it. If setup is closed at any
//! moment, the same key and token can be sent again and the server gives the same answer.

use std::collections::BTreeMap;
use std::path::Path;

use content_filter_watchdog::files;
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG};

/// In the data folder, which setup has already closed to everyone but administrators and SYSTEM.
pub const FILE: &str = "activation.json";

fn load(folder: &Path) -> Result<BTreeMap<String, String>, String> {
    match std::fs::read(folder.join(FILE)) {
        // A damaged file has no token left to lose.
        Ok(data) => Ok(serde_json::from_slice(&data).unwrap_or_default()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        // The token in it may already be the one of this PC.
        Err(e) => Err(format!("The saved activation could not be read: {e}\nTry again in a moment.")),
    }
}

fn new_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    unsafe { BCryptGenRandom(BCRYPT_ALG_HANDLE::default(), &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
        .ok()
        .map_err(|e| format!("Windows gave no random number: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The token to activate `key` with: the one from an earlier start of setup, or a new one, saved.
/// `own` gives the file to the administrators, because a later start trusts only such a file.
pub fn token(folder: &Path, key: &str, own: impl Fn(&Path) -> bool) -> Result<String, String> {
    // Of every key that was tried, so that a wrong key in between loses nothing.
    let mut tokens = load(folder)?;
    if let Some(token) = tokens.get(key) {
        return Ok(token.clone());
    }
    let token = new_token()?;
    tokens.insert(key.to_string(), token.clone());
    let new = folder.join("activation.new");
    files::save(&new, serde_json::json!(tokens).to_string().as_bytes())
        .and_then(|()| own(&new).then_some(()).ok_or(std::io::ErrorKind::PermissionDenied.into()))
        .and_then(|()| std::fs::rename(&new, folder.join(FILE)))
        .map_err(|e| format!("The activation could not be saved: {e}"))?;
    Ok(token)
}

pub fn forget(folder: &Path) {
    let _ = std::fs::remove_file(folder.join(FILE));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_token_that_cannot_be_read_is_not_replaced() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("filter-activation-busy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = token(&dir, "key", |_| true).unwrap();
        // Another program has it open and lets others delete it, but not read it.
        let busy = std::fs::OpenOptions::new().read(true).share_mode(4).open(dir.join(FILE)).unwrap();
        assert!(token(&dir, "key", |_| true).unwrap_err().contains("Try again"));
        drop(busy);
        assert_eq!(token(&dir, "key", |_| true).unwrap(), first);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_later_start_with_the_same_key_uses_the_same_token() {
        let dir = std::env::temp_dir().join(format!("filter-activation-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = token(&dir, "key1", |_| true).unwrap();
        assert!(first.len() == 64 && first.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        assert_ne!(token(&dir, "key2", |_| true).unwrap(), first);
        assert_eq!(token(&dir, "key1", |_| true).unwrap(), first);
        forget(&dir);
        assert_ne!(token(&dir, "key1", |_| true).unwrap(), first);

        assert!(token(&dir, "key3", |_| false).is_err(), "a later start would not trust it");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(token(&dir, "key1", |_| true).is_err(), "no request to the server before the token is saved");
    }
}
