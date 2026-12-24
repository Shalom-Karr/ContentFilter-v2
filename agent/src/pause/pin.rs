use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use tracing::warn;

use crate::config::FilterConfig;

// Must match hashPin in workers/src/pin.ts, which stores sha512:base64(salt):base64(hash).
// PINs set before that change have no prefix and use SHA-256.
const PIN_ROUNDS: u32 = 100_000;
const MAX_FAILURES: u32 = 5;
/// Doubles with every further lockout, or a script would find a 4-digit PIN within a day.
const LOCKOUT: Duration = Duration::from_secs(60);
const MAX_DOUBLINGS: u32 = 6;

/// Kept over a restart, or restarting the PC would give new tries. Only SYSTEM may open the folder.
const TRIES_FILE: &str = r"C:\ProgramData\ContentFilter\pin-tries.dat";

#[derive(Default)]
struct Attempts {
    failures: u32,
    lockouts: u32,
    locked_until: Option<Instant>,
}

#[derive(Default, Serialize, Deserialize)]
struct SavedAttempts {
    failures: u32,
    lockouts: u32,
    locked_until: Option<chrono::DateTime<chrono::Utc>>,
}

/// None until the file was read.
static ATTEMPTS: Mutex<Option<Attempts>> = Mutex::new(None);

fn lock_length(earlier_lockouts: u32) -> Duration {
    LOCKOUT * 2u32.pow(earlier_lockouts.min(MAX_DOUBLINGS))
}

impl Attempts {
    fn load(path: &Path) -> Self {
        let saved: SavedAttempts = crate::secret::read(path).ok().and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or_default();
        let left = saved.locked_until.and_then(|until| (until - chrono::Utc::now()).to_std().ok());
        // The clock may have been set back meanwhile.
        let left = left.map(|left| left.min(lock_length(saved.lockouts.saturating_sub(1))));
        Self { failures: saved.failures, lockouts: saved.lockouts, locked_until: left.map(|left| Instant::now() + left) }
    }

    fn save(&self, path: &Path) {
        let left = self.locked_until.and_then(|until| until.checked_duration_since(Instant::now()));
        let saved = SavedAttempts { failures: self.failures, lockouts: self.lockouts, locked_until: left.map(|left| chrono::Utc::now() + left) };
        let written = serde_json::to_vec(&saved).map_err(std::io::Error::from).and_then(|data| crate::secret::write(path, &data));
        if let Err(e) = written {
            warn!("Wrong PIN tries will be forgotten at a restart: {e}");
        }
    }

    fn is_locked(&self, now: Instant) -> bool {
        self.locked_until.is_some_and(|until| now < until)
    }

    fn record(&mut self, ok: bool, now: Instant) {
        if ok {
            self.failures = 0;
            self.lockouts = 0;
            self.locked_until = None;
            return;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures >= MAX_FAILURES {
            self.failures = 0;
            self.locked_until = Some(now + lock_length(self.lockouts));
            self.lockouts = self.lockouts.saturating_add(1);
        }
    }
}

fn matches(input: &str, stored: &str) -> bool {
    let (sha512, encoded) = match stored.strip_prefix("sha512:") {
        Some(rest) => (true, rest),
        None => (false, stored),
    };
    let Some((salt, hash)) = encoded.split_once(':') else { return false };
    let (Ok(salt), Ok(hash)) = (STANDARD.decode(salt), STANDARD.decode(hash)) else { return false };
    let mut computed = vec![0u8; if sha512 { 64 } else { 32 }];
    if sha512 {
        pbkdf2_hmac::<Sha512>(input.as_bytes(), &salt, PIN_ROUNDS, &mut computed);
    } else {
        pbkdf2_hmac::<Sha256>(input.as_bytes(), &salt, PIN_ROUNDS, &mut computed);
    }
    hash == computed
}

/// Checks the PIN. After five wrong tries every PIN is refused for a minute, then two, up to 64.
pub fn verify_pin(input: &str, stored: &str) -> bool {
    let mut attempts = ATTEMPTS.lock().unwrap_or_else(|e| e.into_inner());
    verify(input, stored, &mut attempts, Path::new(TRIES_FILE))
}

fn verify(input: &str, stored: &str, attempts: &mut Option<Attempts>, file: &Path) -> bool {
    let attempts = attempts.get_or_insert_with(|| Attempts::load(file));
    if attempts.is_locked(Instant::now()) {
        return false;
    }
    let ok = matches(input, stored);
    attempts.record(ok, Instant::now());
    if ok {
        let _ = std::fs::remove_file(file);
    } else {
        attempts.save(file);
    }
    ok
}

pub fn check_permission(config: &FilterConfig, permission: &str) -> bool {
    config.pin_permissions.iter().any(|p| p == permission)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Produced with Python hashlib using the parameters in workers/src/pin.ts: PIN 1234, salt bytes 0..15.
    const STORED: &str = "sha512:AAECAwQFBgcICQoLDA0ODw==:LsOfZ7x4wT2PZr4/OBxbeHrUcZ8EQNOyCG+pMlKTlQLUnC6UaSrqU89u/vEl2BZDfDIgu2pwzcBa+WnVZr8PTA==";
    const STORED_SHA256: &str = "AAECAwQFBgcICQoLDA0ODw==:hp5sg1DFvrCsw5n7qsO2DSIEM4lrJqZHc00NjxWG4fo=";

    #[test]
    fn accepts_a_pin_hashed_by_the_dashboard() {
        assert!(matches("1234", STORED));
        assert!(!matches("1235", STORED));
        assert!(matches("1234", STORED_SHA256));
        assert!(!matches("1235", STORED_SHA256));
        assert!(!matches("1234", "garbage"));
    }

    #[test]
    fn a_restart_gives_no_new_tries() {
        let file = std::env::temp_dir().join(format!("pin-test-{}.dat", std::process::id()));
        let _ = std::fs::remove_file(&file);
        // None is what a restart leaves in memory.
        let after_restart = |pin: &str| verify(pin, STORED, &mut None, &file);
        for _ in 0..MAX_FAILURES {
            assert!(!after_restart("1235"));
        }
        assert!(!after_restart("1234"), "locked, so even the right PIN is refused");

        let write = |failures: u32, lockouts: u32, seconds: i64| {
            let locked_until = Some(chrono::Utc::now() + chrono::Duration::seconds(seconds));
            crate::secret::write(&file, &serde_json::to_vec(&SavedAttempts { failures, lockouts, locked_until }).unwrap()).unwrap();
        };
        let left = || Attempts::load(&file).locked_until.map(|until| until.duration_since(Instant::now()));
        // The clock was set back by a day during the second lock, which lasts two minutes.
        write(0, 2, 24 * 60 * 60);
        assert!(left().is_some_and(|left| left <= LOCKOUT * 2 && left > LOCKOUT));

        // The first lock is over: the next one is twice as long, also after another restart.
        write(MAX_FAILURES - 1, 1, -1);
        assert!(!after_restart("1235"));
        assert!(left().is_some_and(|left| left > LOCKOUT));

        write(0, 1, -1);
        assert!(after_restart("1234"));
        assert!(!file.exists(), "the right PIN clears everything");
        crate::secret::write(&file, br#"{"failures":4294967295,"lockouts":4294967295,"locked_until":null}"#).unwrap();
        assert!(!after_restart("1235"));
        std::fs::write(&file, "damaged").unwrap();
        assert!(after_restart("1234"));
    }

    #[test]
    fn locks_after_repeated_failures() {
        let now = Instant::now();
        let mut a = Attempts { failures: 0, lockouts: 0, locked_until: None };
        for _ in 0..MAX_FAILURES {
            assert!(!a.is_locked(now));
            a.record(false, now);
        }
        assert!(a.is_locked(now));
        assert!(!a.is_locked(now + LOCKOUT));
        for _ in 0..MAX_FAILURES {
            a.record(false, now);
        }
        assert!(a.is_locked(now + LOCKOUT) && !a.is_locked(now + LOCKOUT * 2));
        a.record(true, now);
        assert_eq!(a.lockouts, 0);
    }
}
