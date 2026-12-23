use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};

use crate::config::FilterConfig;

// Must match hashPin in workers/src/pin.ts, which stores sha512:base64(salt):base64(hash).
// PINs set before that change have no prefix and use SHA-256.
const PIN_ROUNDS: u32 = 100_000;
const MAX_FAILURES: u32 = 5;
/// Doubles with every further lockout, or a script would find a 4-digit PIN within a day.
const LOCKOUT: Duration = Duration::from_secs(60);
const MAX_DOUBLINGS: u32 = 6;

struct Attempts {
    failures: u32,
    lockouts: u32,
    locked_until: Option<Instant>,
}

static ATTEMPTS: Mutex<Attempts> = Mutex::new(Attempts { failures: 0, lockouts: 0, locked_until: None });

impl Attempts {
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
        self.failures += 1;
        if self.failures >= MAX_FAILURES {
            self.failures = 0;
            self.locked_until = Some(now + LOCKOUT * 2u32.pow(self.lockouts.min(MAX_DOUBLINGS)));
            self.lockouts += 1;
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
    if attempts.is_locked(Instant::now()) {
        return false;
    }
    let ok = matches(input, stored);
    attempts.record(ok, Instant::now());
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
