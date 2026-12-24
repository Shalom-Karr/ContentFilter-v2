//! The hash of the code that takes the filter off this PC when it has no internet or the agent does not run.
//! It is not in the data folder, which may be what is damaged, but in the service's registry key: only SYSTEM can
//! change that, and Windows deletes it together with the service. Everyone may read it there: the code has
//! 100 random bits, so the hash gives nothing away.

use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha512;
use tracing::error;
use windows::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE};

use crate::registry::guard::{create_and_write_dword, create_and_write_string, read_dword, read_string, RegError};

const KEY: &str = r"SYSTEM\CurrentControlSet\Services\ContentFilterAgent\Recovery";
const HASH: &str = "Hash";
/// Still valid, because our server may not know yet that this PC has the newer one.
const PREVIOUS: &str = "PreviousHash";
const USED: &str = "Used";
/// Must match hashPin in workers/src/pin.ts.
const ROUNDS: u32 = 100_000;
const CODE_LENGTH: usize = 20;
/// Setup asks through a service that runs once at a time, so this limits how many codes can be tried. There is no
/// lockout: that would keep the manager out too.
const WRONG_TRY_TAKES: Duration = Duration::from_secs(3);

#[derive(Debug, PartialEq)]
pub enum Answer {
    Right,
    Wrong,
    /// This PC never got a code.
    NoCode,
}

fn read(hive: HKEY, name: &str) -> Option<String> {
    read_string(hive, KEY, name).filter(|hash| !hash.is_empty())
}

/// What our server is told: the hash this PC has, and whether its code was used here.
pub fn state() -> (Option<String>, bool) {
    state_in(HKEY_LOCAL_MACHINE)
}

fn state_in(hive: HKEY) -> (Option<String>, bool) {
    (read(hive, HASH), read_dword(hive, KEY, USED) == Some(1))
}

/// Keeps the hash our server wants this PC to have.
pub fn keep(hash: &str) {
    if let Err(e) = keep_in(HKEY_LOCAL_MACHINE, hash) {
        error!("The recovery code could not be saved, the server will send it again: {e}");
    }
}

fn keep_in(hive: HKEY, hash: &str) -> Result<(), RegError> {
    match read(hive, HASH) {
        // Our server repeats what this PC reported, so it knows, and shows the new code.
        Some(current) if current == hash => {
            create_and_write_string(hive, KEY, PREVIOUS, "")?;
        }
        // In this order, so that no code is lost when the power fails in between.
        current => {
            create_and_write_string(hive, KEY, PREVIOUS, &current.unwrap_or_default())?;
            create_and_write_string(hive, KEY, HASH, hash)?;
            create_and_write_dword(hive, KEY, USED, 0)?;
        }
    }
    Ok(())
}

/// As the server hashed it, however it was typed.
fn normalize(typed: &str) -> String {
    let letters = typed.chars().filter(char::is_ascii_alphanumeric).map(|c| match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    });
    letters.collect()
}

fn matches(code: &str, stored: &str) -> bool {
    let Some((salt, hash)) = stored.strip_prefix("sha512:").and_then(|rest| rest.split_once(':')) else { return false };
    let (Ok(salt), Ok(hash)) = (STANDARD.decode(salt), STANDARD.decode(hash)) else { return false };
    let mut computed = [0u8; 64];
    pbkdf2_hmac::<Sha512>(code.as_bytes(), &salt, ROUNDS, &mut computed);
    hash == computed
}

/// Checks a code. The right one keeps working until our server has replaced it, so an uninstall that was cut off
/// can be started again.
pub fn check(typed: &str) -> Answer {
    check_in(HKEY_LOCAL_MACHINE, typed)
}

fn check_in(hive: HKEY, typed: &str) -> Answer {
    let stored: Vec<String> = [HASH, PREVIOUS].iter().filter_map(|name| read(hive, name)).collect();
    if stored.is_empty() {
        return Answer::NoCode;
    }
    let code = normalize(typed);
    if code.len() == CODE_LENGTH && stored.iter().any(|hash| matches(&code, hash)) {
        if let Err(e) = create_and_write_dword(hive, KEY, USED, 1) {
            error!("The server will not hear that the recovery code was used: {e}");
        }
        return Answer::Right;
    }
    std::thread::sleep(WRONG_TRY_TAKES);
    Answer::Wrong
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::guard::tests::PrivateHive;

    // Made with Python hashlib, using the parameters in workers/src/pin.ts.
    const A: (&str, &str) = ("7K0M2X1T9BNC4WHEP3GD", "sha512:AAECAwQFBgcICQoLDA0ODw==:deZ8AREhfnO4vCdVAPof+Y1JkfaT2KVL7KHw+md8uty8kN+UsProorIA7sO1Y8Y4BaeQeBSs3GdICvgJQTbKZA==");
    const B: (&str, &str) = ("V5S8Q0JR6ZYA1F2KD4TN", "sha512:EBESExQVFhcYGRobHB0eHw==:WZ1VbQmfCrKCW061ACiCSlIDmBAwBEmya8Q41uLjN/C/7N9s2uHTQ9TNtBWlKE+3LmvDriQXcfrOvXPRpJnldw==");

    #[test]
    fn a_code_works_however_it_is_typed_and_a_wrong_one_costs_time() {
        let test = PrivateHive::new("recovery-check");
        let hive = test.key;
        assert_eq!(check_in(hive, A.0), Answer::NoCode);
        keep_in(hive, A.1).unwrap();
        assert_eq!(state_in(hive), (Some(A.1.to_string()), false));

        let begun = std::time::Instant::now();
        assert_eq!(check_in(hive, B.0), Answer::Wrong);
        assert!(begun.elapsed() >= WRONG_TRY_TAKES);
        for typed in ["", &A.0[..19], &format!("{}0", A.0)] {
            assert_eq!(check_in(hive, typed), Answer::Wrong, "{typed}");
        }
        assert!(!state_in(hive).1, "a wrong code is not a used one");

        let parts: Vec<String> = A.0.as_bytes().chunks(4).map(|p| String::from_utf8_lossy(p).to_lowercase()).collect();
        assert_eq!(check_in(hive, &format!(" {} ", parts.join("-").replace('0', "o").replace('1', "l"))), Answer::Right);
        assert!(state_in(hive).1);
        assert_eq!(check_in(hive, A.0), Answer::Right, "an uninstall that was cut off can be started again");
    }

    #[test]
    fn the_old_code_works_until_the_server_knows_about_the_new_one() {
        let test = PrivateHive::new("recovery-keep");
        let hive = test.key;
        keep_in(hive, A.1).unwrap();
        assert_eq!(check_in(hive, A.0), Answer::Right);
        keep_in(hive, B.1).unwrap();
        assert_eq!(state_in(hive), (Some(B.1.to_string()), false));
        assert_eq!([check_in(hive, A.0), check_in(hive, B.0)], [Answer::Right, Answer::Right]);
        // The server repeats what this PC reported.
        keep_in(hive, B.1).unwrap();
        assert_eq!([check_in(hive, A.0), check_in(hive, B.0)], [Answer::Wrong, Answer::Right]);
    }

    #[test]
    fn a_damaged_hash_lets_nobody_in() {
        let test = PrivateHive::new("recovery-damaged");
        let hive = test.key;
        for hash in ["garbage", "sha512:", "sha512::", "sha512:AAAA:AAAA"] {
            create_and_write_string(hive, KEY, HASH, hash).unwrap();
            assert_eq!(check_in(hive, A.0), Answer::Wrong, "{hash}");
        }
    }
}
