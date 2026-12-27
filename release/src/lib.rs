//! What a release contains, and the check that it came from us. Setup and the agent both use it.

use std::collections::BTreeMap;

use ring::digest;
use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_ASN1};
use serde::{Deserialize, Serialize};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MANIFEST: &str = "update.json";
pub const SIGNATURE: &str = "update.json.sig";
/// Category lists are signed on their own, so they can change without a new program version.
pub const LISTS: &str = "lists.json";
pub const LISTS_SIGNATURE: &str = "lists.json.sig";
pub const FILES: [&str; 4] =
    ["content-filter-agent.exe", "content-filter-watchdog.exe", "ShalomKarrFilterTray.exe", "ShalomKarrFilterSetup.exe"];

/// One key in hex on each line. Two while the key is being changed, see RELEASE.md.
/// Test builds use their own, so nothing signed for a test installs on a real PC.
const PUBLIC_KEYS: &str = match option_env!("FILTER_UPDATE_KEY") {
    Some(key) => key,
    None => include_str!("../update-key.pub"),
};

#[derive(Serialize, Deserialize)]
pub struct Manifest {
    pub version: String,
    /// File name to SHA-384.
    pub files: BTreeMap<String, String>,
}

impl Manifest {
    pub fn check_file(&self, name: &str, data: &[u8]) -> Result<(), String> {
        match self.files.get(name) {
            Some(expected) if *expected == sha384(data) => Ok(()),
            Some(_) => Err(format!("{name} is damaged or was changed")),
            None => Err(format!("{name} is not part of this release")),
        }
    }
}

pub fn sha384(data: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA384, data))
}

pub fn verify(manifest: &[u8], signature: &[u8]) -> Result<Manifest, String> {
    verify_with(&keys_in(PUBLIC_KEYS)?, manifest, signature)
}

pub fn verify_lists(manifest: &[u8], signature: &[u8]) -> Result<Manifest, String> {
    verify_lists_with(&keys_in(PUBLIC_KEYS)?, manifest, signature)
}

fn keys_in(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let keys: Option<Vec<_>> = text.split_whitespace().map(|key| hex::decode(key).ok().filter(|key| key.len() == 97)).collect();
    keys.filter(|keys| !keys.is_empty()).ok_or_else(|| "This build has no valid update key".into())
}

fn verify_with(keys: &[Vec<u8>], manifest: &[u8], signature: &[u8]) -> Result<Manifest, String> {
    let manifest = signed(keys, manifest, signature)?;
    if !FILES.iter().all(|f| manifest.files.contains_key(*f)) {
        return Err("The release list is incomplete".into());
    }
    Ok(manifest)
}

/// `adult.txt`, but not the licences that lie beside the lists in a release.
pub fn is_list(name: &str) -> bool {
    name.strip_suffix(".txt").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase()))
}

fn verify_lists_with(keys: &[Vec<u8>], manifest: &[u8], signature: &[u8]) -> Result<Manifest, String> {
    let manifest = signed(keys, manifest, signature)?;
    // The names become files on the PC, and a signed program release is not a set of lists.
    if manifest.files.is_empty() || !manifest.files.keys().all(|name| is_list(name)) {
        return Err("These are not category lists".into());
    }
    Ok(manifest)
}

fn signed(keys: &[Vec<u8>], manifest: &[u8], signature: &[u8]) -> Result<Manifest, String> {
    if !keys.iter().any(|key| UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key).verify(manifest, signature).is_ok()) {
        return Err("The release is not signed by ShalomKarr Filter".into());
    }
    let manifest: Manifest = serde_json::from_slice(manifest).map_err(|e| format!("The release list is not readable: {e}"))?;
    if parse(&manifest.version).is_none() {
        return Err("The release list is incomplete".into());
    }
    Ok(manifest)
}

fn parse(version: &str) -> Option<[u32; 3]> {
    let parts: Vec<u32> = version.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    parts.try_into().ok()
}

/// False for the same or an older version, so an old signed release cannot be replayed.
pub fn is_newer(version: &str, than: &str) -> bool {
    parse(version) > parse(than)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_ASN1_SIGNING};

    #[test]
    fn accepts_only_what_the_key_signed() {
        let rng = SystemRandom::new();
        let new_key = || {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
        };
        let (key, other) = (new_key(), new_key());
        let files = FILES.iter().map(|f| (f.to_string(), sha384(b"program"))).collect();
        let json = serde_json::to_vec(&Manifest { version: "1.2.3".into(), files }).unwrap();
        let signature = key.sign(&rng, &json).unwrap();
        let public = &[key.public_key().as_ref().to_vec()];

        let manifest = verify_with(public, &json, signature.as_ref()).unwrap();
        assert!(manifest.check_file(FILES[0], b"program").is_ok());
        assert!(manifest.check_file(FILES[0], b"changed").is_err());
        assert!(manifest.check_file("other.exe", b"program").is_err());

        let tampered = String::from_utf8(json.clone()).unwrap().replace("1.2.3", "1.2.4");
        assert!(verify_with(public, tampered.as_bytes(), signature.as_ref()).is_err());
        assert!(verify_with(&[other.public_key().as_ref().to_vec()], &json, signature.as_ref()).is_err());
        assert!(verify_with(public, &json, b"").is_err());

        let lists = |name: &str| {
            let files = [(name.to_string(), sha384(b"a.example"))].into();
            let json = serde_json::to_vec(&Manifest { version: "2026.12.23".into(), files }).unwrap();
            verify_lists_with(public, &json, key.sign(&rng, &json).unwrap().as_ref())
        };
        assert!(lists("adult.txt").is_ok());
        for beside in ["LISTS-LICENSES.txt", "GPL-3.0.txt"] {
            assert!(!is_list(beside) && lists(beside).is_err(), "{beside} would make PCs refuse every list");
        }
        assert!(lists("../adult.txt").is_err() && lists("adult.exe").is_err());
        assert!(verify_lists_with(public, &json, signature.as_ref()).is_err());
    }

    #[test]
    fn while_the_key_is_changed_both_keys_count() {
        let rng = SystemRandom::new();
        let new_key = || {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
        };
        let (old, new, stranger) = (new_key(), new_key(), new_key());
        let public = |key: &EcdsaKeyPair| hex::encode(key.public_key().as_ref());
        let release = |version: &str, key: &EcdsaKeyPair| {
            let files = FILES.iter().map(|f| (f.to_string(), sha384(b"program"))).collect();
            let json = serde_json::to_vec(&Manifest { version: version.into(), files }).unwrap();
            let signature = key.sign(&rng, &json).unwrap();
            (json, signature.as_ref().to_vec())
        };
        // Three versions of the program, by the keys built into them.
        let before = keys_in(&public(&old)).unwrap();
        let between = keys_in(&format!("{}\r\n{}\n", public(&old), public(&new))).unwrap();
        let after = keys_in(&public(&new)).unwrap();
        let takes = |keys: &[Vec<u8>], (json, signature): &(Vec<u8>, Vec<u8>)| verify_with(keys, json, signature).is_ok();

        // The agent of `before` checks it, and so does the setup program of `between`, which it starts.
        let bridge = release("0.7.0", &old);
        assert!(takes(&before, &bridge) && takes(&between, &bridge));
        let next = release("0.8.0", &new);
        assert!(!takes(&before, &next), "a PC that missed the version between must be installed again");
        assert!(takes(&between, &next) && takes(&after, &next));
        assert!(!takes(&after, &release("0.9.0", &old)), "a stolen old key is worth nothing in the end");
        assert!([&before, &between, &after].iter().all(|keys| !takes(keys, &release("0.9.0", &stranger))));
        assert!(keys_in("").is_err() && keys_in("not a key").is_err() && keys_in(&format!("{}\nbroken", public(&old))).is_err());
    }

    #[test]
    fn the_real_key_is_readable() {
        assert!(matches!(keys_in(include_str!("../update-key.pub")).unwrap().len(), 1 | 2));
    }

    #[test]
    fn only_a_higher_version_is_newer() {
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("2026.12.23", "2026.9.30"));
        assert!(!is_newer("0.5.0", "0.5.0") && !is_newer("0.4.9", "0.5.0") && !is_newer("junk", "0.5.0"));
    }
}
