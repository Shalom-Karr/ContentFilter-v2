//! What a release contains, and the check that it came from us. Setup and the agent both use it.

use std::collections::BTreeMap;

use ring::digest;
use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_ASN1};
use serde::{Deserialize, Serialize};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MANIFEST: &str = "update.json";
pub const SIGNATURE: &str = "update.json.sig";
pub const FILES: [&str; 4] =
    ["content-filter-agent.exe", "content-filter-watchdog.exe", "ShalomKarrFilterTray.exe", "ShalomKarrFilterSetup.exe"];

/// Test builds use their own key, so nothing signed for a test installs on a real PC.
const PUBLIC_KEY: &str = match option_env!("FILTER_UPDATE_KEY") {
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
    let key = hex::decode(PUBLIC_KEY.trim()).map_err(|_| "This build has no valid update key")?;
    verify_with(&key, manifest, signature)
}

fn verify_with(key: &[u8], manifest: &[u8], signature: &[u8]) -> Result<Manifest, String> {
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key)
        .verify(manifest, signature)
        .map_err(|_| "The release is not signed by ShalomKarr Filter")?;
    let manifest: Manifest = serde_json::from_slice(manifest).map_err(|e| format!("The release list is not readable: {e}"))?;
    if parse(&manifest.version).is_none() || !FILES.iter().all(|f| manifest.files.contains_key(*f)) {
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
        let public = key.public_key().as_ref();

        let manifest = verify_with(public, &json, signature.as_ref()).unwrap();
        assert!(manifest.check_file(FILES[0], b"program").is_ok());
        assert!(manifest.check_file(FILES[0], b"changed").is_err());
        assert!(manifest.check_file("other.exe", b"program").is_err());

        let tampered = String::from_utf8(json.clone()).unwrap().replace("1.2.3", "1.2.4");
        assert!(verify_with(public, tampered.as_bytes(), signature.as_ref()).is_err());
        assert!(verify_with(other.public_key().as_ref(), &json, signature.as_ref()).is_err());
        assert!(verify_with(public, &json, b"").is_err());
    }

    #[test]
    fn the_real_key_is_readable() {
        assert_eq!(hex::decode(include_str!("../update-key.pub").trim()).unwrap().len(), 97);
    }

    #[test]
    fn only_a_higher_version_is_newer() {
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(!is_newer("0.5.0", "0.5.0") && !is_newer("0.4.9", "0.5.0") && !is_newer("junk", "0.5.0"));
    }
}
