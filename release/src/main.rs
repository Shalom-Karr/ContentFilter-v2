//! Makes the update signing key, and signs a folder of release files with it.

use std::path::Path;

use filter_release::{sha384, Manifest, FILES, MANIFEST, SIGNATURE, VERSION};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_ASN1_SIGNING as ALGORITHM};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["new-key", key_file] => new_key(Path::new(key_file)),
        ["sign", key_file, folder] => sign(Path::new(key_file), Path::new(folder), VERSION),
        ["sign", key_file, folder, version] => sign(Path::new(key_file), Path::new(folder), version),
        _ => Err("usage: release-sign new-key <key file> | sign <key file> <folder> [version]".into()),
    }
}

/// Prints the public half. Never overwrites a key: installed PCs only accept updates signed with it.
fn new_key(key_file: &Path) -> Result<()> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ALGORITHM, &rng).map_err(|_| "could not make a key")?;
    let mut file = std::fs::File::options().write(true).create_new(true).open(key_file)?;
    // While it is still empty: a file otherwise takes over whatever access its folder gives.
    let access = format!("{}:F", std::env::var("USERNAME")?);
    let locked = std::process::Command::new("icacls").arg(key_file).args(["/inheritance:r", "/grant:r", &access]).output()?;
    if !locked.status.success() {
        return Err("could not make the key file private, so no key was written".into());
    }
    std::io::Write::write_all(&mut file, pkcs8.as_ref())?;
    let key = load(key_file, &rng)?;
    println!("{}", hex::encode(key.public_key().as_ref()));
    Ok(())
}

fn load(key_file: &Path, rng: &SystemRandom) -> Result<EcdsaKeyPair> {
    EcdsaKeyPair::from_pkcs8(&ALGORITHM, &std::fs::read(key_file)?, rng).map_err(|e| format!("bad key file: {e}").into())
}

fn sign(key_file: &Path, folder: &Path, version: &str) -> Result<()> {
    let rng = SystemRandom::new();
    let key = load(key_file, &rng)?;
    let mut files = std::collections::BTreeMap::new();
    for name in FILES {
        files.insert(name.to_string(), sha384(&std::fs::read(folder.join(name)).map_err(|e| format!("{name}: {e}"))?));
    }
    let json = serde_json::to_vec_pretty(&Manifest { version: version.into(), files })?;
    let signature = key.sign(&rng, &json).map_err(|_| "could not sign")?;
    std::fs::write(folder.join(MANIFEST), &json)?;
    std::fs::write(folder.join(SIGNATURE), signature.as_ref())?;
    println!("signed version {version}");
    Ok(())
}
