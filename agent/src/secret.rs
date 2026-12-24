//! Files encrypted by Windows (DPAPI) for the account that wrote them, which for the service is SYSTEM.
//! What keeps people out is the folder, which only SYSTEM may open. This helps when a file leaves it,
//! for example in a backup or on a disk that is read in another PC.

use std::io::{self, Write};
use std::path::Path;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
}

/// Copies what Windows returned and frees it.
unsafe fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let data = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
    let _ = LocalFree(HLOCAL(out.pbData.cast()));
    data
}

pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let data = std::fs::read(path)?;
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(&blob(&data), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)?;
        Ok(take(out))
    }
}

pub fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut out = CRYPT_INTEGER_BLOB::default();
    let data = unsafe {
        CryptProtectData(&blob(data), PCWSTR::null(), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)?;
        take(out)
    };
    // A file cut short by a power loss could never be read again.
    let new = path.with_extension("new");
    let mut file = std::fs::File::create(&new)?;
    file.write_all(&data)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&new, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_can_be_read_back_but_not_seen_or_changed() {
        let path = std::env::temp_dir().join(format!("secret-test-{}.dat", std::process::id()));
        write(&path, b"device-token-1234").unwrap();
        let mut stored = std::fs::read(&path).unwrap();
        assert!(!stored.windows(12).any(|part| part == b"device-token"));
        assert_eq!(read(&path).unwrap(), b"device-token-1234");
        let end = stored.len() - 1;
        stored[end] ^= 1;
        std::fs::write(&path, &stored).unwrap();
        assert!(read(&path).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
