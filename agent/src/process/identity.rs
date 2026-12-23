//! What a program says it is, which stays the same when someone renames the file.

use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Security::Cryptography::{
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose,
    CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
    CMSG_SIGNER_CERT_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// The company in the file's signature, or None if it is not signed. The signature is not checked:
/// this only ever closes programs, so a false one harms nobody but its maker.
pub fn signer(path: &Path) -> Option<String> {
    let path = wide(path);
    let mut store = HCERTSTORE::default();
    let mut message = std::ptr::null_mut();
    unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut store),
            Some(&mut message),
            None,
        )
        .ok()?;
        let name = signer_name(store, message);
        let _ = CryptMsgClose(Some(message));
        let _ = CertCloseStore(store, 0);
        name
    }
}

unsafe fn signer_name(store: HCERTSTORE, message: *const std::ffi::c_void) -> Option<String> {
    let mut size = 0;
    CryptMsgGetParam(message, CMSG_SIGNER_CERT_INFO_PARAM, 0, None, &mut size).ok()?;
    // u64 so the CERT_INFO at the start is aligned.
    let mut info = vec![0u64; (size as usize).div_ceil(8)];
    CryptMsgGetParam(message, CMSG_SIGNER_CERT_INFO_PARAM, 0, Some(info.as_mut_ptr().cast()), &mut size).ok()?;
    let info = info.as_ptr() as *const CERT_INFO;
    let encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    let cert = CertFindCertificateInStore(store, encoding, 0, CERT_FIND_SUBJECT_CERT, Some(info.cast()), None);
    if cert.is_null() {
        return None;
    }
    let mut name = [0u16; 256];
    let len = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut name)) as usize;
    let _ = CertFreeCertificateContext(Some(cert));
    (len > 1).then(|| String::from_utf16_lossy(&name[..len - 1]))
}

/// The file name the maker gave the program, in lower case.
pub fn original_name(path: &Path) -> Option<String> {
    let path = HSTRING::from(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(&path, None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(&path, 0, size, data.as_mut_ptr().cast()).ok()?;
        let read = |key: PCWSTR| {
            let (mut value, mut len) = (std::ptr::null_mut(), 0u32);
            (VerQueryValueW(data.as_ptr().cast(), key, &mut value, &mut len).as_bool() && len > 0).then_some((value, len as usize))
        };
        let (language, bytes) = read(w!(r"\VarFileInfo\Translation"))?;
        if bytes < 4 {
            return None;
        }
        let [language, page] = std::ptr::read_unaligned(language as *const [u16; 2]);
        let key = HSTRING::from(format!(r"\StringFileInfo\{language:04x}{page:04x}\OriginalFilename"));
        let (name, len) = read(PCWSTR(key.as_ptr()))?;
        let name = String::from_utf16_lossy(std::slice::from_raw_parts(name as *const u16, len));
        let name = name.trim_end_matches('\0').trim().to_lowercase();
        let name = name.strip_suffix(".mui").unwrap_or(&name);
        (!name.is_empty()).then(|| name.to_string())
    }
}

/// A setting that Tor and all its connection helpers read. They carry no signature and no original name.
/// Written backwards, or this program and its installer would match too.
const TOR_MARK_REVERSED: &[u8] = b"REV_TROPSNART_DEGANAM_TP_ROT";

/// Whether the program is Tor or one of its helpers, from what is inside the file.
pub fn is_tor(path: &Path) -> std::io::Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let keep = TOR_MARK_REVERSED.len() - 1;
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut kept = 0;
    loop {
        let read = file.read(&mut buffer[kept..])?;
        if read == 0 {
            return Ok(false);
        }
        let end = kept + read;
        if buffer[..end].windows(keep + 1).any(|part| part.iter().eq(TOR_MARK_REVERSED.iter().rev())) {
            return Ok(true);
        }
        // The mark can lie across two reads.
        kept = end.min(keep);
        buffer.copy_within(end - kept..end, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_tor_by_its_contents() {
        let file = std::env::temp_dir().join(format!("tor-mark-{}.bin", std::process::id()));
        let mark: Vec<u8> = TOR_MARK_REVERSED.iter().rev().copied().collect();
        for before in [0, 5000, 1024 * 1024 - 10, 3 * 1024 * 1024 - 60] {
            let mut data = vec![b'T'; before];
            data.extend(&mark);
            data.extend([0; 100]);
            std::fs::write(&file, &data).unwrap();
            assert!(is_tor(&file).unwrap(), "mark at {before}");
        }
        std::fs::write(&file, &mark[1..]).unwrap();
        assert!(!is_tor(&file).unwrap());
        std::fs::remove_file(&file).unwrap();
        assert!(!is_tor(&std::env::current_exe().unwrap()).unwrap(), "the filter must not close itself");
    }

    #[test]
    fn a_renamed_program_keeps_its_identity() {
        let copy = std::env::temp_dir().join(format!("renamed-{}.exe", std::process::id()));
        std::fs::copy(r"C:\Windows\System32\curl.exe", &copy).unwrap();
        assert_eq!(original_name(&copy).as_deref(), Some("curl.exe"));
        std::fs::remove_file(&copy).unwrap();
        assert_eq!(original_name(Path::new(r"C:\Windows\win.ini")), None);
        assert_eq!(signer(Path::new(r"C:\Windows\win.ini")), None);
    }

    #[test]
    fn reads_who_signed_a_program() {
        // Present on every Windows 10 and 11 PC, and signed inside the file.
        let signed = [r"C:\Windows\explorer.exe", r"C:\Windows\System32\ntoskrnl.exe", r"C:\Windows\System32\MRT.exe"];
        let found: Vec<_> = signed.iter().filter_map(|p| signer(Path::new(p))).collect();
        assert!(found.iter().any(|name| name.contains("Microsoft")), "{found:?}");
    }
}
