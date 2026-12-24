//! What a program says it is, which stays the same when someone renames the file.

use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::core::{w, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, HWND};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_IGNORE, WTD_UI_NONE,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenSessionId, TokenUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION};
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

/// The company in the signature, if Windows trusts it and the file was not changed. Asks nothing online, so a
/// certificate that was withdrawn still counts.
pub fn verified_signer(path: &Path) -> Option<String> {
    let name = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(name.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_IGNORE,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let trusted = unsafe { WinVerifyTrust(HWND::default(), &mut action, (&mut data as *mut WINTRUST_DATA).cast()) } == 0;
    trusted.then(|| signer(path)).flatten()
}

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Windows' own accounts for services.
const SERVICES: [&str; 3] = [SYSTEM, "S-1-5-19", "S-1-5-20"];

unsafe fn sid_text(sid: PSID) -> Option<String> {
    let mut text = PWSTR::null();
    ConvertSidToStringSidW(sid, &mut text).ok()?;
    let found = text.to_string().ok();
    let _ = LocalFree(HLOCAL(text.0.cast()));
    found
}

/// Whether Windows, or a person with administrator rights, put the file where it is.
pub fn is_from_administrator(path: &Path) -> bool {
    let (path, mut owner, mut descriptor) = (HSTRING::from(path), PSID::default(), PSECURITY_DESCRIPTOR::default());
    let owner = unsafe {
        let read = GetNamedSecurityInfoW(
            &path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, &mut descriptor,
        );
        let text = if read.is_ok() { sid_text(owner) } else { None };
        let _ = LocalFree(HLOCAL(descriptor.0));
        text
    };
    owner.is_some_and(|owner| [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER].contains(&owner.as_str()))
}

/// Whether a person started the program, and not Windows or a service. False if that cannot be read.
pub fn is_opened_by_a_person(pid: u32) -> bool {
    unsafe {
        let Ok(process) = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) else { return false };
        let mut token = HANDLE::default();
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        let _ = CloseHandle(process);
        if opened.is_err() {
            return false;
        }
        let (mut session, mut size) = (0u32, 0);
        let session_read = GetTokenInformation(token, TokenSessionId, Some((&mut session as *mut u32).cast()), 4, &mut size);
        // u64 so the TOKEN_USER at the start is aligned. The longest account id fits.
        let mut user = [0u64; 16];
        let user_read = GetTokenInformation(token, TokenUser, Some(user.as_mut_ptr().cast()), size_of_val(&user) as u32, &mut size);
        let _ = CloseHandle(token);
        // Services run in session 0, where nobody can sign in.
        if session_read.is_err() || session == 0 || user_read.is_err() {
            return false;
        }
        sid_text((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid).is_some_and(|user| !SERVICES.contains(&user.as_str()))
    }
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

/// Texts inside programs that get around the filter. These carry no signature and no original name. For Tor and its
/// connection helpers it is a setting they all read, for the others a source folder, which Go keeps in the program.
/// Written backwards, or this program and its installer would match too.
const MARKS_REVERSED: [(&str, &[u8]); 7] = [
    ("Tor", b"REV_TROPSNART_DEGANAM_TP_ROT"),
    ("v2ray", b"/eroc-yar2v/ylf2v/moc.buhtig"),
    ("v2ray", b"/eroc/moc.yar2v"),
    ("Xray", b"/eroc-yarx/sltx/moc.buhtig"),
    ("sing-box", b"/xob-gnis/tenregas/moc.buhtig"),
    ("Clash", b"/hsalc/orcamaerD/moc.buhtig"),
    ("Clash", b"/omohim/xebucatem/moc.buhtig"),
];

/// Which program that gets around the filter this is, from what is inside the file.
pub fn way_around(path: &Path) -> std::io::Result<Option<&'static str>> {
    let mut file = std::fs::File::open(path)?;
    let keep = MARKS_REVERSED.iter().map(|(_, mark)| mark.len()).max().unwrap_or(1) - 1;
    // Files can be hundreds of MB, so most places are ruled out by one look.
    let mut can_start = [false; 256];
    MARKS_REVERSED.iter().filter_map(|(_, mark)| mark.last()).for_each(|first| can_start[*first as usize] = true);
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut kept = 0;
    loop {
        let read = file.read(&mut buffer[kept..])?;
        if read == 0 {
            return Ok(None);
        }
        let end = kept + read;
        for at in (0..end).filter(|at| can_start[buffer[*at] as usize]) {
            let is_here = |mark: &[u8]| buffer[at..end].len() >= mark.len() && buffer[at..end].iter().zip(mark.iter().rev()).all(|(a, b)| a == b);
            if let Some((name, _)) = MARKS_REVERSED.iter().find(|(_, mark)| is_here(mark)) {
                return Ok(Some(name));
            }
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
    fn finds_tor_v2ray_sing_box_and_clash_by_their_contents() {
        let file = std::env::temp_dir().join(format!("mark-{}.bin", std::process::id()));
        for (name, reversed) in MARKS_REVERSED {
            let mark: Vec<u8> = reversed.iter().rev().copied().collect();
            for before in [0, 5000, 1024 * 1024 - 10, 3 * 1024 * 1024 - 60] {
                let mut data = vec![mark[0]; before];
                data.extend(&mark);
                data.extend([0; 100]);
                std::fs::write(&file, &data).unwrap();
                assert_eq!(way_around(&file).unwrap(), Some(name), "mark at {before}");
            }
            for part in [&mark[1..], &mark[..mark.len() - 1]] {
                std::fs::write(&file, part).unwrap();
                assert_eq!(way_around(&file).unwrap(), None);
            }
        }
        std::fs::remove_file(&file).unwrap();
        assert_eq!(way_around(&std::env::current_exe().unwrap()).unwrap(), None, "the filter must not close itself");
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
    fn a_changed_file_has_no_valid_signature() {
        // Rust's own tools are not signed, so this needs a program of Windows with a signature inside.
        let signed = [r"C:\Windows\explorer.exe", r"C:\Windows\System32\MRT.exe", r"C:\Windows\System32\ntoskrnl.exe"];
        let program = signed.iter().map(Path::new).find(|path| verified_signer(path).is_some()).expect("one is signed inside");
        assert!(verified_signer(program).unwrap().starts_with("Microsoft"));
        let copy = std::env::temp_dir().join(format!("changed-{}.exe", std::process::id()));
        let mut data = std::fs::read(program).unwrap();
        let middle = data.len() / 2;
        data[middle] ^= 1;
        std::fs::write(&copy, data).unwrap();
        assert!(signer(&copy).is_some_and(|name| name.starts_with("Microsoft")), "it still says so");
        assert_eq!(verified_signer(&copy), None);
        std::fs::remove_file(&copy).unwrap();
    }

    #[test]
    fn knows_who_put_a_file_there_and_who_runs_a_program() {
        assert!(is_from_administrator(Path::new(r"C:\Windows\explorer.exe")));
        assert!(!is_from_administrator(Path::new(r"C:\Windows\no such file.exe")));
        let system = |name: &str| super::super::monitor::first_pid(name).is_some_and(is_opened_by_a_person);
        assert!(!system("services.exe") && !system("winlogon.exe") && !is_opened_by_a_person(0));
    }

    #[test]
    fn reads_who_signed_a_program() {
        // Present on every Windows 10 and 11 PC, and signed inside the file.
        let signed = [r"C:\Windows\explorer.exe", r"C:\Windows\System32\ntoskrnl.exe", r"C:\Windows\System32\MRT.exe"];
        let found: Vec<_> = signed.iter().filter_map(|p| signer(Path::new(p))).collect();
        assert!(found.iter().any(|name| name.contains("Microsoft")), "{found:?}");
    }
}
