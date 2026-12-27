//! What a program says it is, which stays the same when someone renames the file.

use std::fs::File;
use std::io::{Read, Seek};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, FILETIME, HANDLE, HLOCAL, HWND, WAIT_OBJECT_0};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_IGNORE, WTD_UI_NONE,
};
use windows::Win32::Security::{
    GetAce, GetTokenInformation, TokenSessionId, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
    INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Ioctl::{FSCTL_READ_FILE_USN_DATA, USN_RECORD_V2};
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessImageFileMapping};
use windows::Win32::System::ProcessStatus::K32GetProcessImageFileNameW;
use windows::Win32::System::Threading::{GetProcessTimes, OpenProcess, OpenProcessToken, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::Security::Cryptography::{
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose,
    CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
    CMSG_SIGNER_CERT_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::Win32::Storage::FileSystem::{
    FileCaseSensitiveInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GETFINALPATHNAMEBYHANDLE_FLAGS,
};

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// Which file it is, and the number of its last change.
pub type Change = (u64, i64);

/// Which file this is, and the number of its last change in Windows' own journal. Anyone can give a file the size
/// and time of another one, but nobody can choose this number. None on a drive without a journal.
pub fn last_change(file: &File) -> Option<Change> {
    // Room for the longest file name. u64 so the record at the start is aligned.
    let mut record = [0u64; 128];
    let mut size = 0;
    unsafe {
        let to = Some(record.as_mut_ptr().cast());
        DeviceIoControl(HANDLE(file.as_raw_handle()), FSCTL_READ_FILE_USN_DATA, None, 0, to, size_of_val(&record) as u32, Some(&mut size), None).ok()?;
        let record = &*record.as_ptr().cast::<USN_RECORD_V2>();
        (record.MajorVersion == 2 && record.Usn != 0).then_some((record.FileReferenceNumber, record.Usn))
    }
}

/// The company in the file's signature, or None if it is not signed. The signature is not checked:
/// this only ever closes programs, so a false one harms nobody but its maker. Where a signature lets a program
/// run, `verified_signer` is asked instead.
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

/// The file of a program, opened once, so that every question is about the same file. A path is only a name: the
/// person can put another file there, and Windows changes some names before it looks.
pub struct Image {
    pub file: File,
    /// In the form that Windows takes as it is.
    pub path: PathBuf,
    /// While it is open, nobody can change, rename or delete the file, or rename a folder above it.
    pub is_held: bool,
}

/// Reading the rights, the contents, and `runs_from`.
const READ_AND_RUN: u32 = 0x8000_0000 | 0x2000_0000;
const OTHERS_MAY_READ: u32 = 1;
const OTHERS_MAY_DO_EVERYTHING: u32 = 7;

impl Image {
    /// `path` must start with `\\?\`. Fails when someone has the file open to change, rename or delete it.
    pub fn hold(path: PathBuf) -> std::io::Result<Self> {
        let file = File::options().access_mode(READ_AND_RUN).share_mode(OTHERS_MAY_READ).open(&path)?;
        Ok(Self { file, path, is_held: true })
    }

    /// Does not get in the way of an update.
    pub fn open(path: PathBuf) -> std::io::Result<Self> {
        let file = File::options().access_mode(READ_AND_RUN).share_mode(OTHERS_MAY_DO_EVERYTHING).open(&path)?;
        Ok(Self { file, path, is_held: false })
    }

    /// The very file that a process runs, held if that is possible. None if it cannot be told, for example because the
    /// process has ended or its file is on another PC.
    pub fn of(pid: u32) -> Option<Self> {
        let started = started_from(pid).map(|name| PathBuf::from(format!(r"\\?\GLOBALROOT{name}")));
        // An update can rename the file while it runs.
        let now = super::monitor::get_process_path(pid).filter(|path| path.to_string_lossy().as_bytes().get(1) == Some(&b':'));
        let now = now.map(|path| PathBuf::from(format!(r"\\?\{}", path.display())));
        let mut ways = [started, now].into_iter().flatten().flat_map(|path| [Self::hold(path.clone()), Self::open(path)]).flatten();
        ways.find(|image| runs_from(pid, &image.file))
    }

    /// The full name of the file that is open, without short names. `kind` is `VOLUME_NAME_NT` or `VOLUME_NAME_DOS`.
    pub fn real_name(&self, kind: GETFINALPATHNAMEBYHANDLE_FLAGS) -> Option<String> {
        let mut name = vec![0u16; 32 * 1024];
        let length = unsafe { GetFinalPathNameByHandleW(HANDLE(self.file.as_raw_handle()), &mut name, kind) } as usize;
        (length > 0 && length < name.len()).then(|| String::from_utf16_lossy(&name[..length]))
    }
}

/// Whether Windows, or a person with administrator rights, put the file where it is.
pub fn is_from_administrator(file: &File) -> bool {
    let (mut owner, mut descriptor) = (PSID::default(), PSECURITY_DESCRIPTOR::default());
    let owner = unsafe {
        let read = GetSecurityInfo(
            HANDLE(file.as_raw_handle()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut descriptor),
        );
        let text = if read.is_ok() { sid_text(owner) } else { None };
        let _ = LocalFree(HLOCAL(descriptor.0));
        text
    };
    owner.is_some_and(|owner| [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER].contains(&owner.as_str()))
}

/// Changing a file, or putting one into a folder: a program also loads what lies beside it.
const WRITE_HERE: u32 = 0x2 | 0x4;
/// Deleting, renaming, or giving oneself the rights to.
const TAKE_OVER: u32 = 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x5000_0000;
const DELETE_WHAT_IS_IN_IT: u32 = 0x40;

/// Windows' own accounts, its services, and "whoever owns it", who is looked at separately.
fn is_no_person(sid: &str) -> bool {
    SERVICES.contains(&sid) || [ADMINISTRATORS, "S-1-3-0", "S-1-3-4"].contains(&sid) || sid.starts_with("S-1-5-80-")
}

/// Whether nobody but Windows and administrators owns it or has one of these rights. False if that cannot be read.
fn is_closed_to_people(place: &File, rights: u32) -> bool {
    const LINK: u32 = 0x400;
    if place.metadata().map_or(true, |data| data.file_attributes() & LINK != 0) {
        return false;
    }
    let (mut owner, mut list, mut descriptor) = (PSID::default(), std::ptr::null_mut::<ACL>(), PSECURITY_DESCRIPTOR::default());
    unsafe {
        let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let read = GetSecurityInfo(HANDLE(place.as_raw_handle()), SE_FILE_OBJECT, what, Some(&mut owner), None, Some(&mut list), None, Some(&mut descriptor));
        // No list at all means that everyone may do everything.
        let closed = read.is_ok() && !list.is_null() && sid_text(owner).is_some_and(|sid| is_no_person(&sid)) && nobody_has(list, rights);
        let _ = LocalFree(HLOCAL(descriptor.0));
        closed
    }
}

/// Entries that refuse something are not counted, which can only make the answer stricter.
unsafe fn nobody_has(list: *const ACL, rights: u32) -> bool {
    (0..(*list).AceCount as u32).all(|n| {
        let mut entry = std::ptr::null_mut();
        if GetAce(list, n, &mut entry).is_err() {
            return false;
        }
        let header = &*entry.cast::<ACE_HEADER>();
        match header.AceType {
            _ if header.AceFlags as u32 & INHERIT_ONLY_ACE.0 != 0 => true,
            // Allowed, or allowed under a condition.
            0 | 9 => {
                let entry = &*entry.cast::<ACCESS_ALLOWED_ACE>();
                let sid = PSID(std::ptr::from_ref(&entry.SidStart).cast_mut().cast());
                entry.Mask & rights == 0 || sid_text(sid).is_some_and(|sid| is_no_person(&sid))
            }
            // Refused.
            1 | 6 | 10 | 12 => true,
            _ => false,
        }
    })
}

/// A folder, or the link itself where one stands there.
fn open_folder(path: &Path) -> std::io::Result<File> {
    const READ_RIGHTS_AND_ATTRIBUTES: u32 = 0x2_0000 | 0x80;
    const FOLDERS_TOO: u32 = 0x200_0000;
    const NOT_WHERE_A_LINK_LEADS: u32 = 0x20_0000;
    File::options().access_mode(READ_RIGHTS_AND_ATTRIBUTES).custom_flags(FOLDERS_TOO | NOT_WHERE_A_LINK_LEADS).open(path)
}

/// Whether one of the folders above tells large and small letters apart. Everyone can turn that on for a folder of their
/// own. The firewall does not tell them apart, so there a second program would have the permit of the first.
pub fn letters_count(program: &Path) -> bool {
    program.ancestors().skip(1).any(|folder| {
        let mut flags = 0u32;
        let read = |folder: File| unsafe {
            GetFileInformationByHandleEx(HANDLE(folder.as_raw_handle()), FileCaseSensitiveInfo, std::ptr::from_mut(&mut flags).cast(), 4).is_ok()
        };
        // What cannot be asked counts as such a folder.
        !open_folder(folder).is_ok_and(read) || flags != 0
    })
}

/// Whether only administrators can change the program, put something beside it, or put another in its place. Then its
/// path always leads to it.
pub fn only_administrators_can_change(program: &Image) -> bool {
    let is_closed = |folder: &Path, rights| open_folder(folder).is_ok_and(|folder| is_closed_to_people(&folder, rights));
    let mut folders = program.path.ancestors().skip(1);
    is_closed_to_people(&program.file, WRITE_HERE | TAKE_OVER)
        && folders.next().is_some_and(|own| is_closed(own, WRITE_HERE | TAKE_OVER | DELETE_WHAT_IS_IN_IT))
        && folders.all(|folder| is_closed(folder, TAKE_OVER | DELETE_WHAT_IS_IN_IT))
}

/// Whether a person could have put a file at this path, which must start with `\\?\`. Also answers when someone keeps the
/// file for themselves, or when it is gone: then the folder that is left decides.
pub fn can_people_put_it_there(program: &Path) -> bool {
    let mut is_first = true;
    for place in program.ancestors() {
        let opened = match open_folder(place) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && is_first => continue,
            opened => opened,
        };
        // The file and its folder, or the folder that is left.
        let rights = if is_first || Some(place) == program.parent() { WRITE_HERE | TAKE_OVER | DELETE_WHAT_IS_IN_IT } else { TAKE_OVER | DELETE_WHAT_IS_IN_IT };
        is_first = false;
        if !opened.is_ok_and(|opened| is_closed_to_people(&opened, rights)) {
            return true;
        }
    }
    is_first
}

/// When the process began. Windows gives the number of an ended process to a new one.
pub fn began(pid: u32) -> Option<u64> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let (mut began, mut other) = (FILETIME::default(), [FILETIME::default(); 3]);
    let [ended, kernel, user] = &mut other;
    let read = unsafe { GetProcessTimes(process, &mut began, ended, kernel, user) };
    let _ = unsafe { CloseHandle(process) };
    read.ok().map(|()| (began.dwHighDateTime as u64) << 32 | began.dwLowDateTime as u64)
}

/// Windows' own name of the program file as it was when the program started. It stays when the file is renamed.
pub fn started_from(pid: u32) -> Option<String> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut name = vec![0u16; 32 * 1024];
    let length = unsafe { K32GetProcessImageFileNameW(process, &mut name) } as usize;
    let _ = unsafe { CloseHandle(process) };
    (length > 0).then(|| String::from_utf16_lossy(&name[..length]))
}

/// Whether what runs is this very file. `file` must be open with the right to run it.
pub fn runs_from(pid: u32, file: &File) -> bool {
    what_runs(pid, file) == Runs::This
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    This,
    Another,
    /// Windows still answers about it while someone holds a handle to it, but no file is its own any more. It opens no
    /// connection.
    Ended,
    /// As for Windows' own protected processes.
    NotTold,
}

/// One that is just ending has lost its file already, but does not count as ended yet.
const ENDS_WITHIN_MS: u32 = 200;

/// `file` must be open with the right to run it.
pub fn what_runs(pid: u32, file: &File) -> Runs {
    let Ok(process) = (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE, false, pid) }) else { return Runs::NotTold };
    let mut file = HANDLE(file.as_raw_handle());
    let same = unsafe { NtQueryInformationProcess(process, ProcessImageFileMapping, std::ptr::from_mut(&mut file).cast(), size_of::<HANDLE>() as u32, std::ptr::null_mut()) };
    // Asked after the file, on the same handle: what has ended by now does not come back.
    let answer = if same.is_ok() {
        Runs::This
    } else if unsafe { WaitForSingleObject(process, ENDS_WITHIN_MS) } == WAIT_OBJECT_0 {
        Runs::Ended
    } else {
        Runs::Another
    };
    let _ = unsafe { CloseHandle(process) };
    answer
}

/// Also when there is no such process.
pub fn has_ended(pid: u32) -> bool {
    let Ok(process) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }) else { return started_from(pid).is_none() };
    let ended = unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0;
    let _ = unsafe { CloseHandle(process) };
    ended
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

/// The part of a program file that says its version and names, straight from the open file: Windows' own function for it
/// takes a path, and changes some names even in an exact one.
fn version_part(file: &File) -> Option<Vec<u8>> {
    const VERSION: u32 = 16;
    const LARGEST: u32 = 1024 * 1024;
    let read = |at: u64, size: usize| {
        let mut data = vec![0; size];
        let mut file = file;
        file.seek(std::io::SeekFrom::Start(at)).and_then(|_| file.read_exact(&mut data)).ok().map(|()| data)
    };
    let word = |data: &[u8], at: usize| data.get(at..at + 2).map(|two| u16::from_le_bytes([two[0], two[1]]) as usize);
    let long = |data: &[u8], at: usize| Some(word(data, at)? as u32 | (word(data, at + 2)? as u32) << 16);

    let start = read(0, 64).filter(|start| start.starts_with(b"MZ"))?;
    let header_at = long(&start, 60)? as u64;
    let header = read(header_at, 24).filter(|header| header.starts_with(b"PE\0\0"))?;
    let (sections, optional_size) = (word(&header, 6)?, word(&header, 20)?);
    let optional = read(header_at + 24, optional_size)?;
    // The list of parts begins later in a 64-bit program. The third part are the resources.
    let resources = long(&optional, if word(&optional, 0)? == 0x20b { 128 } else { 112 })?;
    let table = read(header_at + 24 + optional_size as u64, sections * 40)?;
    let place = |address: u32| {
        table.as_chunks::<40>().0.iter().find_map(|section| {
            let (begins, size, at) = (long(section, 12)?, long(section, 16)?, long(section, 20)?);
            let inside = address.checked_sub(begins).filter(|inside| *inside < size)?;
            Some(at as u64 + inside as u64)
        })
    };
    let tree = place(resources)?;
    // Three levels: kind, name, language.
    let mut folder = 0u32;
    for wanted in [Some(VERSION), None, None] {
        let counts = read(tree + folder as u64, 16)?;
        let entries = read(tree + folder as u64 + 16, (word(&counts, 12)? + word(&counts, 14)?) * 8)?;
        let entry = entries.as_chunks::<8>().0.iter().find(|entry| wanted.is_none_or(|wanted| long(*entry, 0) == Some(wanted)))?;
        folder = long(entry, 4)? & 0x7fff_ffff;
    }
    let entry = read(tree + folder as u64, 8)?;
    let size = long(&entry, 4).filter(|size| *size <= LARGEST)?;
    read(place(long(&entry, 0)?)?, size as usize)
}

/// The file name the maker gave the program, in lower case.
pub fn original_name(file: &File) -> Option<String> {
    let data = version_part(file)?;
    let units: Vec<u16> = data.as_chunks().0.iter().map(|two| u16::from_le_bytes(*two)).collect();
    let key: Vec<u16> = "OriginalFilename\0".encode_utf16().collect();
    let key_at = units.windows(key.len()).position(|part| part == key)?;
    // Before the key stand the length of the whole, the length of the text, and its kind.
    if key_at < 3 || units[key_at - 2] == 0 {
        return None;
    }
    let at = key_at + key.len();
    // Filled up with zeros to a multiple of 4 bytes.
    let name: Vec<u16> = units[at..].iter().copied().skip(at % 2).take_while(|unit| *unit != 0).collect();
    let name = String::from_utf16_lossy(&name).trim().to_lowercase();
    let name = name.strip_suffix(".mui").unwrap_or(&name);
    (!name.is_empty()).then(|| name.to_string())
}

/// Texts inside programs that get around the filter. These carry no signature and no original name. For Tor and its
/// connection helpers it is a setting they all read, for OpenVPN a message in its log, for the others a source folder,
/// which Go keeps in the program. Tailscale contains parts of WireGuard, but not this one.
/// Written backwards, or this program and its installer would match too.
const MARKS_REVERSED: [(&str, &[u8]); 9] = [
    ("Tor", b"REV_TROPSNART_DEGANAM_TP_ROT"),
    ("v2ray", b"/eroc-yar2v/ylf2v/moc.buhtig"),
    ("v2ray", b"/eroc/moc.yar2v"),
    ("Xray", b"/eroc-yarx/sltx/moc.buhtig"),
    ("sing-box", b"/xob-gnis/tenregas/moc.buhtig"),
    ("Clash", b"/hsalc/orcamaerD/moc.buhtig"),
    ("Clash", b"/omohim/xebucatem/moc.buhtig"),
    ("OpenVPN", b"txetnoc SLT/LSS gnisu-eR"),
    ("WireGuard", b"reganam/swodniw/draugeriw/moc.4c2xz.gnalog"),
];

/// Which program that gets around the filter this is, from what is inside the file. Looks only for those that are
/// `blocked`: one program can contain another.
pub fn way_around(mut file: &File, blocked: impl Fn(&str) -> bool) -> std::io::Result<Option<&'static str>> {
    file.rewind()?;
    let marks: Vec<_> = MARKS_REVERSED.iter().filter(|(name, _)| blocked(name)).collect();
    let keep = marks.iter().map(|(_, mark)| mark.len()).max().unwrap_or(1) - 1;
    // Files can be hundreds of MB, so most places are ruled out by one look.
    let mut can_start = [false; 256];
    marks.iter().filter_map(|(_, mark)| mark.last()).for_each(|first| can_start[*first as usize] = true);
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
            if let Some((name, _)) = marks.iter().find(|(_, mark)| is_here(mark)) {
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
    use windows::core::HSTRING;

    #[test]
    fn finds_programs_that_get_around_the_filter_by_their_contents() {
        let way_around = |path: &Path| way_around(&File::open(path).unwrap(), |_| true);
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
    fn an_allowed_vpn_inside_a_blocked_program_does_not_hide_it() {
        let file = std::env::temp_dir().join(format!("marks-{}.bin", std::process::id()));
        let mark = |name| MARKS_REVERSED.iter().find(|(other, _)| *other == name).unwrap().1.iter().rev().copied();
        std::fs::write(&file, mark("WireGuard").chain(mark("sing-box")).collect::<Vec<u8>>()).unwrap();
        let opened = File::open(&file).unwrap();
        let found = [way_around(&opened, |_| true).unwrap(), way_around(&opened, |name| name != "WireGuard").unwrap()];
        drop(opened);
        std::fs::remove_file(&file).unwrap();
        assert_eq!(found, [Some("WireGuard"), Some("sing-box")]);
    }

    #[test]
    fn a_renamed_program_keeps_its_identity() {
        let copy = std::env::temp_dir().join(format!("renamed-{}.exe", std::process::id()));
        std::fs::copy(r"C:\Windows\System32\curl.exe", &copy).unwrap();
        assert_eq!(original_name(&File::open(&copy).unwrap()).as_deref(), Some("curl.exe"));
        std::fs::remove_file(&copy).unwrap();
        assert_eq!(original_name(&File::open(r"C:\Windows\win.ini").unwrap()), None);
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
        assert!(is_from_administrator(&File::open(r"C:\Windows\explorer.exe").unwrap()));
        let system = |name: &str| super::super::monitor::first_pid(name).is_some_and(is_opened_by_a_person);
        assert!(!system("services.exe") && !system("winlogon.exe") && !is_opened_by_a_person(0));
    }

    /// Replaces the rights of a file or folder. Administrators and SYSTEM keep theirs.
    fn set_rights(path: &Path, rights: &str) {
        let run = |what: &[&str]| std::process::Command::new(r"C:\Windows\System32\icacls.exe").arg(path).args(what).output().unwrap().status.success();
        assert!(run(&["/reset", "/q"]), "{rights}");
        assert!(run(&["/inheritance:r", "/grant", "*S-1-5-18:(F)", "/grant", "*S-1-5-32-544:(F)", "/grant", rights, "/q"]), "{rights}");
    }

    /// The parts of the check that need no administrator: who may do what, with real rights in a temporary folder.
    #[test]
    fn a_right_that_a_person_has_is_found() {
        let folder = std::env::temp_dir().join(format!("rights-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("program.exe");
        std::fs::write(&file, "x").unwrap();
        // A file made here belongs to whoever runs the test, so only the list of rights is compared.
        let free = |path: &Path, rights: u32| unsafe {
            let (name, mut list, mut descriptor) = (HSTRING::from(path), std::ptr::null_mut::<ACL>(), PSECURITY_DESCRIPTOR::default());
            windows::Win32::Security::Authorization::GetNamedSecurityInfoW(&name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(&mut list), None, &mut descriptor).ok().unwrap();
            let free = nobody_has(list, rights);
            let _ = LocalFree(HLOCAL(descriptor.0));
            free
        };
        let everything = WRITE_HERE | TAKE_OVER | DELETE_WHAT_IS_IN_IT;
        // Everyone, users, signed-in users, and one account.
        for who in ["*S-1-1-0", "*S-1-5-32-545", "*S-1-5-11", "*S-1-5-4"] {
            for (right, harmless) in [("(RX)", true), ("(R)", true), ("(WD)", false), ("(AD)", false), ("(D)", false), ("(WDAC)", false), ("(WO)", false), ("(M)", false), ("(F)", false)] {
                for path in [&file, &folder] {
                    set_rights(path, &format!("{who}:{right}"));
                    assert_eq!(free(path, everything), harmless, "{who} {right} {}", path.display());
                }
            }
            set_rights(&folder, &format!("{who}:(DC)"));
            assert!(!free(&folder, everything), "{who} can delete what is in it");
            set_rights(&folder, &format!("{who}:(OI)(CI)(IO)(F)"));
            assert!(free(&folder, everything), "counts only for what is in it");
            // As in the root of the drive: making folders there replaces no program.
            set_rights(&folder, &format!("{who}:(AD)"));
            assert!(free(&folder, TAKE_OVER | DELETE_WHAT_IS_IN_IT));
        }
        set_rights(&folder, "*S-1-1-0:(OI)(CI)(F)");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn only_what_an_administrator_put_there_counts() {
        let open = |path: &str| Image::open(format!(r"\\?\{path}").into()).unwrap();
        let is_closed = |path: &Path, rights| is_closed_to_people(&open_folder(path).unwrap(), rights);
        for path in [r"C:\Windows\explorer.exe", r"C:\Windows\System32\curl.exe", r"C:\Program Files\Windows Defender\MpCmdRun.exe"] {
            assert!(!Path::new(path).exists() || only_administrators_can_change(&open(path)), "{path}");
        }
        let copy = std::env::temp_dir().join(format!("mine-{}.exe", std::process::id()));
        std::fs::copy(r"C:\Windows\System32\curl.exe", &copy).unwrap();
        // Closed itself, but in a folder that is not. Only an administrator can give a file away, as on a build server.
        set_rights(&copy, "*S-1-1-0:(RX)");
        let given = std::process::Command::new(r"C:\Windows\System32\icacls.exe").arg(&copy).args(["/setowner", "*S-1-5-32-544"]).output().unwrap();
        assert_eq!(is_closed(&copy, WRITE_HERE | TAKE_OVER), given.status.success());
        let mine = only_administrators_can_change(&open(copy.to_str().unwrap()));
        set_rights(&copy, "*S-1-1-0:(F)");
        std::fs::remove_file(&copy).unwrap();
        assert!(!mine);
        // People may put files here, so nothing beside them can be trusted.
        assert!(!is_closed(Path::new(r"C:\Windows\Temp"), WRITE_HERE));
        assert!(is_closed(Path::new(r"C:\"), TAKE_OVER | DELETE_WHAT_IS_IN_IT), "everything on the drive would be refused");
        // A link: Windows would tell the rights of the place it leads to.
        let link = std::env::temp_dir().join(format!("link-{}", std::process::id()));
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(r"C:\Windows\System32").output().unwrap();
        assert!(made.status.success());
        let through = is_closed(&link, 0);
        std::fs::remove_dir(&link).unwrap();
        assert!(!through);
    }

    /// Windows leaves out the dot when it looks for `folder.\program.exe` in the ordinary way, and finds the other file.
    #[test]
    fn a_folder_with_a_dot_at_its_end_is_not_taken_for_the_one_without() {
        let folder = format!(r"\\?\{}", std::env::temp_dir().join(format!("dot-{}", std::process::id())).display());
        let (plain, dotted) = (format!(r"{folder}\program.exe"), format!(r"{folder}.\program.exe"));
        for (path, program) in [(&plain, "whoami.exe"), (&dotted, "ping.exe")] {
            std::fs::create_dir_all(Path::new(path).parent().unwrap()).unwrap();
            std::fs::copy(format!(r"C:\Windows\System32\{program}"), path).unwrap();
        }
        let mut child = std::process::Command::new(&dotted).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        let image = Image::of(child.id());
        let found = image.as_ref().map(|image| (original_name(&image.file), image.is_held, runs_from(child.id(), &File::open(&plain).unwrap())));
        // An update renames the file of a running program. It is still found.
        drop(image);
        let aside = format!(r"{folder}.\aside.exe");
        std::fs::rename(&dotted, &aside).unwrap();
        std::fs::copy(r"C:\Windows\System32\whoami.exe", &dotted).unwrap();
        let renamed = Image::of(child.id()).and_then(|image| original_name(&image.file));
        let _ = child.kill();
        let _ = child.wait();
        let gone = Image::of(child.id()).is_none();
        let _ = std::fs::remove_dir_all(&folder);
        let _ = std::fs::remove_dir_all(format!("{folder}."));
        assert_eq!(found, Some((Some("ping.exe".into()), true, false)));
        assert_eq!((renamed.as_deref(), gone), (Some("ping.exe"), true));
    }

    #[test]
    fn a_program_that_was_put_in_the_place_of_a_running_one_is_not_taken_for_it() {
        let place = std::env::temp_dir().join(format!("place-{}.exe", std::process::id()));
        let (aside, open) = (place.with_extension("old"), |path: &Path| {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::File::options().access_mode(0x8000_0000 | 0x2000_0000).open(path).unwrap()
        });
        std::fs::copy(r"C:\Windows\System32\ping.exe", &place).unwrap();
        let mut child = std::process::Command::new(&place).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        let before = (started_from(child.id()).unwrap(), runs_from(child.id(), &open(&place)));
        std::fs::rename(&place, &aside).unwrap();
        std::fs::copy(r"C:\Windows\System32\ping.exe", &place).unwrap();
        let after = (started_from(child.id()).unwrap(), runs_from(child.id(), &open(&place)), runs_from(child.id(), &open(&aside)));
        let _ = child.kill();
        let _ = child.wait();
        for file in [&place, &aside] {
            // A virus scanner can hold a copy for a moment.
            let _ = std::fs::remove_file(file);
        }
        assert!(before.1 && before.0.starts_with(r"\Device\HarddiskVolume") && before.0.ends_with(".exe"), "{before:?}");
        assert_eq!(after, (before.0, false, true), "the name stays, and tells nothing about the file there now");
    }

    #[test]
    fn reads_who_signed_a_program() {
        // Present on every Windows 10 and 11 PC, and signed inside the file.
        let signed = [r"C:\Windows\explorer.exe", r"C:\Windows\System32\ntoskrnl.exe", r"C:\Windows\System32\MRT.exe"];
        let found: Vec<_> = signed.iter().filter_map(|p| signer(Path::new(p))).collect();
        assert!(found.iter().any(|name| name.contains("Microsoft")), "{found:?}");
    }
}
