//! The folder that holds the settings, the device token and the certificate key. Any user can make it
//! before setup does, so setup closes it to them and, for a new install, trusts nothing in it.

use std::fs::Metadata;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::Path;

use windows::core::HSTRING;
use content_filter_watchdog::files;
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, IsWellKnownSid, LookupPrivilegeValueW, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SE_BACKUP_NAME, SE_PRIVILEGE_ENABLED,
    SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows::Win32::Storage::FileSystem::CreateDirectoryW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::{activation, hidden_command, DATA_DIR};

const ADMINISTRATORS: &str = "*S-1-5-32-544";
const REPARSE_POINT: u32 = 0x400;
/// Owned by the administrators, and open to them and SYSTEM only.
const CLOSED: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

fn is_link(about: &Metadata) -> bool {
    about.file_attributes() & REPARSE_POINT != 0
}

/// A file or folder that only SYSTEM or an administrator can have made. Another user's file could hold a
/// token that this user knows.
pub fn is_trusted(file: &Path) -> bool {
    if !std::fs::symlink_metadata(file).is_ok_and(|about| !is_link(&about)) {
        return false;
    }
    let (mut owner, mut descriptor) = (PSID::default(), PSECURITY_DESCRIPTOR::default());
    unsafe {
        let name = HSTRING::from(file);
        let read = GetNamedSecurityInfoW(
            &name, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, &mut descriptor,
        );
        let trusted = read.is_ok()
            && [WinBuiltinAdministratorsSid, WinLocalSystemSid].iter().any(|kind| IsWellKnownSid(owner, *kind).as_bool());
        let _ = LocalFree(HLOCAL(descriptor.0));
        trusted
    }
}

/// `/L`: a link put in at the last moment is changed itself, not what it leads to.
fn icacls(path: &Path, args: &[&str]) -> bool {
    hidden_command("icacls").arg(path).args(args).arg("/L").output().is_ok_and(|o| o.status.success())
}

/// What an administrator makes can belong to that person alone, whose other programs are not to be trusted.
pub fn give_to_administrators(path: &Path) -> bool {
    icacls(path, &["/setowner", ADMINISTRATORS])
}

/// Lets this program open, move and delete what its maker has closed to administrators, without changing
/// any rights on the way.
fn open_everything() {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token).is_err() {
            return;
        }
        for name in [SE_BACKUP_NAME, SE_RESTORE_NAME] {
            let mut wanted = TOKEN_PRIVILEGES { PrivilegeCount: 1, ..Default::default() };
            wanted.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if LookupPrivilegeValueW(None, name, &mut wanted.Privileges[0].Luid).is_ok() {
                let _ = AdjustTokenPrivileges(token, false, Some(&wanted), 0, None, None);
            }
        }
        let _ = CloseHandle(token);
    }
}

/// Makes a folder that has these rights from the first moment. Fails if there is something already.
fn create(folder: &Path, rights: &str) -> io::Result<()> {
    unsafe {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(rights), SDDL_REVISION_1, &mut descriptor, None)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        let made = CreateDirectoryW(&HSTRING::from(folder), Some(&attributes));
        let _ = LocalFree(HLOCAL(descriptor.0));
        Ok(made?)
    }
}

/// Puts a new, closed folder in place of whatever is there. The old one may have been made by any user, who
/// can still hold it open and turn parts of it into links. So nothing in it is looked through by name: it is
/// moved aside as a whole and deleted by the standard library, which follows no links.
fn replace(folder: &Path, rights: &str, trusted: impl Fn(&Path) -> bool) -> Result<(), String> {
    let failed = |e: io::Error| format!("{} could not be replaced: {e}\nRestart the PC and try again.", folder.display());
    let kept = folder.join(activation::FILE);
    // The token in it may already be the one of this PC, so a failed read must not lose it.
    let kept = if trusted(folder) && trusted(&kept) { Some(std::fs::read(&kept).map_err(failed)?) } else { None };

    let number = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let (new, old) = (folder.with_extension(format!("new-{number:x}")), folder.with_extension(format!("old-{number:x}")));
    create(&new, rights).map_err(failed)?;
    let placed = (|| {
        if let Some(data) = kept {
            let file = new.join(activation::FILE);
            files::save(&file, &data)?;
            give_to_administrators(&file);
        }
        match std::fs::rename(folder, &old) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        // Fails if another user has made the folder again in this moment.
        std::fs::rename(&new, folder)
    })();
    // What cannot be deleted stays under its new name, where nothing reads it.
    let _ = std::fs::remove_dir_all(&old).or_else(|_| std::fs::remove_dir(&old)).or_else(|_| std::fs::remove_file(&old));
    placed.map_err(|e| {
        let _ = std::fs::remove_dir_all(&new);
        failed(e)
    })
}

/// Only SYSTEM and administrators may open the folder from here on. `new` is an install on a PC without
/// the filter: whatever is there was put there by someone else or is left from an earlier install. Only the
/// activation that an earlier start of setup saved is kept.
pub fn protect(new: bool) -> Result<(), String> {
    let folder = Path::new(DATA_DIR);
    if new {
        open_everything();
        return replace(folder, CLOSED, is_trusted);
    }
    let linked = || std::fs::symlink_metadata(folder).is_ok_and(|about| is_link(&about));
    let system_and_administrators = ["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];
    if linked() || !give_to_administrators(folder) || !icacls(folder, &system_and_administrators) || linked() {
        return Err(format!("Failed to protect {DATA_DIR}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_install_keeps_nothing_that_was_put_there_and_follows_no_links() {
        let root = std::env::temp_dir().join(format!("filter-data-{}", std::process::id()));
        let (data, outside) = (root.join("data"), root.join("outside"));
        let rights = if crate::is_elevated() { CLOSED } else { "D:P(A;OICI;FA;;;WD)" };
        open_everything();
        let link = |at: &Path| {
            let made = hidden_command("cmd").args(["/C", "mklink", "/J"]).args([at, &outside]).output().unwrap();
            assert!(made.status.success() && is_link(&std::fs::symlink_metadata(at).unwrap()));
        };
        let names = |folder: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            names.sort();
            names
        };
        std::fs::create_dir_all(data.join(r"blocklists\deep")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("theirs.txt"), "x").unwrap();
        for name in ["lists.json", "config.dat", "activation.json", r"blocklists\deep\adult.txt"] {
            std::fs::write(data.join(name), "planted").unwrap();
        }
        let mut read_only = std::fs::metadata(data.join("config.dat")).unwrap().permissions();
        read_only.set_readonly(true);
        std::fs::set_permissions(data.join("config.dat"), read_only).unwrap();
        link(&data.join("update"));
        link(&data.join(r"blocklists\link"));

        replace(&data, rights, |_| true).unwrap();
        assert_eq!(names(&data), ["activation.json"]);
        assert_eq!(std::fs::read_to_string(data.join("activation.json")).unwrap(), "planted");
        // A folder that another user made is not trusted, whoever owns the file in it.
        replace(&data, rights, |path| path != data).unwrap();
        assert!(names(&data).is_empty());

        // The folder itself is a link, or is not there.
        std::fs::remove_dir(&data).unwrap();
        link(&data);
        replace(&data, rights, |_| false).unwrap();
        assert!(names(&data).is_empty() && !is_link(&std::fs::symlink_metadata(&data).unwrap()));
        std::fs::remove_dir(&data).unwrap();
        replace(&data, rights, |_| false).unwrap();

        // Closed to administrators too.
        if crate::is_elevated() {
            assert!(is_trusted(&data));
            assert!(icacls(&data, &["/deny", "*S-1-5-32-544:(OI)(CI)F"]));
            replace(&data, rights, |_| false).unwrap();
            assert!(names(&data).is_empty());
        }
        assert_eq!(names(&outside), ["theirs.txt"]);
        assert_eq!(names(&root), ["data", "outside"], "nothing is left beside the folder");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_files_of_windows_or_administrators_are_trusted() {
        assert!(!is_trusted(Path::new(r"C:\Windows\System32\config\systemprofile\none")));
        let system = [r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\desktop.ini", r"C:\Windows\win.ini", r"C:\Windows\WindowsUpdate.log"];
        assert!(system.iter().any(|file| is_trusted(Path::new(file))));
        let mine = std::env::temp_dir().join(format!("filter-owner-{}", std::process::id()));
        std::fs::write(&mine, "x").unwrap();
        if crate::is_elevated() {
            assert!(icacls(&mine, &["/setowner", &std::env::var("USERNAME").unwrap()]));
            assert!(!is_trusted(&mine));
            assert!(give_to_administrators(&mine) && is_trusted(&mine));
        } else {
            assert!(!is_trusted(&mine));
        }
        std::fs::remove_file(&mine).unwrap();
    }
}
