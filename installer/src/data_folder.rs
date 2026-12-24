//! The folder that holds the settings, the device token and the certificate key. Any user can make it
//! before setup does, so setup closes it to them and, for a new install, trusts nothing in it.

use std::fs::Metadata;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::Path;

use windows::core::HSTRING;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows::Win32::Security::{
    IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};

use crate::{activation, hidden_command, DATA_DIR};

const ADMINISTRATORS: &str = "*S-1-5-32-544";
const REPARSE_POINT: u32 = 0x400;
const DIRECTORY: u32 = 0x10;

fn is_link(about: &Metadata) -> bool {
    about.file_attributes() & REPARSE_POINT != 0
}

/// A file that only SYSTEM or an administrator can have made. Another user's file could hold a token
/// that this user knows.
pub fn is_trusted(file: &Path) -> bool {
    if !std::fs::symlink_metadata(file).is_ok_and(|about| !is_link(&about) && about.is_file()) {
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

/// `/L` everywhere: a link put in at the last moment is changed itself, not what it leads to.
fn icacls(path: &Path, args: &[&str]) -> bool {
    hidden_command("icacls").arg(path).args(args).arg("/L").output().is_ok_and(|o| o.status.success())
}

/// What an administrator makes can belong to that person alone, whose other programs are not to be trusted.
pub fn give_to_administrators(path: &Path) -> bool {
    icacls(path, &["/setowner", ADMINISTRATORS])
}

/// Takes one folder or file away from whoever owns it.
fn take(path: &Path) -> bool {
    give_to_administrators(path) && icacls(path, &["/reset"])
}

/// Deletes a link itself and never what it leads to.
fn remove(path: &Path, take: &impl Fn(&Path) -> bool) -> io::Result<()> {
    let about = std::fs::symlink_metadata(path)?;
    let is_folder = about.file_attributes() & DIRECTORY != 0;
    let delete = || if is_folder { std::fs::remove_dir(path) } else { std::fs::remove_file(path) };
    if delete().is_ok() {
        return Ok(());
    }
    if is_link(&about) {
        return delete();
    }
    take(path);
    if is_folder {
        for entry in std::fs::read_dir(path)? {
            remove(&entry?.path(), take)?;
        }
    } else {
        let mut rights = about.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        rights.set_readonly(false);
        std::fs::set_permissions(path, rights)?;
    }
    delete()
}

/// Leaves only the activation that an earlier start of setup saved.
fn clear(folder: &Path, trusted: impl Fn(&Path) -> bool, take: impl Fn(&Path) -> bool) -> Result<(), String> {
    let failed = |path: &Path, e: io::Error| format!("{} could not be removed: {e}\nRemove it and try again.", path.display());
    for entry in std::fs::read_dir(folder).map_err(|e| failed(folder, e))? {
        let path = entry.map_err(|e| failed(folder, e))?.path();
        if path == folder.join(activation::FILE) && trusted(&path) {
            continue;
        }
        remove(&path, &take).map_err(|e| failed(&path, e))?;
    }
    Ok(())
}

/// Only SYSTEM and administrators may open the folder from here on. `new` is an install on a PC without
/// the filter: whatever is there was put there by someone else or is left from an earlier install.
pub fn protect(new: bool) -> Result<(), String> {
    let folder = Path::new(DATA_DIR);
    let failed = || format!("Failed to protect {DATA_DIR}");
    let linked = || std::fs::symlink_metadata(folder).is_ok_and(|about| is_link(&about));
    if new && linked() {
        std::fs::remove_dir(folder).or_else(|_| std::fs::remove_file(folder)).map_err(|_| failed())?;
    }
    std::fs::create_dir_all(folder).map_err(|e| format!("Failed to create {DATA_DIR}:\n{e}"))?;
    let system_and_administrators = ["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];
    // Locked first, so nothing can change while its contents are checked and removed.
    if linked() || !take(folder) || !icacls(folder, &system_and_administrators) || linked() {
        return Err(failed());
    }
    if new { clear(folder, is_trusted, take) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_install_keeps_nothing_that_was_put_there_and_follows_no_links() {
        let root = std::env::temp_dir().join(format!("filter-data-{}", std::process::id()));
        let (data, outside) = (root.join("data"), root.join("outside"));
        std::fs::create_dir_all(data.join(r"blocklists\deep")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("theirs.txt"), "x").unwrap();
        for name in ["lists.json", "config.dat", "config.enc", "activation.json", r"blocklists\deep\adult.txt"] {
            std::fs::write(data.join(name), "planted").unwrap();
        }
        let mut rights = std::fs::metadata(data.join("config.dat")).unwrap().permissions();
        rights.set_readonly(true);
        std::fs::set_permissions(data.join("config.dat"), rights).unwrap();
        // Links to a folder, made without administrator rights.
        for link in [data.join("update"), data.join(r"blocklists\link")] {
            let made = hidden_command("cmd").args(["/C", "mklink", "/J"]).args([&link, &outside]).output().unwrap();
            assert!(made.status.success() && is_link(&std::fs::symlink_metadata(&link).unwrap()));
        }
        let left = || std::fs::read_dir(&data).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect::<Vec<_>>();

        clear(&data, |_| true, |_| true).unwrap();
        assert_eq!(left(), ["activation.json"]);
        clear(&data, |_| false, |_| true).unwrap();
        assert!(left().is_empty());
        assert!(outside.join("theirs.txt").exists());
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
        assert!(!is_trusted(&std::env::temp_dir()), "a folder is not a file");
    }
}
