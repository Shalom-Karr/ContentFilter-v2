use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

/// In the locked data folder, so only setup can hold it.
const SETUP_LOCK: &str = r"C:\ProgramData\ContentFilter\setup.lock";
const ERROR_SHARING_VIOLATION: i32 = 32;

/// While setup keeps this open, the services do not start, end or repair each other.
pub fn hold_setup_lock() -> Option<File> {
    hold(Path::new(SETUP_LOCK)).ok()
}

pub fn setup_is_running() -> bool {
    is_held(Path::new(SETUP_LOCK))
}

fn hold(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create(true).truncate(true).share_mode(0).open(path)
}

/// A file left by a setup that crashed can be deleted, so it never counts as held.
fn is_held(path: &Path) -> bool {
    fs::remove_file(path).is_err_and(|e| e.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
}

/// Returns once the data is on the disk, not only in memory.
pub fn save(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(data)?;
    file.sync_all()
}

/// Puts `new` in place of `target`, a program which may be running. There is a complete file under
/// that name at all times, except for a moment when a running program is moved aside to `.old`.
pub fn replace(new: &Path, target: &Path) -> io::Result<()> {
    if fs::rename(new, target).is_ok() {
        return Ok(());
    }
    let mut old = target.as_os_str().to_owned();
    old.push(".old");
    let _ = fs::remove_file(&old);
    fs::rename(target, &old)?;
    fs::rename(new, target).inspect_err(|_| {
        let _ = fs::rename(&old, target);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_counts_as_running_only_while_it_holds_the_lock() {
        let path = std::env::temp_dir().join(format!("filter-setup-lock-{}", std::process::id()));
        assert!(!is_held(&path));
        let lock = hold(&path).unwrap();
        assert!(is_held(&path) && is_held(&path));
        drop(lock);
        assert!(!is_held(&path) && !path.exists());
    }
}
