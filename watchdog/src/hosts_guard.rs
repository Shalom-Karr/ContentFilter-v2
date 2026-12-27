use std::path::PathBuf;
use std::{fs, io};

const HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";

/// The hosts file as it was when the service started. Only an administrator can change it, and there is no copy to
/// tell whether it was changed before.
pub struct HostsGuard {
    path: PathBuf,
    /// None until it could be read. Taking it for empty would delete what the owner of the PC wrote there.
    content: Option<Vec<u8>>,
}

impl HostsGuard {
    pub fn start() -> Self {
        Self::of(HOSTS_PATH.into())
    }

    fn of(path: PathBuf) -> Self {
        let mut guard = Self { path, content: None };
        guard.content = guard.read().ok();
        guard
    }

    /// Windows works without the file, so none is the same as an empty one.
    fn read(&self) -> io::Result<Vec<u8>> {
        fs::read(&self.path).or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(Vec::new()) } else { Err(e) })
    }

    /// Puts the file back if it was changed, and returns what was there instead.
    pub fn enforce(&mut self) -> io::Result<Option<Vec<u8>>> {
        let now = self.read()?;
        match &self.content {
            Some(content) if *content != now => {
                fs::write(&self.path, content)?;
                Ok(Some(now))
            }
            Some(_) => Ok(None),
            None => {
                self.content = Some(now);
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn puts_back_a_changed_or_deleted_file() {
        let path = std::env::temp_dir().join(format!("filter-hosts-{}", std::process::id()));
        fs::write(&path, "10.0.0.9 nas").unwrap();
        let mut guard = HostsGuard::of(path.clone());
        assert_eq!(guard.enforce().unwrap(), None);
        fs::write(&path, "changed").unwrap();
        assert_eq!(guard.enforce().unwrap(), Some(b"changed".to_vec()));
        fs::remove_file(&path).unwrap();
        assert_eq!(guard.enforce().unwrap(), Some(Vec::new()));
        assert_eq!(fs::read(&path).unwrap(), b"10.0.0.9 nas");
        fs::remove_file(&path).unwrap();
        let mut none = HostsGuard::of(path.clone());
        assert!(none.enforce().unwrap().is_none() && !path.exists());
    }

    #[test]
    fn a_file_that_cannot_be_read_at_the_start_is_not_emptied() {
        let path = std::env::temp_dir().join(format!("filter-hosts-held-{}", std::process::id()));
        fs::write(&path, "10.0.0.9 nas").unwrap();
        // As a virus scanner or backup program can.
        let held = fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        let mut guard = HostsGuard::of(path.clone());
        assert!(guard.enforce().is_err());
        drop(held);
        assert_eq!(guard.enforce().unwrap(), None);
        assert_eq!(fs::read(&path).unwrap(), b"10.0.0.9 nas");
        fs::write(&path, "changed").unwrap();
        assert!(guard.enforce().unwrap().is_some(), "learned as soon as it could be read");
        assert_eq!(fs::read(&path).unwrap(), b"10.0.0.9 nas");
        fs::remove_file(&path).unwrap();
    }
}
