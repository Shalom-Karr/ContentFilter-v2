use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use content_filter_watchdog::files::{replace, save};
use tracing::{error, warn};

/// Something that keeps changing the file must not keep the filter from running.
const END_AT_MOST_EVERY: Duration = Duration::from_secs(10 * 60);

/// The agent program as it was when the watchdog started. That does not prove it was ours: a file
/// changed while the watchdog was not running is taken as the right one.
pub struct TrustedCopy {
    path: PathBuf,
    content: Option<Vec<u8>>,
    /// The process that was running when the file was last found unchanged.
    good_pid: u32,
    /// A process that may have been started from a changed file.
    suspect: u32,
    last_end: Option<Instant>,
}

impl TrustedCopy {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let content = fs::read(&path).inspect_err(|e| warn!("Cannot read {} yet: {e}", path.display())).ok();
        Self { path, content, good_pid: 0, suspect: 0, last_end: None }
    }

    /// Puts the file back if it was changed or removed. True if process `pid` must be ended because it
    /// may be running the changed file.
    pub fn check(&mut self, pid: u32) -> bool {
        let current = match fs::read(&self.path) {
            Ok(data) => Some(data),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => {
                error!("Cannot read {}: {e}", self.path.display());
                return false;
            }
        };
        let Some(content) = &self.content else {
            self.content = current;
            return false;
        };

        if current.as_ref() != Some(content) {
            let new = self.path.with_extension("restore");
            if let Err(e) = save(&new, content).and_then(|()| replace(&new, &self.path)) {
                error!("{} was changed and could not be put back: {e}", self.path.display());
                return false;
            }
            warn!("{} was changed and has been put back", self.path.display());
            if pid != self.good_pid {
                self.suspect = pid;
            }
        } else if pid != self.suspect {
            self.good_pid = pid;
        }

        let end = pid != 0 && pid == self.suspect && self.last_end.is_none_or(|t| t.elapsed() >= END_AT_MOST_EVERY);
        if end {
            self.last_end = Some(Instant::now());
        }
        end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn puts_the_program_back_and_ends_only_what_ran_from_the_changed_file() {
        let dir = std::env::temp_dir().join(format!("filter-integrity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.exe");
        fs::write(&path, "ours").unwrap();
        let mut copy = TrustedCopy::new(&path);
        let is_ours = || fs::read(&path).unwrap() == b"ours";
        assert!(!copy.check(7));

        fs::write(&path, "changed").unwrap();
        assert!(!copy.check(7) && is_ours(), "process 7 was started from the right file");
        fs::remove_file(&path).unwrap();
        assert!(!copy.check(0) && is_ours());

        fs::write(&path, "changed").unwrap();
        assert!(copy.check(8) && is_ours());
        // The next one was also started from a changed file, but the filter must get to run.
        fs::write(&path, "changed").unwrap();
        assert!(!copy.check(9) && is_ours());
        assert!(!copy.check(9));
        copy.last_end = None;
        assert!(copy.check(9), "still running the changed file");
        copy.last_end = None;
        assert!(!copy.check(10));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_was_missing_at_the_start_is_learned_later() {
        let path = std::env::temp_dir().join(format!("filter-integrity-late-{}.exe", std::process::id()));
        let mut copy = TrustedCopy::new(&path);
        assert!(!copy.check(0) && !path.exists());
        fs::write(&path, "ours").unwrap();
        assert!(!copy.check(7));
        fs::write(&path, "changed").unwrap();
        copy.check(7);
        assert_eq!(fs::read(&path).unwrap(), b"ours");
        fs::remove_file(&path).unwrap();
    }
}
