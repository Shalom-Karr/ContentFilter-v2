//! Tells the guards about registry changes as they happen. They also look by themselves now and then,
//! in case a message is missed.

use std::time::Duration;

use tokio::sync::Notify;
use tracing::warn;
use windows::core::{Error, HSTRING};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Registry::*;

/// Several values usually change together, and a program that keeps changing one back must not keep us busy.
pub const SETTLE: Duration = Duration::from_secs(1);
/// How often to look without a message.
pub const LOOK_ANYWAY: Duration = Duration::from_secs(15);

struct Watched(HKEY);

impl Watched {
    fn open(hive: HKEY, subkey: &str) -> Result<Self, Error> {
        let mut key = HKEY::default();
        unsafe { RegOpenKeyExW(hive, &HSTRING::from(subkey), 0, KEY_NOTIFY, &mut key).ok()? };
        Ok(Self(key))
    }

    /// Returns after the next change to the key or anything below it.
    fn wait(&self) -> Result<(), Error> {
        let what = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
        unsafe { RegNotifyChangeKeyValue(self.0, true, what, HANDLE::default(), false).ok() }
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

/// Follows a key under HKLM for as long as the program runs. Windows can only report this to a waiting thread.
pub fn follow(subkey: &'static str, changed: &'static Notify) {
    std::thread::spawn(move || loop {
        let follow = || -> Result<(), Error> {
            let key = Watched::open(HKEY_LOCAL_MACHINE, subkey)?;
            loop {
                key.wait()?;
                changed.notify_one();
            }
        };
        if let Err(e) = follow() {
            warn!("Changes to {subkey} are only noticed every {LOOK_ANYWAY:?}: {e}");
        }
        std::thread::sleep(Duration::from_secs(60));
    });
}

#[cfg(test)]
mod tests {
    use super::super::guard::{create_and_write_dword, tests::PrivateHive};
    use super::*;

    #[test]
    fn a_change_deep_below_the_key_is_noticed() {
        let hive = PrivateHive::new("changes");
        create_and_write_dword(hive.key, r"Policies\Maker\Browser", "Mode", 1).unwrap();
        let watched = Watched::open(hive.key, "Policies").unwrap();
        let (sender, noticed) = std::sync::mpsc::channel();
        let quiet = Duration::from_millis(300);
        std::thread::scope(|scope| {
            let watched = watched.0 .0 as usize;
            scope.spawn(move || {
                let key = std::mem::ManuallyDrop::new(Watched(HKEY(watched as _)));
                for _ in 0..2 {
                    key.wait().unwrap();
                    sender.send(()).unwrap();
                }
            });
            assert!(noticed.recv_timeout(quiet).is_err(), "nothing changed yet");
            create_and_write_dword(hive.key, r"Policies\Maker\Browser", "Mode", 1).unwrap();
            assert!(noticed.recv_timeout(quiet).is_err(), "the same value again is no change");
            create_and_write_dword(hive.key, r"Policies\Maker\Browser", "Mode", 2).unwrap();
            assert!(noticed.recv_timeout(Duration::from_secs(5)).is_ok());
            create_and_write_dword(hive.key, r"Policies\Other\Browser", "Mode", 2).unwrap();
            assert!(noticed.recv_timeout(Duration::from_secs(5)).is_ok());
        });
    }
}
