//! Browser policies that other products on the PC may also use: our entry is added beside theirs, and
//! only ours is removed.

use serde_json::{Map, Value};
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ};

use crate::{hidden_command, reg_delete};

const SETTINGS: &str = "ExtensionSettings";

/// Text of a value under HKLM. Not through reg.exe, whose output loses letters outside its code page.
fn read(key: &str, name: &str) -> Option<String> {
    let (key, name) = (HSTRING::from(key.strip_prefix(r"HKLM\")?), HSTRING::from(name));
    let get = |data: Option<*mut std::ffi::c_void>, size: &mut u32| unsafe {
        let types = RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ;
        RegGetValueW(HKEY_LOCAL_MACHINE, PCWSTR(key.as_ptr()), PCWSTR(name.as_ptr()), types, None, data, Some(size))
    };
    let mut size = 0;
    get(None, &mut size).ok().ok()?;
    let mut text = vec![0u16; (size as usize).div_ceil(2)];
    get(Some(text.as_mut_ptr().cast()), &mut size).ok().ok()?;
    let text = String::from_utf16_lossy(&text[..size as usize / 2]);
    // A list of lines has a zero between them.
    Some(text.trim_end_matches('\0').replace('\0', "\n"))
}

fn write(key: &str, name: &str, text: &str) {
    let _ = hidden_command("reg").args(["add", key, "/v", name, "/t", "REG_SZ", "/d", text, "/f"]).output();
}

/// The numbers of our entries in a numbered policy list.
fn ours(entry: impl Fn(u32) -> Option<String>, ids: &[&str]) -> Vec<u32> {
    (1..=1000).filter(|n| entry(*n).is_some_and(|text| ids.iter().any(|id| text.starts_with(id)))).collect()
}

/// The number to write our entry to, and the numbers of our other entries, which must go.
fn slots(entry: impl Fn(u32) -> Option<String>, ids: &[&str]) -> (u32, Vec<u32>) {
    let mut others = ours(&entry, ids);
    if others.is_empty() {
        return ((1..1000).find(|n| entry(*n).is_none()).unwrap_or(1000), others);
    }
    (others.remove(0), others)
}

/// Replaces whatever is there under any of our `ids`.
pub fn add_forced_extension(list: &str, ids: &[&str], value: &str) {
    let (slot, others) = slots(|n| read(list, &n.to_string()), ids);
    write(list, &slot.to_string(), value);
    for n in others {
        reg_delete(&[list, "/v", &n.to_string()]);
    }
}

pub fn remove_forced_extension(list: &str, ids: &[&str]) {
    for n in ours(|n| read(list, &n.to_string()), ids) {
        reg_delete(&[list, "/v", &n.to_string()]);
    }
}

/// None when the text is not a settings object. Browsers ignore such text too.
fn parse(settings: &str) -> Option<Map<String, Value>> {
    serde_json::from_str(settings).ok()
}

fn with_ours(settings: Option<&str>, id: &str, ours: &Value) -> String {
    let mut all = settings.and_then(parse).unwrap_or_default();
    all.insert(id.to_string(), ours.clone());
    Value::Object(all).to_string()
}

/// What is left for other products, or None when that is nothing.
fn without_ours(settings: &str, id: &str) -> Option<String> {
    let mut all = parse(settings)?;
    all.remove(id);
    (!all.is_empty()).then(|| Value::Object(all).to_string())
}

pub fn add_extension_setting(key: &str, id: &str, ours: &Value) {
    write(key, SETTINGS, &with_ours(read(key, SETTINGS).as_deref(), id, ours));
}

pub fn remove_extension_setting(key: &str, id: &str) {
    match read(key, SETTINGS) {
        Some(text) if !text.contains(id) => {}
        Some(text) => match without_ours(&text, id) {
            Some(rest) => write(key, SETTINGS, &rest),
            None => reg_delete(&[key, "/v", SETTINGS]),
        },
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn other_products_keep_their_extension_settings() {
        let ours = json!({"installation_mode": "force_installed"});
        let theirs = json!({"*": {"installation_mode": "blocked"}, "\u{5e9}@example.test": {"install_url": "https://example.test/a.xpi"}});
        let both = with_ours(Some(&theirs.to_string()), "us", &ours);
        let read: Value = serde_json::from_str(&both).unwrap();
        assert_eq!((&read["us"], &read["*"]), (&ours, &theirs["*"]));
        // Installing twice changes nothing, and removing ours gives theirs back.
        assert_eq!(with_ours(Some(&both), "us", &ours), both);
        assert_eq!(serde_json::from_str::<Value>(&without_ours(&both, "us").unwrap()).unwrap(), theirs);
        assert_eq!(without_ours(&with_ours(None, "us", &ours), "us"), None);
        assert_eq!(with_ours(Some("not json"), "us", &ours), with_ours(None, "us", &ours));
    }

    #[test]
    fn other_products_keep_their_forced_extensions() {
        let list = |entries: &'static [&'static str]| move |n: u32| entries.get(n as usize - 1).filter(|e| !e.is_empty()).map(|e| e.to_string());
        let ids = ["us", "old"];
        assert_eq!(slots(list(&[]), &ids), (1, vec![]));
        assert_eq!(slots(list(&["them;url"]), &ids), (2, vec![]));
        assert_eq!(slots(list(&["them;url", "", "us;url"]), &ids), (3, vec![]));
        assert_eq!(slots(list(&["them;url", "", "more;url"]), &ids), (2, vec![]));
    }

    #[test]
    fn entries_with_our_old_id_are_replaced_and_removed() {
        let list = |n: u32| ["them;url", "old;url", "more;url", "us;url"].get(n as usize - 1).map(|e| e.to_string());
        assert_eq!(slots(list, &["us", "old"]), (2, vec![4]));
        assert_eq!(ours(list, &["us", "old"]), [2, 4]);
        assert_eq!(crate::EXTENSION_IDS, [crate::EXTENSION_ID, "oeimefkgdpkbmfmfdemdcdlbmhmlbjob"]);
    }

    #[test]
    fn reads_the_registry() {
        let key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        assert!(read(key, "SystemRoot").unwrap().to_lowercase().ends_with(r":\windows"));
        assert_eq!(read(key, "No such value"), None);
    }
}
