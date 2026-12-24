//! Browser policies that other products on the PC may also use: our entry is added beside theirs, and
//! only ours is removed. Values that setup must overwrite are saved first and put back by uninstall.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteKeyValueW, RegDeleteTreeW, RegEnumKeyExW, RegEnumValueW, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_DWORD, REG_MULTI_SZ, REG_SZ, REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_ANY, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ,
};

use crate::{reg_delete, reg_read, remove_empty_keys, UNINSTALL_KEY};

const SETTINGS: &str = "ExtensionSettings";
const SAVED: &str = "SavedPolicies";
const AT_UNINSTALL: &str = "PoliciesAtUninstall";
pub const SOFTWARE: &str = r"HKLM\SOFTWARE";
pub const CHROMIUM: [&str; 5] = [
    r"Policies\Google\Chrome",
    r"Policies\Microsoft\Edge",
    r"Policies\BraveSoftware\Brave",
    r"Policies\Vivaldi",
    r"Policies\Opera Software\Opera",
];
pub const GECKO: [&str; 2] = [r"Policies\Mozilla\Firefox", r"Policies\Zen\Zen"];
const WINDOWS_PROXY: &str = r"Policies\Microsoft\Windows\CurrentVersion\Internet Settings";

/// A registry value as Windows stores it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Setting {
    kind: u32,
    data: Vec<u8>,
}

/// The values of the keys that we or the agent write to, by key and name.
pub type Saved = BTreeMap<String, BTreeMap<String, Setting>>;

impl Setting {
    pub fn text(text: &str) -> Self {
        Self { kind: REG_SZ.0, data: text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() }
    }

    pub fn number(number: u32) -> Self {
        Self { kind: REG_DWORD.0, data: number.to_le_bytes().to_vec() }
    }

    pub fn as_text(&self) -> Option<String> {
        let units: Vec<u16> = self.data.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
        [REG_SZ.0, REG_MULTI_SZ.0].contains(&self.kind).then(|| decode(&units))
    }
}

/// A list of lines has a zero between them.
fn decode(units: &[u16]) -> String {
    String::from_utf16_lossy(units).trim_end_matches('\0').replace('\0', "\n")
}

fn split_hive(key: &str) -> (HKEY, HSTRING) {
    match key.strip_prefix(r"HKCU\") {
        Some(rest) => (HKEY_CURRENT_USER, rest.into()),
        None => (HKEY_LOCAL_MACHINE, key.trim_start_matches(r"HKLM\").into()),
    }
}

pub fn get(key: &str, name: &str) -> Result<Option<Setting>, String> {
    let ((hive, path), name) = (split_hive(key), HSTRING::from(name));
    let mut kind = REG_VALUE_TYPE::default();
    let mut read = |data: Option<*mut std::ffi::c_void>, size: &mut u32| unsafe {
        RegGetValueW(hive, &path, &name, RRF_RT_ANY | RRF_NOEXPAND, Some(&mut kind), data, Some(size))
    };
    let mut size = 0;
    let mut result = read(None, &mut size);
    let mut data = vec![0u8; size as usize];
    if result == ERROR_SUCCESS {
        result = read(Some(data.as_mut_ptr().cast()), &mut size);
    }
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    result.ok().map_err(|e| format!(r"{key}\{name} could not be read: {e}"))?;
    data.truncate(size as usize);
    Ok(Some(Setting { kind: kind.0, data }))
}

pub fn set(key: &str, name: &str, value: &Setting) -> bool {
    let ((hive, path), name) = (split_hive(key), HSTRING::from(name));
    let data = Some(value.data.as_ptr().cast());
    unsafe { RegSetKeyValueW(hive, &path, &name, value.kind, data, value.data.len() as u32) }.is_ok()
}

pub fn delete(key: &str, name: &str) -> bool {
    let ((hive, path), name) = (split_hive(key), HSTRING::from(name));
    unsafe { RegDeleteKeyValueW(hive, &path, &name) }.is_ok()
}

/// With everything in it. Without a path Windows would empty the whole hive.
pub fn delete_key(key: &str) -> bool {
    let (hive, path) = split_hive(key);
    !path.is_empty() && unsafe { RegDeleteTreeW(hive, &path) }.is_ok()
}

/// Key, name and our value of the policies that turn off encrypted DNS. The agent keeps the same ones.
fn encrypted_dns_off() -> Vec<(String, &'static str, Setting)> {
    let chromium = CHROMIUM.map(|key| (key.to_string(), "DnsOverHttpsMode", Setting::text("off")));
    let gecko = GECKO.iter().flat_map(|key| {
        let key = format!(r"{key}\DNSOverHTTPS");
        [(key.clone(), "Enabled", Setting::number(0)), (key, "Locked", Setting::number(1))]
    });
    chromium.into_iter().chain(gecko).collect()
}

/// Everything that we or the agent (agent/src/inspect/browsers.rs) set, with each state that is ours. None
/// is among them where the agent deletes the value.
fn touched() -> Vec<(String, &'static str, Vec<Option<Setting>>)> {
    const PROXY: &str = "127.0.0.1:17443";
    const LOCAL_NETWORK: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local";
    let text = |text: &str| Some(Setting::text(text));
    let number = |number| Some(Setting::number(number));
    let mut all: Vec<_> = encrypted_dns_off().into_iter().map(|(key, name, ours)| (key, name, vec![Some(ours)])).collect();
    all.push((WINDOWS_PROXY.to_string(), "ProxySettingsPerUser", vec![number(0)]));
    for key in CHROMIUM {
        let key = key.to_string();
        all.push((key.clone(), "ProxyMode", vec![text("system"), text("fixed_servers")]));
        all.push((key.clone(), "ProxyServer", vec![None, text(PROXY)]));
        all.push((key, "ProxyBypassList", vec![None, text(&format!("<local>,{LOCAL_NETWORK}"))]));
    }
    for key in GECKO {
        let proxy = format!(r"{key}\Proxy");
        all.push((proxy.clone(), "Mode", vec![text("system"), text("manual")]));
        all.push((proxy.clone(), "HTTPProxy", vec![text(PROXY)]));
        all.push((proxy.clone(), "Passthrough", vec![text(LOCAL_NETWORK)]));
        all.push((proxy.clone(), "UseHTTPProxyForAllProtocols", vec![number(1)]));
        all.push((proxy, "Locked", vec![number(1)]));
        all.push((format!(r"{key}\Certificates"), "ImportEnterpriseRoots", vec![None, number(1)]));
    }
    all
}

/// Names of the values and of the keys directly under a key. Both are empty if it does not exist.
pub fn names(key: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let (hive, path) = split_hive(key);
    let mut open = HKEY::default();
    let result = unsafe { RegOpenKeyExW(hive, &path, 0, KEY_READ, &mut open) };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok((Vec::new(), Vec::new()));
    }
    result.ok().map_err(|e| format!("{key} could not be read: {e}"))?;
    // The longest name of a value, with its zero.
    let mut buffer = vec![0u16; 16384];
    let mut all = |values: bool| {
        let mut found = Vec::new();
        loop {
            let (mut size, n) = (buffer.len() as u32, found.len() as u32);
            let name = PWSTR(buffer.as_mut_ptr());
            let result = unsafe {
                if values {
                    RegEnumValueW(open, n, name, &mut size, None, None, None, None)
                } else {
                    RegEnumKeyExW(open, n, name, &mut size, None, PWSTR::null(), None, None)
                }
            };
            match result {
                ERROR_SUCCESS => found.push(String::from_utf16_lossy(&buffer[..size as usize])),
                ERROR_NO_MORE_ITEMS => return Ok(found),
                e => return Err(format!("{key} could not be read: error {}", e.0)),
            }
        }
    };
    let found = all(true).and_then(|values| Ok((values, all(false)?)));
    let _ = unsafe { RegCloseKey(open) };
    found
}

/// Every value in `path` and the keys under it.
fn collect_all(base: &str, path: &str, saved: &mut Saved) -> Result<(), String> {
    let key = format!(r"{base}\{path}");
    let (values, keys) = names(&key)?;
    for name in values {
        if let Some(value) = get(&key, &name)? {
            saved.entry(path.to_string()).or_default().insert(name, value);
        }
    }
    keys.iter().try_for_each(|sub| collect_all(base, &format!(r"{path}\{sub}"), saved))
}

/// What is there now, of all that setup and the agent change or delete.
pub fn collect(base: &str) -> Result<Saved, String> {
    let mut saved = Saved::new();
    let settings = GECKO.map(|key| (key.to_string(), SETTINGS));
    for (path, name) in touched().into_iter().map(|(key, name, _)| (key, name)).chain(settings) {
        if let Some(value) = get(&format!(r"{base}\{path}"), name)? {
            saved.entry(path).or_default().insert(name.to_string(), value);
        }
    }
    // The agent deletes these as a whole.
    for key in GECKO {
        for part in ["Proxy", "Certificates"] {
            collect_all(base, &format!(r"{key}\{part}"), &mut saved)?;
        }
    }
    Ok(saved)
}

/// Must run before the agent starts, because the agent sets the same policies.
pub fn save_previous() -> Result<(), String> {
    // Already installed: what is there now is ours, and was not saved by versions before this one.
    if reg_read(UNINSTALL_KEY, "DisplayName").is_some() {
        return Ok(());
    }
    let saved = serde_json::json!(collect(SOFTWARE)?).to_string();
    if set(UNINSTALL_KEY, SAVED, &Setting::text(&saved)) {
        Ok(())
    } else {
        Err("The browser settings of this PC could not be saved.".into())
    }
}

fn saved(key: &str, name: &str) -> Option<Saved> {
    serde_json::from_str(&get(key, name).ok()??.as_text()?).ok()
}

/// What `collect` gives, with what the clean-up of an uninstall that was cut off has deleted. The copy for the next
/// try is in the same registry file as the policies, so Windows never keeps the clean-up on the disk without it.
pub fn collect_for_uninstall(base: &str, key: &str) -> Result<Saved, String> {
    let mut now = collect(base)?;
    let earlier = saved(key, AT_UNINSTALL).unwrap_or_default();
    // The clean-up leaves these alone.
    let dns = encrypted_dns_off();
    for (path, name, ours) in touched().into_iter().filter(|(path, name, _)| !dns.iter().any(|(p, n, _)| (p, n) == (path, name))) {
        let Some(value) = earlier.get(&path).and_then(|values| values.get(name)) else { continue };
        // Of the rest it deletes our own values, and these two whatever they hold. Anything else that is gone was
        // deleted by someone, and must not come back.
        let deleted = ours.contains(&Some(value.clone())) || ["ProxySettingsPerUser", "Locked"].contains(&name);
        let current = now.get(&path).and_then(|values| values.get(name));
        if deleted && (current.is_none() || ours.contains(&current.cloned())) {
            now.entry(path).or_default().insert(name.to_string(), value.clone());
        }
    }
    // Without the copy only a second try has less to go by.
    set(key, AT_UNINSTALL, &Setting::text(&serde_json::json!(now).to_string()));
    Ok(now)
}

pub fn turn_off_encrypted_dns(base: &str) {
    for (key, name, value) in encrypted_dns_off() {
        set(&format!(r"{base}\{key}"), name, &value);
    }
}

/// What a value must be after uninstall. `before` is None when nothing was saved, by a version before
/// this one. `ours` is empty for a value that neither setup nor the agent sets.
fn wanted<'a>(now: Option<&'a Setting>, before: Option<Option<&'a Setting>>, ours: &[Option<Setting>]) -> Option<&'a Setting> {
    match before {
        None if !ours.is_empty() => None,
        Some(before) if ours.iter().any(|state| state.as_ref() == now) => before,
        // Someone else's, or changed by someone else meanwhile.
        _ => now,
    }
}

/// `now` is from before the agent's clean-up, which deletes more than what is ours.
fn undo(base: &str, saved: Option<&Saved>, now: &Saved) -> bool {
    let find = |all: &'_ Saved, path: &str, name: &str| all.get(path).and_then(|values| values.get(name)).cloned();
    let touched = touched();
    let mut places: Vec<(&str, &str)> = touched.iter().map(|(path, name, _)| (path.as_str(), *name)).collect();
    for (path, values) in saved.into_iter().flatten().chain(now) {
        places.extend(values.keys().map(|name| (path.as_str(), name.as_str())).filter(|(_, name)| *name != SETTINGS));
    }
    places.sort();
    places.dedup();

    let mut ok = true;
    for (path, name) in places {
        let ours = touched.iter().find(|(p, n, _)| (p.as_str(), *n) == (path, name)).map(|(_, _, ours)| ours.as_slice());
        // The agent deletes everything under Certificates while it runs.
        let ours = ours.unwrap_or(if path.contains(r"\Certificates") { &[None] } else { &[] });
        let (before, now) = (saved.map(|saved| find(saved, path, name)), find(now, path, name));
        let wanted = wanted(now.as_ref(), before.as_ref().map(Option::as_ref), ours);
        let key = format!(r"{base}\{path}");
        ok &= get(&key, name).is_ok_and(|current| match wanted {
            _ if current.as_ref() == wanted => true,
            Some(value) => set(&key, name, value),
            None => delete(&key, name),
        });
        if wanted.is_none() {
            remove_empty_keys(&key);
        }
    }
    ok
}

/// The settings to put back as they were, when nobody changed them since we added ours.
fn unchanged<'a>(now: &str, before: Option<&'a Setting>, id: &str, ours: &Value) -> Option<&'a Setting> {
    before.filter(|b| b.as_text().is_some_and(|text| !text.contains(id) && with_ours(Some(&text), id, ours) == now))
}

/// Returns whether everything that was still ours is undone. `now` is what `collect_for_uninstall` gave before
/// the agent's clean-up.
pub fn put_back(now: &Saved, id: &str, ours: &Value) -> bool {
    let saved = saved(UNINSTALL_KEY, SAVED);
    let mut ok = undo(SOFTWARE, saved.as_ref(), now);
    for path in GECKO {
        let key = format!(r"{SOFTWARE}\{path}");
        let before = saved.as_ref().and_then(|s| s.get(path)).and_then(|values| values.get(SETTINGS));
        match read(&key, SETTINGS).and_then(|now| unchanged(&now, before, id, ours)) {
            Some(before) => ok &= set(&key, SETTINGS, before),
            None => remove_extension_setting(&key, id),
        }
        ok &= !read(&key, SETTINGS).is_some_and(|text| text.contains(id));
        remove_empty_keys(&key);
    }
    if ok {
        delete(UNINSTALL_KEY, AT_UNINSTALL);
    }
    ok
}

/// Text of a value under HKLM.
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
    Some(decode(&text[..size as usize / 2]))
}

fn write(key: &str, name: &str, text: &str) {
    set(key, name, &Setting::text(text));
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

fn remove_extension_setting(key: &str, id: &str) {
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

    struct TestKey(String);

    impl TestKey {
        fn new(name: &str) -> Self {
            Self(format!(r"HKCU\Software\ShalomKarrFilterTest\{name}-{}", std::process::id()))
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            reg_delete(&[&self.0]);
            // Only when no other test uses it.
            if names(r"HKCU\Software\ShalomKarrFilterTest").is_ok_and(|(_, keys)| keys.is_empty()) {
                reg_delete(&[r"HKCU\Software\ShalomKarrFilterTest"]);
            }
        }
    }

    #[test]
    fn proxy_and_certificate_policies_survive_the_agent_and_its_clean_up() {
        let test = TestKey::new("proxy");
        let base = test.0.as_str();
        let at = |path: &str| format!(r"{base}\Policies\{path}");
        let (windows, chrome, edge) = (at(r"Microsoft\Windows\CurrentVersion\Internet Settings"), at(r"Google\Chrome"), at(r"Microsoft\Edge"));
        let (proxy, certificates) = (at(r"Mozilla\Firefox\Proxy"), at(r"Mozilla\Firefox\Certificates"));
        let install = format!(r"{certificates}\Install");
        let theirs = |text: &str| Setting::text(text);
        let before = [
            (&windows, "ProxySettingsPerUser", Setting::number(1)),
            (&windows, "Other", theirs("x")),
            (&chrome, "ProxyMode", theirs("pac_script")),
            (&chrome, "ProxyServer", theirs("proxy.example:8080")),
            (&proxy, "Mode", theirs("autoConfig")),
            (&proxy, "AutoConfigURL", theirs("http://proxy.example/pac")),
            (&certificates, "ImportEnterpriseRoots", Setting::number(0)),
            (&install, "1", theirs("school.pem")),
        ];
        for (key, name, value) in &before {
            assert!(set(key, name, value));
        }
        let saved: Saved = serde_json::from_str(&serde_json::json!(collect(base).unwrap()).to_string()).unwrap();

        // The agent, with web page checking off and then on, and an administrator meanwhile.
        for key in [&chrome, &edge] {
            delete(key, "ProxyServer");
            assert!(set(key, "ProxyMode", &theirs("system")));
        }
        reg_delete(&[&certificates]);
        assert!(set(&windows, "ProxySettingsPerUser", &Setting::number(0)));
        assert!(set(&proxy, "Mode", &theirs("manual")) && set(&proxy, "Locked", &Setting::number(1)));
        assert!(set(&edge, "ProxyBypassList", &theirs("later.example")) && set(&proxy, "SOCKSProxy", &theirs("later:1")));

        let now = collect(base).unwrap();
        // The agent's clean-up.
        delete(&windows, "ProxySettingsPerUser");
        for name in ["ProxyMode", "ProxyServer", "ProxyBypassList"] {
            delete(&chrome, name);
            delete(&edge, name);
        }
        reg_delete(&[&proxy]);

        // Twice, because a failed uninstall can be tried again.
        for _ in 0..2 {
            assert!(undo(base, Some(&saved), &now));
            for (key, name, value) in &before {
                assert_eq!(get(key, name).unwrap().as_ref(), Some(value), "{name}");
            }
            assert_eq!(get(&edge, "ProxyBypassList").unwrap(), Some(theirs("later.example")));
            assert_eq!(get(&proxy, "SOCKSProxy").unwrap(), Some(theirs("later:1")));
            assert_eq!((get(&edge, "ProxyMode").unwrap(), get(&proxy, "Locked").unwrap()), (None, None));
        }
    }

    #[test]
    fn a_second_uninstall_after_a_power_loss_puts_back_what_the_first_one_deleted() {
        let test = TestKey::new("cut-off");
        let (base, key) = (test.0.as_str(), format!(r"{}\Uninstall", test.0));
        let at = |path: &str| format!(r"{base}\Policies\{path}");
        let (windows, chrome) = (at(r"Microsoft\Windows\CurrentVersion\Internet Settings"), at(r"Google\Chrome"));
        let (proxy, zen) = (at(r"Mozilla\Firefox\Proxy"), at(r"Zen\Zen\Proxy"));
        let (text, one) = (Setting::text, Setting::number(1));
        // Before the filter. "system" is also what the filter sets.
        assert!(set(&proxy, "Mode", &text("system")) && set(&zen, "Mode", &text("system")));
        assert!(set(&proxy, "AutoConfigURL", &text("http://proxy.example/pac")) && set(&chrome, "DnsOverHttpsMode", &text("secure")));
        let saved = collect(base).unwrap();
        // The filter, and an administrator later.
        turn_off_encrypted_dns(base);
        assert!(set(&proxy, "Locked", &one) && set(&chrome, "ProxyMode", &text("system")) && set(&windows, "ProxySettingsPerUser", &one));

        let first = collect_for_uninstall(base, &key).unwrap();
        assert_eq!(first, collect(base).unwrap(), "nothing was cut off");
        // The clean-up, a power loss, and what someone did before the second try.
        for (key, name) in [(&proxy, "Mode"), (&proxy, "Locked"), (&zen, "Mode"), (&chrome, "ProxyMode"), (&windows, "ProxySettingsPerUser")] {
            assert!(delete(key, name));
        }
        assert!(delete(&proxy, "AutoConfigURL") && delete(&chrome, "DnsOverHttpsMode") && set(&zen, "Mode", &text("none")));

        // Also when the second try is cut off.
        for _ in 0..2 {
            let now = collect_for_uninstall(base, &key).unwrap();
            assert!(undo(base, Some(&saved), &now));
            assert_eq!(get(&proxy, "Mode").unwrap(), Some(text("system")));
            assert_eq!(get(&windows, "ProxySettingsPerUser").unwrap(), Some(one.clone()));
            assert_eq!((get(&proxy, "Locked").unwrap(), get(&chrome, "ProxyMode").unwrap()), (None, None), "ours");
            assert_eq!((get(&proxy, "AutoConfigURL").unwrap(), get(&chrome, "DnsOverHttpsMode").unwrap()), (None, None), "deleted on purpose");
            assert_eq!(get(&zen, "Mode").unwrap(), Some(text("none")), "changed on purpose");
        }
    }

    #[test]
    fn the_agent_writes_the_policies_that_are_saved() {
        let agent = [include_str!("../../agent/src/inspect/browsers.rs"), include_str!("../../agent/src/inspect/mod.rs")].concat();
        let guard = include_str!("../../agent/src/registry/guard.rs");
        for (key, name, _) in touched() {
            assert!(agent.contains(&format!("\"{name}\"")) || guard.contains(&format!("\"{name}\"")), "{key} {name}");
        }
        for text in ["127.0.0.1:17443", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local", "<local>,", "fixed_servers", "manual", WINDOWS_PROXY] {
            assert!(agent.contains(text), "{text}");
        }
    }

    #[test]
    fn uninstall_gives_back_what_was_there_and_leaves_what_others_changed() {
        let test = TestKey::new("dns");
        let base = test.0.as_str();
        let (chrome, edge) = (format!(r"{base}\Policies\Google\Chrome"), format!(r"{base}\Policies\Microsoft\Edge"));
        let firefox = format!(r"{base}\Policies\Mozilla\Firefox\DNSOverHTTPS");
        let (mode, secure) = ("DnsOverHttpsMode", Setting::text("secure"));
        assert!(set(&chrome, mode, &secure) && set(&firefox, "Enabled", &Setting::number(1)));
        let provider = Setting::text("https://dns.example/");
        assert!(set(&firefox, "ProviderURL", &provider));

        // The same trip through text as in the registry.
        let saved: Saved = serde_json::from_str(&serde_json::json!(collect(base).unwrap()).to_string()).unwrap();
        turn_off_encrypted_dns(base);
        assert_eq!(get(&chrome, mode).unwrap(), Some(Setting::text("off")));
        let theirs = Setting::text("automatic");
        assert!(set(&edge, mode, &theirs));

        assert!(undo(base, Some(&saved), &collect(base).unwrap()));
        assert_eq!(get(&chrome, mode).unwrap(), Some(secure));
        assert_eq!(get(&edge, mode).unwrap(), Some(theirs));
        assert_eq!(get(&firefox, "Enabled").unwrap(), Some(Setting::number(1)));
        assert_eq!(get(&firefox, "Locked").unwrap(), None);
        assert_eq!(get(&firefox, "ProviderURL").unwrap(), Some(provider.clone()));
        let exists = |key: &str| crate::hidden_command("reg").args(["query", key]).output().unwrap().status.success();
        assert!(exists(&chrome) && !exists(&format!(r"{base}\Policies\Vivaldi")));

        // Installed by an earlier version, which saved nothing.
        turn_off_encrypted_dns(base);
        assert!(undo(base, None, &collect(base).unwrap()));
        assert_eq!((get(&chrome, mode).unwrap(), get(&firefox, "Enabled").unwrap()), (None, None));
        assert_eq!(get(&firefox, "ProviderURL").unwrap(), Some(provider));
    }

    #[test]
    fn extension_settings_come_back_as_they_were_unless_someone_changed_them() {
        let ours = json!({"installation_mode": "force_installed"});
        for text in ["not json", "{}", r#"{ "b": {}, "a": {} }"#] {
            let before = Setting::text(text);
            let now = with_ours(Some(text), "us", &ours);
            assert_eq!(unchanged(&now, Some(&before), "us", &ours), Some(&before));
            assert_eq!(unchanged(&with_ours(Some(&now), "new", &ours), Some(&before), "us", &ours), None);
        }
        assert_eq!(unchanged(&with_ours(None, "us", &ours), None, "us", &ours), None);
    }

    #[test]
    fn reads_the_registry() {
        let key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        assert!(read(key, "SystemRoot").unwrap().to_lowercase().ends_with(r":\windows"));
        assert_eq!(read(key, "No such value"), None);
    }

    #[test]
    fn letters_of_every_language_come_back_from_the_registry() {
        use crate::{reg_add, reg_read};
        let test = TestKey::new("text");
        let key = test.0.as_str();
        let name = "\u{5e9}\u{5dc}\u{5d5}\u{5dd} \u{4f60}";
        assert!(reg_add(key, "Name", "REG_SZ", name) && reg_add(key, "Empty", "REG_SZ", ""));
        assert_eq!(reg_read(key, "Name").as_deref(), Some(name));
        assert_eq!((reg_read(key, "Empty").as_deref(), reg_read(key, "None")), (Some(""), None));
    }

    #[test]
    fn a_text_longer_than_a_command_line_can_be_is_written() {
        let test = TestKey::new("long");
        let key = test.0.as_str();
        let long = "x".repeat(40_000);
        write(key, SETTINGS, &long);
        assert_eq!(get(key, SETTINGS).unwrap(), Some(Setting::text(&long)));
    }

    #[test]
    fn values_and_keys_are_written_and_deleted_as_reg_exe_did() {
        use crate::{reg_add, reg_read};
        let test = TestKey::new("same");
        let key = test.0.as_str();
        let empty = format!(r"{key}\Policies\Maker\Browser\List");
        assert!(reg_add(key, "Number", "REG_DWORD", "1") && !reg_add(key, "Number", "REG_DWORD", "one"));
        assert_eq!(get(key, "Number").unwrap(), Some(Setting::number(1)));
        assert!(!reg_add(key, "Number", "REG_OTHER", "1") && reg_read(key, "Number").is_none());

        assert!(reg_add(&empty, "1", "REG_SZ", "ours") && reg_add(&format!(r"{key}\Policies\Maker\Other"), "", "REG_SZ", "theirs"));
        remove_empty_keys(&empty);
        assert_eq!(reg_read(&empty, "1").as_deref(), Some("ours"), "not empty");
        reg_delete(&[&empty, "/v", "1"]);
        reg_delete(&[&empty, "/v", "1"]);
        remove_empty_keys(&format!(r"{empty}\Missing"));
        // Up to the first key that holds something, if only another key or a value without a name.
        assert_eq!(names(&format!(r"{key}\Policies\Maker")).unwrap().1, ["Other"]);
        remove_empty_keys(&format!(r"{key}\Policies\Maker\Other"));
        assert_eq!(names(&format!(r"{key}\Policies\Maker")).unwrap().1, ["Other"]);

        reg_delete(&[&format!(r"{key}\Policies")]);
        assert_eq!(names(key).unwrap(), (vec!["Number".to_string()], vec![]));
    }
}
