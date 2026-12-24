use std::collections::btree_map::{BTreeMap, Entry};
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tracing::{error, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::System::Registry::*;

use crate::registry::changes;

const BACKUP_PATH: &str = r"C:\ProgramData\ContentFilter\dns_backup.json";
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

/// Original `NameServer` values, keyed by family and adapter id. Empty means automatic (DHCP).
type Backup = BTreeMap<String, String>;

struct Family {
    name: &'static str,
    local: &'static str,
    key: &'static str,
}

const FAMILIES: [Family; 2] = [
    Family { name: "ipv4", local: "127.0.0.1", key: r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces" },
    Family { name: "ipv6", local: "::1", key: r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces" },
];

struct Adapter {
    id: String,
    /// Interface index per entry of FAMILIES; 0 means that protocol is off for this adapter.
    index: [u32; 2],
}

unsafe extern "system" fn on_interface_change(changed: *const c_void, _: *const MIB_IPINTERFACE_ROW, _: MIB_NOTIFICATION_TYPE) {
    if let Some(changed) = (changed as *const Notify).as_ref() {
        changed.notify_one();
    }
}

/// Reports adapters that come and go, and changed DNS settings, for as long as the program runs.
pub fn follow_changes(changed: &'static Notify) {
    for family in &FAMILIES {
        changes::follow(family.key, changed);
    }
    let mut handle = HANDLE::default();
    let context = changed as *const Notify as *const c_void;
    let result = unsafe { NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface_change), Some(context), false, &mut handle) };
    if result.is_err() {
        warn!(code = result.0, "New networks are only noticed every {:?}", changes::LOOK_ANYWAY);
    }
}

/// Points every connected adapter at the filter. Cheap when nothing changed. Returns what it had to change.
pub fn redirect_all_adapters() -> Vec<String> {
    let mut changes = Vec::new();
    for adapter in connected_adapters() {
        for (family, index) in FAMILIES.iter().zip(adapter.index) {
            let current = name_server(family, &adapter.id).unwrap_or_default();
            if index == 0 || current == family.local {
                continue;
            }
            // The saved file must hold the original before it is overwritten, in case we crash.
            let mut backup = saved_backup(Path::new(BACKUP_PATH));
            let key = format!("{}/{}", family.name, adapter.id);
            if let Entry::Vacant(original) = backup.entry(key) {
                original.insert(current.clone());
                if let Err(e) = save_backup(&backup) {
                    error!(error = %e, "Failed to save original DNS");
                }
            }
            match set_dns(family, index, &[family.local]) {
                Ok(()) => changes.push(format!("adapter={} {} was={current:?}", adapter.id, family.name)),
                Err(e) => error!(adapter = %adapter.id, family = family.name, error = %e, "Failed to redirect DNS"),
            }
        }
    }
    if !changes.is_empty() {
        info!(?changes, "DNS pointed at the filter");
    }
    changes
}

/// Adapters that point at the filter, as an index into FAMILIES and an id.
fn redirected_adapters() -> Vec<(usize, String)> {
    let ids = FAMILIES.iter().enumerate().flat_map(|(n, family)| adapter_ids(family).into_iter().map(move |id| (n, id)));
    ids.filter(|(n, id)| name_server(&FAMILIES[*n], id).as_deref() == Some(FAMILIES[*n].local)).collect()
}

/// Returns true if every adapter was restored. Until then the saved servers stay, for another try.
fn restore_adapters(saved: &Path, redirected: &[(usize, String)], restore: impl Fn(usize, &str, &str) -> bool) -> bool {
    let backup = saved_backup(saved);
    let mut ok = true;
    for (n, id) in redirected {
        let original = backup.get(&format!("{}/{id}", FAMILIES[*n].name)).map(String::as_str).unwrap_or("");
        ok &= restore(*n, id, original);
    }
    if ok {
        let _ = std::fs::remove_file(saved);
    }
    ok
}

/// Windows remembers answers for minutes, so it must forget them when the rules change.
pub fn flush_cache() {
    let _ = Command::new("ipconfig").arg("/flushdns").output();
}

/// Used by uninstall, after the service has stopped. Returns true if no adapter still points at us.
pub fn cleanup() -> bool {
    let adapters = connected_adapters();
    let restored = restore_adapters(Path::new(BACKUP_PATH), &redirected_adapters(), |n, id, original| {
        let family = &FAMILIES[n];
        let index = adapters.iter().find(|a| a.id.eq_ignore_ascii_case(id)).map_or(0, |a| a.index[n]);
        if index != 0 {
            if let Err(e) = set_dns(family, index, &split_servers(original)) {
                error!(adapter = %id, family = family.name, error = %e, "Failed to restore DNS");
            }
        }
        // Last, so every server is there even if netsh failed halfway. Also covers adapters that are
        // unplugged right now, which netsh cannot change.
        write_name_server(family, id, original)
    });
    flush_cache();
    restored && redirected_adapters().is_empty()
}

fn saved_backup(path: &Path) -> Backup {
    std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_backup(backup: &Backup) -> std::io::Result<()> {
    std::fs::write(BACKUP_PATH, serde_json::to_string_pretty(backup)?)
}

/// Windows stores several servers separated by commas or spaces.
fn split_servers(value: &str) -> Vec<&str> {
    value.split([',', ' ']).filter(|s| !s.is_empty()).collect()
}

/// An empty list returns the adapter to automatic DNS.
fn set_dns(family: &Family, index: u32, servers: &[&str]) -> Result<(), String> {
    let name = format!("name={index}");
    let Some((first, rest)) = servers.split_first() else {
        return netsh(&["interface", family.name, "set", "dnsservers", &name, "source=dhcp"]);
    };
    let first = format!("address={first}");
    netsh(&["interface", family.name, "set", "dnsservers", &name, "source=static", &first, "validate=no"])?;
    for server in rest {
        let server = format!("address={server}");
        if let Err(e) = netsh(&["interface", family.name, "add", "dnsservers", &name, &server, "validate=no"]) {
            warn!(index, %server, error = %e, "Failed to add secondary DNS");
        }
    }
    Ok(())
}

fn netsh(args: &[&str]) -> Result<(), String> {
    let output = Command::new("netsh").args(args).output().map_err(|e| e.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        // netsh reports its errors on stdout.
        Err(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

fn connected_adapters() -> Vec<Adapter> {
    let mut size = 32 * 1024u32;
    let mut adapters = Vec::new();
    unsafe {
        // The list can grow between calls, so retry with the size Windows asks for.
        for _ in 0..4 {
            let mut buffer = vec![0u64; size.div_ceil(8) as usize];
            let first = buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
            let result = GetAdaptersAddresses(0, GAA_FLAG_SKIP_UNICAST, None, Some(first), &mut size);
            if result == ERROR_BUFFER_OVERFLOW.0 {
                continue;
            }
            if result != ERROR_SUCCESS.0 {
                break;
            }
            let mut next = first;
            while let Some(a) = next.as_ref() {
                if a.OperStatus == IfOperStatusUp && a.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                    adapters.push(Adapter {
                        id: a.AdapterName.to_string().unwrap_or_default(),
                        index: [a.Anonymous1.Anonymous.IfIndex, a.Ipv6IfIndex],
                    });
                }
                next = a.Next;
            }
            break;
        }
    }
    adapters
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn adapter_ids(family: &Family) -> Vec<String> {
    let mut ids = Vec::new();
    unsafe {
        let mut key = HKEY::default();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide(family.key).as_ptr()), 0, KEY_READ, &mut key).is_err() {
            return ids;
        }
        loop {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let name_ptr = windows::core::PWSTR(name.as_mut_ptr());
            if RegEnumKeyExW(key, ids.len() as u32, name_ptr, &mut len, None, windows::core::PWSTR::null(), None, None).is_err() {
                break;
            }
            ids.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        let _ = RegCloseKey(key);
    }
    ids
}

/// The servers the connected networks gave out by themselves (DHCP). Reread every few seconds.
pub fn network_servers() -> Vec<Ipv4Addr> {
    static KNOWN: Mutex<Option<(Instant, Vec<Ipv4Addr>)>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap();
    if let Some((read, servers)) = known.as_ref() {
        if read.elapsed() < Duration::from_secs(5) {
            return servers.clone();
        }
    }
    let mut servers: Vec<Ipv4Addr> = Vec::new();
    for adapter in connected_adapters() {
        let value = adapter_value(&FAMILIES[0], &adapter.id, "DhcpNameServer").unwrap_or_default();
        servers.extend(split_servers(&value).iter().filter_map(|s| s.parse::<Ipv4Addr>().ok()).filter(|ip| !ip.is_loopback()));
    }
    *known = Some((Instant::now(), servers.clone()));
    servers
}

fn name_server(family: &Family, id: &str) -> Option<String> {
    adapter_value(family, id, "NameServer")
}

fn adapter_value(family: &Family, id: &str, value: &str) -> Option<String> {
    let key = wide(&format!(r"{}\{id}", family.key));
    let mut data = [0u16; 1024];
    let mut size = std::mem::size_of_val(&data) as u32;
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(wide(value).as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(data.as_mut_ptr() as *mut _),
            Some(&mut size),
        )
    };
    let end = data.iter().position(|c| *c == 0).unwrap_or(data.len());
    result.is_ok().then(|| String::from_utf16_lossy(&data[..end]))
}

fn write_name_server(family: &Family, id: &str, value: &str) -> bool {
    let key = wide(&format!(r"{}\{id}", family.key));
    let data = wide(value);
    let result = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(wide("NameServer").as_ptr()),
            REG_SZ.0,
            Some(data.as_ptr() as *const _),
            (data.len() * 2) as u32,
        )
    };
    if result.is_err() {
        error!(adapter = %id, family = family.name, code = result.0, "Failed to write DNS setting");
    }
    result.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn windows_accepts_the_request_for_network_changes() {
        static CHANGED: Notify = Notify::const_new();
        let mut handle = HANDLE::default();
        let context = &CHANGED as *const Notify as *const c_void;
        unsafe {
            // Asks for one message right away, so no network has to change.
            let result = NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface_change), Some(context), true, &mut handle);
            assert!(result.is_ok());
            tokio::time::timeout(Duration::from_secs(5), CHANGED.notified()).await.unwrap();
            assert!(CancelMibChangeNotify2(handle).is_ok());
        }
    }

    #[test]
    fn the_saved_servers_stay_until_every_adapter_is_restored() {
        let saved = std::env::temp_dir().join(format!("dns-backup-test-{}.json", std::process::id()));
        std::fs::write(&saved, r#"{ "ipv4/{A}": "9.9.9.9,8.8.8.8", "ipv4/{B}": "192.0.2.53" }"#).unwrap();
        let redirected = [(0, "{A}".to_string()), (0, "{B}".to_string()), (1, "{A}".to_string())];
        let tried = std::cell::RefCell::new(Vec::new());
        let restore = |works: bool| {
            let tried = &tried;
            move |n: usize, id: &str, original: &str| {
                tried.borrow_mut().push(format!("{n} {id} {original}"));
                works || id != "{A}"
            }
        };
        assert!(!restore_adapters(&saved, &redirected, restore(false)));
        assert_eq!(tried.take(), ["0 {A} 9.9.9.9,8.8.8.8", "0 {B} 192.0.2.53", "1 {A} "], "one failure does not stop the others");
        assert!(saved.exists(), "the PC's own servers are lost");
        assert!(restore_adapters(&saved, &redirected[..1], restore(true)));
        assert_eq!(tried.take(), ["0 {A} 9.9.9.9,8.8.8.8"]);
        assert!(!saved.exists());
    }

    #[test]
    fn splits_every_stored_format() {
        assert_eq!(split_servers("9.9.9.9,8.8.8.8"), ["9.9.9.9", "8.8.8.8"]);
        assert_eq!(split_servers("9.9.9.9 8.8.8.8"), ["9.9.9.9", "8.8.8.8"]);
        assert!(split_servers("").is_empty());
    }

    #[test]
    fn reads_adapters_that_windows_knows() {
        let known = adapter_ids(&FAMILIES[0]);
        for adapter in connected_adapters() {
            assert!(known.iter().any(|id| id.eq_ignore_ascii_case(&adapter.id)), "{} not in registry", adapter.id);
        }
    }
}
