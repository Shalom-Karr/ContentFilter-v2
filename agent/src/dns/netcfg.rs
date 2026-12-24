use std::collections::btree_map::{BTreeMap, Entry};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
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

use super::matcher::{matches_any, normalize_domain};
use super::server::is_private;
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

const PC_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
const PC_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
/// The only value here that is not text: 16 bytes for each address.
const DHCP_V6_SERVERS: &str = "Dhcpv6DNSServers";

/// Windows' policy table (NRPT): names that Windows asks at a server of their own. Work VPNs add such rules. Only an
/// administrator can.
const POLICY_TABLES: [&str; 2] = [
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
    r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
];

/// Endings that exist only inside networks.
const LOCAL_ENDINGS: [&str; 4] = ["local", "lan", "home.arpa", "internal"];
/// One-word endings a network may call its own. The internet has none of them.
const UNUSED_ENDINGS: [&str; 6] = ["home", "corp", "mail", "intranet", "private", "localdomain"];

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
        let key = format!("{}/{id}", FAMILIES[*n].name);
        // Saved under the id in capitals. The registry, where `redirected` comes from, has small letters.
        let original = backup.iter().find(|(saved, _)| saved.eq_ignore_ascii_case(&key)).map_or("", |(_, servers)| servers);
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
    subkeys(family.key)
}

fn subkeys(path: &str) -> Vec<String> {
    let mut ids = Vec::new();
    unsafe {
        let mut key = HKEY::default();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide(path).as_ptr()), 0, KEY_READ, &mut key).is_err() {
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

/// The DNS servers in Windows' policy table that are inside a network.
pub fn policy_servers() -> Vec<IpAddr> {
    let rules = POLICY_TABLES.iter().flat_map(|table| subkeys(table).into_iter().map(move |rule| format!(r"{table}\{rule}")));
    servers_inside(rules.filter_map(|rule| registry_text(&rule, "GenericDNSServers")))
}

fn servers_inside(lists: impl Iterator<Item = String>) -> Vec<IpAddr> {
    let mut found: Vec<IpAddr> = lists.flat_map(|list| list.split(';').filter_map(|ip| ip.trim().parse().ok()).collect::<Vec<_>>()).collect();
    found.retain(|ip| is_private(*ip));
    found.sort();
    found.dedup();
    found
}

#[derive(Clone, Default)]
pub struct Network {
    /// What it calls its own. Anyone who runs a network can claim any name here.
    pub suffixes: Vec<String>,
    /// Given out by the network or typed in, and only those that are inside it.
    pub servers: Vec<SocketAddr>,
}

#[derive(Clone, Default)]
pub struct Networks {
    pub connected: Vec<Network>,
    /// The PC's own domain and its search list, which only an administrator can set.
    pub pc_suffixes: Vec<String>,
    /// Every IPv4 server the networks gave out by themselves (DHCP), also those on the internet.
    pub given: Vec<SocketAddr>,
}

/// Who to ask for a name that belongs to a network.
pub struct Owner {
    pub servers: Vec<SocketAddr>,
    /// Offices use one ending for their own servers and for their public website.
    pub may_be_public: bool,
}

impl Networks {
    /// None if the name does not belong to a connected network.
    pub fn owner(&self, name: &str) -> Option<Owner> {
        let name = normalize_domain(name);
        let may_be_public = !is_local_name(&name);
        let claimed = |suffixes: &[String]| {
            suffixes.iter().filter(|s| matches_any(&name, |part| part == s.as_str())).map(String::len).max().unwrap_or(0)
        };
        let reachable = || self.connected.iter().filter(|network| !network.servers.is_empty());
        let longest = reachable().map(|network| claimed(&network.suffixes)).max().unwrap_or(0);
        let servers = if longest > 0 {
            unique(reachable().filter(|network| claimed(&network.suffixes) == longest).flat_map(|network| &network.servers))
        } else if !may_be_public || claimed(&self.pc_suffixes) > 0 {
            self.inside_servers()
        } else {
            return None;
        };
        (!may_be_public || !servers.is_empty()).then_some(Owner { servers, may_be_public })
    }

    fn inside_servers(&self) -> Vec<SocketAddr> {
        unique(self.connected.iter().flat_map(|network| &network.servers))
    }

    /// For names the public servers do not know.
    pub fn all_servers(&self) -> Vec<SocketAddr> {
        unique(self.given.iter().chain(&self.inside_servers()))
    }
}

fn unique<'a>(servers: impl Iterator<Item = &'a SocketAddr>) -> Vec<SocketAddr> {
    let mut found = Vec::new();
    for server in servers {
        if !found.contains(server) {
            found.push(*server);
        }
    }
    found
}

/// Names that never exist on the internet.
fn is_local_name(name: &str) -> bool {
    if let Some(address) = name.strip_suffix(".in-addr.arpa") {
        let mut parts = address.rsplit('.').map(|part| part.parse::<u8>().ok());
        let start = (parts.next().flatten(), parts.next().flatten());
        return matches!(
            start,
            (Some(10), _) | (Some(172), Some(16..=31)) | (Some(192), Some(168)) | (Some(100), Some(64..=127)) | (Some(169), Some(254))
        );
    }
    if let Some(address) = name.strip_suffix(".ip6.arpa") {
        let start: String = address.rsplit('.').take(3).collect();
        return ["fc", "fd", "fe8", "fe9", "fea", "feb"].iter().any(|private| start.starts_with(private));
    }
    let one_label = !name.is_empty() && !name.contains('.');
    one_label || matches_any(name, |part| LOCAL_ENDINGS.contains(&part))
}

/// No public server knows such a name, so asking the router for it takes nothing out of the house.
pub fn is_never_public(name: &str) -> bool {
    let name = normalize_domain(name);
    is_local_name(&name) || name.rsplit('.').next().is_some_and(|ending| UNUSED_ENDINGS.contains(&ending))
}

/// A network that claims "com" or "co.uk" would get every such lookup.
/// shortcut: knows the common forms of shared endings, not all of them. A missed one opens nothing, because
/// `server` checks the answers. Use the Public Suffix List if one ever causes trouble.
fn is_own_suffix(suffix: &str) -> bool {
    let labels: Vec<&str> = suffix.split('.').collect();
    match labels[..] {
        [one] => UNUSED_ENDINGS.contains(&one) || LOCAL_ENDINGS.contains(&one),
        [second, top] if top.len() == 2 => {
            !["co", "com", "net", "org", "edu", "ac", "gov", "gob", "go", "mil", "or", "ne", "sch", "ltd", "plc", "me", "nhs"].contains(&second)
        }
        _ => suffix == "home.arpa" || labels.last() != Some(&"arpa"),
    }
}

/// The networks this PC is on. Reread every few seconds.
pub fn networks() -> Networks {
    static KNOWN: Mutex<Option<(Instant, Networks)>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap();
    if let Some((read, networks)) = known.as_ref() {
        if read.elapsed() < Duration::from_secs(5) {
            return networks.clone();
        }
    }
    let networks = read_networks(&connected_adapters(), &saved_backup(Path::new(BACKUP_PATH)), registry_text);
    *known = Some((Instant::now(), networks.clone()));
    networks
}

/// `read` gives a registry value as text, from a key and a name.
fn read_networks(adapters: &[Adapter], backup: &Backup, read: impl Fn(&str, &str) -> Option<String>) -> Networks {
    let read = |key: &str, value: &str| read(key, value).unwrap_or_default();
    let suffixes = |key: &str, values: &[&str]| -> Vec<String> {
        let lists: Vec<String> = values.iter().map(|value| read(key, value)).collect();
        let names = lists.iter().flat_map(|list| split_servers(list)).map(|name| normalize_domain(name.trim_start_matches('.')));
        names.filter(|name| is_own_suffix(name)).collect()
    };
    let mut networks = Networks { pc_suffixes: suffixes(PC_KEY, &["Domain", "SearchList"]), ..Default::default() };
    networks.pc_suffixes.extend(suffixes(PC_POLICY_KEY, &["SearchList"]));
    for adapter in adapters {
        let mut network = Network::default();
        for (n, family) in FAMILIES.iter().enumerate() {
            let key = format!(r"{}\{}", family.key, adapter.id);
            network.suffixes.extend(suffixes(&key, &["Domain", "DhcpDomain", "SearchList"]));
            // Empty when the adapter was on automatic.
            let typed = backup.get(&format!("{}/{}", family.name, adapter.id)).cloned().unwrap_or_default();
            let given = read(&key, if n == 0 { "DhcpNameServer" } else { DHCP_V6_SERVERS });
            let addresses = |list: &str| -> Vec<IpAddr> {
                split_servers(list).iter().filter_map(|s| s.split('%').next()?.parse().ok()).collect()
            };
            if n == 0 {
                networks.given.extend(addresses(&given).into_iter().filter(|ip| !ip.is_loopback()).map(|ip| SocketAddr::new(ip, 53)));
            }
            for ip in [addresses(&typed), addresses(&given)].concat() {
                match ip {
                    IpAddr::V6(ip) if ip.is_unicast_link_local() => {
                        network.servers.push(SocketAddrV6::new(ip, 53, 0, adapter.index[n]).into());
                    }
                    ip if is_private(ip) => network.servers.push(SocketAddr::new(ip, 53)),
                    _ => {}
                }
            }
        }
        networks.connected.push(network);
    }
    networks
}

fn name_server(family: &Family, id: &str) -> Option<String> {
    adapter_value(family, id, "NameServer")
}

fn adapter_value(family: &Family, id: &str, value: &str) -> Option<String> {
    registry_text(&format!(r"{}\{id}", family.key), value)
}

fn registry_text(key: &str, value: &str) -> Option<String> {
    let mut data = [0u16; 1024];
    let mut size = std::mem::size_of_val(&data) as u32;
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wide(key).as_ptr()),
            PCWSTR(wide(value).as_ptr()),
            if value == DHCP_V6_SERVERS { RRF_RT_REG_BINARY } else { RRF_RT_REG_SZ },
            None,
            Some(data.as_mut_ptr() as *mut _),
            Some(&mut size),
        )
    };
    if value == DHCP_V6_SERVERS {
        let bytes: Vec<u8> = data[..size as usize / 2].iter().flat_map(|part| part.to_le_bytes()).collect();
        let servers = bytes.as_chunks::<16>().0.iter();
        return result.is_ok().then(|| servers.map(|ip| Ipv6Addr::from(*ip).to_string()).collect::<Vec<_>>().join(","));
    }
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

    /// The list of adapters has the id in capitals, the registry does not.
    #[test]
    fn the_saved_servers_are_found_whatever_letters_the_adapters_id_has() {
        let saved = std::env::temp_dir().join(format!("dns-backup-case-{}.json", std::process::id()));
        std::fs::write(&saved, r#"{ "ipv4/{7CAC-AB}": "9.9.9.9", "ipv6/{7CAC-AB}": "2620:fe::fe" }"#).unwrap();
        let given = std::cell::RefCell::new(Vec::new());
        let redirected = [(0, "{7cac-ab}".to_string()), (1, "{7cac-ab}".to_string())];
        assert!(restore_adapters(&saved, &redirected, |_, _, original| {
            given.borrow_mut().push(original.to_string());
            true
        }));
        assert_eq!(given.take(), ["9.9.9.9", "2620:fe::fe"]);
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

    fn at(server: &str) -> SocketAddr {
        SocketAddr::new(server.parse().unwrap(), 53)
    }

    /// A PC at home (adapter 7) with a VPN to the office (adapter 9). Reads nothing from this PC.
    fn home_and_office(home_suffix: &str, pc_domain: &str) -> Networks {
        let adapters = [
            Adapter { id: "{HOME}".into(), index: [7, 7] },
            Adapter { id: "{VPN}".into(), index: [9, 9] },
        ];
        let saved = [("ipv4/{HOME}", ""), ("ipv4/{VPN}", "10.8.0.1 9.9.9.9"), ("ipv6/{VPN}", "fd00::53,2620:fe::fe")];
        let backup = saved.map(|(key, value)| (key.to_string(), value.to_string())).into();
        read_networks(&adapters, &backup, |key, value| {
            let found = match (key.rsplit('\\').next().unwrap(), value) {
                ("{HOME}", "DhcpNameServer") => "192.168.1.1 8.8.8.8",
                ("{HOME}", DHCP_V6_SERVERS) => "fe80::1",
                ("{HOME}", "DhcpDomain") => home_suffix,
                ("{VPN}", "Domain") => "Corp.Example.",
                ("Parameters", "Domain") => pc_domain,
                ("DNSClient", "SearchList") => "branch.example,com",
                _ => return None,
            };
            Some(found.to_string())
        })
    }

    #[test]
    fn servers_typed_in_or_given_out_are_known_for_each_adapter() {
        let networks = home_and_office("home.example", "");
        let router_v6 = SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 7).into();
        assert_eq!(networks.connected[0].servers, [at("192.168.1.1"), router_v6]);
        assert_eq!(networks.connected[1].servers, [at("10.8.0.1"), at("fd00::53")], "typed in, without the public ones");
        assert_eq!(networks.given, [at("192.168.1.1"), at("8.8.8.8")], "ordinary names go where they went");
        assert!(networks.all_servers().contains(&at("10.8.0.1")));
    }

    #[test]
    fn a_name_is_asked_at_the_network_it_belongs_to() {
        let networks = home_and_office("home.example", "ad.office.example");
        let asked = |name: &str| networks.owner(name).map(|owner| owner.servers);
        let office = [at("10.8.0.1"), at("fd00::53")];
        assert_eq!(asked("files.CORP.example").unwrap(), office, "only the VPN's own servers");
        assert_eq!(asked("corp.example.").unwrap(), office);
        assert_eq!(asked("tv.home.example").unwrap(), networks.connected[0].servers);
        for name in ["dc1.ad.office.example", "x.branch.example", "printer", "nas.lan", "tv.local", "a.home.arpa", "db.internal"] {
            assert_eq!(asked(name).unwrap().len(), 4, "{name}");
        }
        for name in ["www.shop.example", "notcorp.example", "corp.example.shop.example", "local.shop.example", "office.example", ""] {
            assert!(asked(name).is_none(), "{name}");
        }
        assert!(networks.owner("www.corp.example").unwrap().may_be_public && !networks.owner("nas.lan").unwrap().may_be_public);
        let nowhere = Networks { pc_suffixes: vec!["corp.example".into()], ..Default::default() };
        assert!(nowhere.owner("www.corp.example").is_none(), "no server inside, so the usual way");
        assert!(nowhere.owner("nas.lan").unwrap().servers.is_empty(), "still not a public name");
    }

    #[test]
    fn reverse_lookups_of_private_addresses_are_local() {
        for name in ["5.1.168.192.in-addr.arpa", "168.192.in-addr.arpa", "1.0.0.10.in-addr.arpa", "1.0.31.172.in-addr.arpa", "1.0.64.100.in-addr.arpa", "1.0.0.d.f.ip6.arpa", "1.0.8.e.f.ip6.arpa"] {
            assert!(is_local_name(name), "{name}");
        }
        for name in ["8.8.8.8.in-addr.arpa", "1.0.32.172.in-addr.arpa", "192.168.1.5.in-addr.arpa", "8.b.d.0.1.0.0.2.ip6.arpa", "in-addr.arpa"] {
            assert!(!is_local_name(name), "{name}");
        }
    }

    #[test]
    fn a_network_cannot_claim_everyones_names() {
        for claim in ["com", ".com", "co.uk", "com.au", "in-addr.arpa", "arpa", "example"] {
            let networks = home_and_office(claim, claim);
            for name in ["discord.com", "shop.co.uk", "shop.com.au", "8.8.8.8.in-addr.arpa", "www.shop.example"] {
                assert!(networks.owner(name).is_none(), "{claim}: {name}");
            }
        }
        assert!(home_and_office("home", "").owner("tv.home").is_some());
    }

    #[test]
    fn only_servers_inside_a_network_count_in_the_policy_table() {
        let lists = ["10.8.0.53; 10.8.0.1", "100.100.100.100;fd00::53", "8.8.8.8;10.8.0.53", "2001:db8::53;169.254.1.1", "127.0.0.1", "dns.example", ""];
        let expected: Vec<IpAddr> = ["10.8.0.1", "10.8.0.53", "100.100.100.100", "fd00::53"].iter().map(|ip| ip.parse().unwrap()).collect();
        assert_eq!(servers_inside(lists.iter().map(|list| list.to_string())), expected);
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
