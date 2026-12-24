//! Lets programs reach only addresses our DNS server handed out for allowed sites, so a program
//! that already knows a blocked site's address cannot use it.
//!
//! shortcut: an allowed site on the same address as a blocked one opens that address, because telling
//! them apart needs a signed kernel driver. Revisit once there is a driver signing certificate.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use tracing::{error, info, warn};
use windows::core::Error;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use super::engine::WfpEngine;

const KEEP_UNUSED: Duration = Duration::from_secs(24 * 60 * 60);
/// Allowed addresses kept over a restart, so an update does not cut open calls and downloads.
const SAVED: &str = r"C:\ProgramData\ContentFilter\allowed-addresses.json";
const PERMIT: u8 = 15;
const BLOCK: u8 = 1;

const LOCAL_V4: [(Ipv4Addr, u8); 7] = [
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
];
const LOCAL_V6: [(Ipv6Addr, u8); 4] = [
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

struct Address {
    domains: HashMap<String, Instant>,
    filter: Option<u64>,
}

struct Gate {
    /// The filters belong to this session, so Windows removes them if the agent dies.
    engine: Option<WfpEngine>,
    fixed_filters: usize,
    addresses: Option<HashMap<IpAddr, Address>>,
}

static GATE: Mutex<Gate> = Mutex::new(Gate { engine: None, fixed_filters: 0, addresses: None });

fn permit(engine: &WfpEngine, ip: IpAddr, prefix: u8) -> Result<u64, Error> {
    let name = "Permit address from DNS";
    match ip {
        IpAddr::V4(ip) => {
            engine.add_outbound_filter(name, FWP_ACTION_PERMIT, PERMIT, Some((ip, prefix)), None, None, None, false)
        }
        IpAddr::V6(ip) => {
            engine.add_outbound_filter_v6(name, FWP_ACTION_PERMIT, PERMIT, Some((ip, prefix)), None, None, None, false)
        }
    }
}

fn install(engine: &WfpEngine, addresses: &mut HashMap<IpAddr, Address>) -> Result<usize, Error> {
    engine.add_sublayer("ShalomKarr Filter addresses", 0x7000, false)?;
    let mut fixed = 0;
    for (ip, prefix) in LOCAL_V4 {
        permit(engine, ip.into(), prefix)?;
        fixed += 1;
    }
    for (ip, prefix) in LOCAL_V6 {
        permit(engine, ip.into(), prefix)?;
        fixed += 1;
    }
    for (ip, address) in addresses.iter_mut() {
        address.filter = Some(permit(engine, *ip, max_prefix(*ip))?);
    }
    // Our own DNS server asks its upstream by address. The other firewall rules keep port 53 from everyone else.
    let dns = ("Permit DNS over TCP", FWP_ACTION_PERMIT, PERMIT, Some(53), 6);
    // All TCP, because Tor and similar programs use any port. UDP only on 443: calls use other ports by address.
    let tcp = ("Block address not from DNS", FWP_ACTION_BLOCK, BLOCK, None, 6);
    let quic = ("Block address not from DNS", FWP_ACTION_BLOCK, BLOCK, Some(443), 17);
    for (name, action, weight, port, protocol) in [dns, tcp, quic] {
        engine.add_outbound_filter(name, action, weight, None, port, Some(protocol), None, false)?;
        engine.add_outbound_filter_v6(name, action, weight, None, port, Some(protocol), None, false)?;
        fixed += 2;
    }
    Ok(fixed)
}

fn max_prefix(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

impl Gate {
    fn is_intact(&self) -> bool {
        let addresses = self.addresses.iter().flatten().filter(|(_, a)| a.filter.is_some()).count();
        self.engine
            .as_ref()
            .and_then(|engine| engine.our_filters().ok())
            .is_some_and(|found| found.len() == self.fixed_filters + addresses)
    }

    fn open(&mut self) -> Result<(), Error> {
        self.engine = None;
        let engine = WfpEngine::open_temporary()?;
        engine.transaction_begin()?;
        // Dropping the engine on an error also drops the unfinished transaction.
        self.fixed_filters = install(&engine, self.addresses.get_or_insert_default())?;
        engine.transaction_commit()?;
        self.engine = Some(engine);
        Ok(())
    }

    fn forget_unused(&mut self, keep: impl Fn(&str, Instant) -> bool) {
        let engine = &self.engine;
        self.addresses.get_or_insert_default().retain(|_, address| {
            address.domains.retain(|domain, seen| keep(domain, *seen));
            if !address.domains.is_empty() {
                return true;
            }
            if let (Some(engine), Some(id)) = (engine, address.filter) {
                if let Err(e) = engine.delete_filter(id) {
                    warn!(%e, "Could not withdraw an address permit");
                }
            }
            false
        });
    }
}

/// Installs the gate, or puts it back if its filters were changed. Called every few seconds.
/// Returns whether it is in place.
pub fn ensure() -> bool {
    let mut gate = GATE.lock().unwrap();
    gate.forget_unused(|_, seen| seen.elapsed() < KEEP_UNUSED);
    if gate.is_intact() {
        return true;
    }
    match gate.open() {
        Ok(()) => info!("Connections limited to addresses from DNS"),
        Err(e) => {
            error!(%e, "Address filter is not in place, will retry");
            return false;
        }
    }
    true
}

/// Lets every connection through, for watch-only mode. `forget_all` runs when it ends.
pub fn open_wide() {
    let mut gate = GATE.lock().unwrap();
    if gate.engine.take().is_some() {
        gate.addresses.iter_mut().flatten().for_each(|(_, address)| address.filter = None);
        info!("Watch-only mode: connections are not limited");
    }
    gate.forget_unused(|_, seen| seen.elapsed() < KEEP_UNUSED);
}

/// Must finish before the DNS answer is sent, or the first connection would be refused.
pub fn allow(domain: &str, ips: &[IpAddr]) {
    let mut gate = GATE.lock().unwrap();
    let Gate { engine, addresses, .. } = &mut *gate;
    for &ip in ips {
        let address = addresses
            .get_or_insert_default()
            .entry(ip)
            .or_insert_with(|| Address { domains: HashMap::new(), filter: None });
        address.domains.insert(domain.to_string(), Instant::now());
        if address.filter.is_none() {
            if let Some(engine) = engine {
                match permit(engine, ip, max_prefix(ip)) {
                    Ok(id) => address.filter = Some(id),
                    Err(e) => warn!(%e, "Could not permit an address"),
                }
            }
        }
    }
}

/// Withdraws addresses that now belong only to blocked sites. Windows then ends open connections too.
pub fn recheck(is_blocked: impl Fn(&str) -> bool) {
    GATE.lock().unwrap().forget_unused(|domain, _| !is_blocked(domain));
}

/// After watch-only mode, when any site could be looked up.
pub fn forget_all() {
    GATE.lock().unwrap().forget_unused(|_, _| false);
}

/// Address, site, and when it was last looked up in seconds since 1970.
type SavedAddress = (IpAddr, String, u64);

fn now_unix() -> u64 {
    SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}

fn to_saved(addresses: &HashMap<IpAddr, Address>) -> Vec<SavedAddress> {
    let now = now_unix();
    let sites = addresses.iter().flat_map(|(ip, a)| a.domains.iter().map(move |(domain, seen)| (*ip, domain, seen)));
    sites.map(|(ip, domain, seen)| (ip, domain.clone(), now.saturating_sub(seen.elapsed().as_secs()))).collect()
}

fn from_saved(saved: Vec<SavedAddress>) -> HashMap<IpAddr, Address> {
    let now = now_unix();
    let mut addresses = HashMap::new();
    for (ip, domain, seen) in saved {
        let age = Duration::from_secs(now.saturating_sub(seen));
        if age < KEEP_UNUSED {
            // Windows counts from startup, so after a reboot an older moment does not exist.
            let seen = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
            let address = addresses.entry(ip).or_insert_with(|| Address { domains: HashMap::new(), filter: None });
            address.domains.insert(domain, seen);
        }
    }
    addresses
}

/// Called when the service stops.
pub fn save() {
    let saved = to_saved(GATE.lock().unwrap().addresses.get_or_insert_default());
    let written = serde_json::to_vec(&saved).map_err(std::io::Error::from).and_then(|data| std::fs::write(SAVED, data));
    if let Err(e) = written {
        warn!(%e, "Could not keep the allowed addresses");
    }
}

/// Called before the gate is installed. The DNS filter then withdraws whatever is blocked by now.
pub fn restore() {
    let Ok(data) = std::fs::read(SAVED) else { return };
    let _ = std::fs::remove_file(SAVED);
    match serde_json::from_slice(&data) {
        Ok(saved) => GATE.lock().unwrap().addresses = Some(from_saved(saved)),
        Err(e) => warn!(%e, "Could not read the allowed addresses"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_survive_a_restart_until_they_are_a_day_old() {
        let (fresh, old): (IpAddr, IpAddr) = ("203.0.113.7".parse().unwrap(), "203.0.113.8".parse().unwrap());
        let day = KEEP_UNUSED.as_secs();
        let kept = from_saved(vec![
            (fresh, "a.example".into(), now_unix() - 60),
            (fresh, "b.example".into(), now_unix() - day - 60),
            (old, "c.example".into(), now_unix() - day - 60),
        ]);
        assert_eq!(kept.len(), 1);
        let json = serde_json::to_vec(&to_saved(&kept)).unwrap();
        let again: Vec<SavedAddress> = serde_json::from_slice(&json).unwrap();
        assert_eq!((again.len(), again[0].0, again[0].1.as_str()), (1, fresh, "a.example"));
        assert!((59..=61).contains(&(now_unix() - again[0].2)));
    }

    #[test]
    fn address_is_kept_while_any_allowed_site_uses_it() {
        let shared: IpAddr = "203.0.113.1".parse().unwrap();
        let alone: IpAddr = "2001:db8::1".parse().unwrap();
        allow("good.example", &[shared]);
        allow("bad.example", &[shared, alone]);
        recheck(|domain| domain == "bad.example");
        let gate = GATE.lock().unwrap();
        let addresses = gate.addresses.as_ref().unwrap();
        assert!(addresses.contains_key(&shared));
        assert!(!addresses.contains_key(&alone));
    }
}
