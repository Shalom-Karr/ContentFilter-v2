//! Lets programs reach only addresses our DNS server handed out for allowed sites, so a program
//! that already knows a blocked site's address cannot use it. `rules` blocks every address for good, and
//! this adds the permits. Without the agent there are none, so nothing opens.
//!
//! shortcut: an allowed site on the same address as a blocked one opens that address, because telling
//! them apart needs a signed kernel driver. Revisit once there is a driver signing certificate.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use tracing::{error, info, warn};
use windows::core::Error;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use super::engine::{host, Filter, Installed, Net, Way, WfpEngine};
use super::rules::{own_program, PERMITTED_ADDRESS};
use crate::dns::port;

/// The longest time a program may remember an answer of our DNS server.
pub const REMEMBER: Duration = Duration::from_secs(60 * 60);
/// How long an address stays open after the last lookup or connection. Longer than REMEMBER, for programs that look
/// a name up once and connect later.
const KEEP_UNUSED: Duration = Duration::from_secs(4 * 60 * 60);
/// Allowed addresses kept over a restart, so an update does not cut open calls and downloads.
const SAVED: &str = r"C:\ProgramData\ContentFilter\allowed-addresses.json";
struct Address {
    /// The name that was asked and the names it leads to, with spaces between.
    domains: HashMap<String, Instant>,
    filter: Option<u64>,
}

struct Gate {
    /// The filters belong to this session, so Windows removes them if the agent dies.
    engine: Option<WfpEngine>,
    addresses: Option<HashMap<IpAddr, Address>>,
    /// Full Internet Block: the permits are for this program alone.
    only_us: bool,
}

static GATE: Mutex<Gate> = Mutex::new(Gate { engine: None, addresses: None, only_us: false });

fn permit(engine: &WfpEngine, ip: IpAddr, only_us: bool, persistent: bool) -> Result<u64, Error> {
    let app = only_us.then(|| engine.get_app_id(&own_program())).transpose()?;
    let result = engine.add_filter(&permit_rule(&[host(ip)], app.as_slice(), persistent));
    if let Some(blob) = app {
        unsafe { WfpEngine::free_app_id(blob) };
    }
    result
}

/// Of all protocols only TCP, UDP and ICMP: GRE, ESP and the like carry tunnels.
fn permit_rule<'a>(net: &'a [Net; 1], apps: &'a [*mut FWP_BYTE_BLOB], persistent: bool) -> Filter<'a> {
    let v6 = net[0].0.is_ipv6();
    Filter {
        name: "Permit address from DNS",
        action: FWP_ACTION_PERMIT,
        weight: PERMITTED_ADDRESS,
        way: Way::Out,
        v6,
        nets: net,
        ports: &[],
        local_ports: &[],
        protocols: if v6 { &[6, 17, 58] } else { &[6, 17, 1] },
        apps,
        persistent,
    }
}

/// An open connection counts as a lookup of the site that was looked up last, so it is not cut.
fn renew(addresses: &mut HashMap<IpAddr, Address>, connected: impl IntoIterator<Item = IpAddr>) {
    for ip in connected {
        if let Some(seen) = addresses.get_mut(&ip).and_then(|address| address.domains.values_mut().max()) {
            *seen = Instant::now();
        }
    }
}

/// Whether these are exactly the filters with our numbers. Nobody can change a filter that is not kept on the
/// disk, only delete it and add another, which gets a new number.
fn are_only(found: &Installed, ours: impl Iterator<Item = u64>) -> bool {
    found.keys().copied().eq(ours.collect::<BTreeSet<_>>())
}

impl Gate {
    /// None if there are none yet, or Windows does not say.
    fn is_intact(&self) -> Option<bool> {
        let found = self.engine.as_ref()?.our_filters(false).ok()?;
        Some(are_only(&found, self.addresses.iter().flatten().filter_map(|(_, address)| address.filter)))
    }

    fn open(&mut self) -> Result<(), Error> {
        self.engine = None;
        let _ = WfpEngine::open()?.add_sublayer();
        let engine = WfpEngine::open_temporary()?;
        engine.transaction_begin()?;
        // Dropping the engine on an error also drops the unfinished transaction.
        engine.delete_filters(false)?;
        let only_us = self.only_us;
        for (ip, address) in self.addresses.get_or_insert_default() {
            address.filter = Some(permit(&engine, *ip, only_us, false)?);
        }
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

/// Installs the permits, or puts them back if they were changed. Called every few seconds.
/// Returns whether they are in place.
pub fn ensure(only_us: bool) -> bool {
    let connected = port::connected_to();
    let mut gate = GATE.lock().unwrap();
    renew(gate.addresses.get_or_insert_default(), connected.iter().map(|there| there.ip()));
    gate.forget_unused(|_, seen| seen.elapsed() < KEEP_UNUSED);
    let same = std::mem::replace(&mut gate.only_us, only_us) == only_us;
    let intact = gate.is_intact();
    if same && intact == Some(true) {
        return true;
    }
    match gate.open() {
        Ok(()) => info!("Connections limited to addresses from DNS"),
        Err(e) => {
            error!(%e, "Address filter is not in place, will retry");
            return false;
        }
    }
    drop(gate);
    if intact == Some(false) {
        warn!("Address permits had been changed, reinstalled");
        super::report_change("permits reinstalled");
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
    let Gate { engine, addresses, only_us } = &mut *gate;
    for &ip in ips {
        let address = addresses
            .get_or_insert_default()
            .entry(ip)
            .or_insert_with(|| Address { domains: HashMap::new(), filter: None });
        address.domains.insert(domain.to_string(), Instant::now());
        if address.filter.is_none() {
            if let Some(engine) = engine {
                match permit(engine, ip, *only_us, false) {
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

#[cfg(test)]
pub fn permits(ip: IpAddr) -> bool {
    GATE.lock().unwrap().addresses.as_ref().is_some_and(|addresses| addresses.contains_key(&ip))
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

/// Called when the service stops, which only SYSTEM can ask for.
pub fn save() {
    let mut gate = GATE.lock().unwrap();
    let only_us = gate.only_us;
    if gate.engine.is_some() {
        if let Err(e) = keep_permits(gate.addresses.get_or_insert_default(), only_us) {
            warn!(%e, "Open connections will be cut until the filter runs again");
        }
    }
    let saved = to_saved(gate.addresses.get_or_insert_default());
    let written = serde_json::to_vec(&saved).map_err(std::io::Error::from).and_then(|data| std::fs::write(SAVED, data));
    if let Err(e) = written {
        warn!(%e, "Could not keep the allowed addresses");
    }
}

/// Without these, an update would cut every open call and download. The next start replaces them.
fn keep_permits(addresses: &HashMap<IpAddr, Address>, only_us: bool) -> Result<(), Error> {
    let engine = WfpEngine::open()?;
    engine.transaction_begin()?;
    for ip in addresses.keys() {
        permit(&engine, *ip, only_us, true)?;
    }
    engine.transaction_commit()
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
    fn addresses_survive_a_restart_until_they_are_too_old() {
        let (fresh, old): (IpAddr, IpAddr) = ("203.0.113.7".parse().unwrap(), "203.0.113.8".parse().unwrap());
        let too_old = KEEP_UNUSED.as_secs() + 60;
        let kept = from_saved(vec![
            (fresh, "a.example".into(), now_unix() - 60),
            (fresh, "b.example".into(), now_unix() - too_old),
            (old, "c.example".into(), now_unix() - too_old),
        ]);
        assert_eq!(kept.len(), 1);
        let json = serde_json::to_vec(&to_saved(&kept)).unwrap();
        let again: Vec<SavedAddress> = serde_json::from_slice(&json).unwrap();
        assert_eq!((again.len(), again[0].0, again[0].1.as_str()), (1, fresh, "a.example"));
        assert!((59..=61).contains(&(now_unix() - again[0].2)));
    }

    #[test]
    fn an_address_is_forgotten_after_the_answer_was_and_an_open_connection_keeps_it() {
        assert!(REMEMBER * 2 <= KEEP_UNUSED && KEEP_UNUSED <= Duration::from_secs(4 * 60 * 60));
        let (used, unused): (IpAddr, IpAddr) = ("203.0.113.9".parse().unwrap(), "2001:db8::9".parse().unwrap());
        let ago = |seconds| now_unix() - seconds;
        let mut addresses = from_saved(vec![
            (used, "older.example".into(), ago(60)),
            (used, "newer.example".into(), ago(40)),
            (unused, "other.example".into(), ago(40)),
        ]);
        renew(&mut addresses, [used, "203.0.113.10".parse().unwrap()]);
        let mut fresh: Vec<_> = to_saved(&addresses).into_iter().filter(|(.., seen)| *seen > ago(20)).map(|(_, site, _)| site).collect();
        fresh.sort();
        assert_eq!((fresh, addresses.len()), (vec!["newer.example".to_string()], 2));
    }

    #[test]
    fn as_many_permits_as_ours_are_not_enough() {
        let found = |ids: &[u64]| ids.iter().map(|id| (*id, Vec::new())).collect::<Installed>();
        let ours = || [7, 3].into_iter();
        assert!(are_only(&found(&[3, 7]), ours()));
        assert!(!are_only(&found(&[3, 8]), ours()), "one of ours was replaced");
        assert!(!are_only(&found(&[3, 7, 8]), ours()) && !are_only(&found(&[3]), ours()));
    }

    #[test]
    fn a_permit_opens_no_protocol_that_carries_tunnels() {
        for (ip, protocols) in [("203.0.113.9", [6, 17, 1]), ("2001:db8::9", [6, 17, 58])] {
            let net = [host(ip.parse().unwrap())];
            let rule = permit_rule(&net, &[], false);
            assert_eq!((rule.protocols, rule.nets), (&protocols[..], &net[..]));
        }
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
