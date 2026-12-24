//! Whether the filter on this PC really filters. Used after an install, an update and a rollback.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use filter_release::MANIFEST;
use serde_json::Value;
use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER};
use windows_service::service::{ServiceAccess, ServiceState, ServiceStatus};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::{DOWNLOAD_BASE, SERVER};

/// The agent blocks these encrypted DNS names whatever the settings are, since 0.4.0. Several, because
/// a manager may have allowed one of them.
const ALWAYS_BLOCKED: [&str; 4] = ["dns.google", "cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com"];
/// The agent asks its servers for up to about 8 seconds before it says that none answered.
const DNS_TIMEOUT: Duration = Duration::from_secs(12);
const NETWORK_UNREACHABLE: i32 = 10051;
const NO_SUCH_SERVICE: i32 = 1060;
const AF_INET: u32 = 2;
/// The longest that one round of looking can count for: the PC may have slept meanwhile.
const LONGEST_ROUND: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    Blocking,
    WatchOnly,
    Paused,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Verdict {
    Working(Mode),
    /// It filters, but nothing on the internet answers. That can be the connection or the filter.
    NoInternet(Mode),
    /// The filter or its DNS server gives no answer at all, so no new site opens either.
    Silent(&'static str),
    Bad(&'static str),
}

/// How long to wait for something better than each verdict.
pub struct Limits {
    pub silent: Duration,
    pub bad: Duration,
    pub offline: Duration,
}

/// `hosts` are our server, which no setting can block, and the download host, which settings may block.
/// `lookup` is None when the DNS server gave no answer at all.
fn judge(
    status: Result<Value, Verdict>,
    watchdog_runs: bool,
    expected: impl Fn(&Value) -> Result<(), &'static str>,
    hosts: [Option<&str>; 2],
    lookup: impl Fn(&str) -> Option<Vec<Ipv4Addr>>,
    connects: impl Fn() -> bool,
) -> Verdict {
    const NO_DNS: Verdict = Verdict::Silent("its DNS server does not answer");
    let status = match status {
        Ok(status) => status,
        Err(verdict) => return verdict,
    };
    if let Err(why) = expected(&status) {
        return Verdict::Bad(why);
    }
    if !watchdog_runs {
        return Verdict::Bad("its second service is not running");
    }
    let mode = match (&status["watch_only"], &status["paused"]) {
        (Value::Bool(true), _) => Mode::WatchOnly,
        (_, Value::Bool(true)) => Mode::Paused,
        _ => Mode::Blocking,
    };
    if mode == Mode::Blocking {
        if has_problem(&status, "firewall") {
            return Verdict::Bad("its firewall rules are not in place");
        }
        let mut blocks = false;
        for name in ALWAYS_BLOCKED {
            let Some(answer) = lookup(name) else { return NO_DNS };
            blocks = answer == [Ipv4Addr::LOCALHOST];
            if blocks {
                break;
            }
        }
        if !blocks {
            return Verdict::Bad("it does not block a site that it must block");
        }
    }
    // The firewall lets only the agent out then, so its word counts and not a try of our own.
    let full_block = mode == Mode::Blocking && status["full_block"] == true;
    let connects = || if full_block { status["server_reached"] == true } else { connects() };
    let [server, download] = hosts;
    let mut found = server.is_none() && download.is_none();
    for name in [server, download].into_iter().flatten() {
        let Some(answer) = lookup(name) else { return NO_DNS };
        if answer.contains(&Ipv4Addr::LOCALHOST) {
            if Some(name) == server {
                return Verdict::Bad("it blocks its own server");
            }
        } else if !answer.is_empty() {
            found = true;
            break;
        }
    }
    if found && connects() { Verdict::Working(mode) } else { Verdict::NoInternet(mode) }
}

/// What the agent itself says is wrong. Versions before 0.5.0 say nothing.
pub fn has_problem(status: &Value, name: &str) -> bool {
    status["problems"].as_array().is_some_and(|all| all.iter().any(|problem| problem == name))
}

/// None if there is no such service.
pub fn service(name: &str) -> windows_service::Result<Option<ServiceStatus>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(name, ServiceAccess::QUERY_STATUS) {
        Ok(service) => service.query_status().map(Some),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(NO_SUCH_SERVICE) => Ok(None),
        Err(e) => Err(e),
    }
}

fn running(name: &str) -> Option<ServiceStatus> {
    service(name).ok().flatten().filter(|status| status.current_state == ServiceState::Running)
}

/// Numbers in one row of the table below.
const ROW: usize = size_of::<MIB_TCPROW_OWNER_PID>() / 4;

/// Process numbers of the programs that wait for connections on this address of this PC.
fn listeners(address: (Ipv4Addr, u16)) -> Vec<u32> {
    let mut size = 0;
    // The list can grow between two calls.
    for _ in 0..5 {
        let mut table = vec![0u32; (size as usize).div_ceil(4)];
        let data = (!table.is_empty()).then(|| table.as_mut_ptr().cast());
        if unsafe { GetExtendedTcpTable(data, &mut size, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) } != 0 {
            continue;
        }
        let Some((count, rows)) = table.split_first() else { break };
        let rows = rows.as_chunks::<ROW>().0.iter().take(*count as usize);
        // State, address and port here, address and port there, process.
        let here = |row: &&[u32; ROW]| (Ipv4Addr::from(row[1].to_ne_bytes()), u16::from_be(row[2] as u16)) == address;
        return rows.filter(here).map(|row| row[5]).collect();
    }
    Vec::new()
}

/// Any user can take the address while the agent restarts, and then answer in its place.
fn is_agent(listening: &[u32], agent: Option<u32>) -> bool {
    agent.is_some_and(|agent| !listening.is_empty() && listening.iter().all(|pid| *pid == agent))
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

/// The IPv4 addresses in a reply to a query of `asked` bytes. Stops at the first malformed record.
fn addresses(asked: usize, reply: &[u8]) -> Vec<Ipv4Addr> {
    let after_name = |mut at: usize| loop {
        match *reply.get(at)? {
            0 => return Some(at + 1),
            n if n & 0xC0 == 0xC0 => return Some(at + 2),
            n => at += 1 + n as usize,
        }
    };
    let (mut found, mut at) = (Vec::new(), asked);
    for _ in 0..reply.get(6..8).map_or(0, |n| u16::from_be_bytes([n[0], n[1]])) {
        let Some(start) = after_name(at) else { break };
        let Some(head) = reply.get(start..start + 10) else { break };
        at = start + 10 + u16::from_be_bytes([head[8], head[9]]) as usize;
        let Some(data) = reply.get(start + 10..at) else { break };
        if let ([0, 1], Ok(ip)) = (&head[..2], <[u8; 4]>::try_from(data)) {
            found.push(ip.into());
        }
    }
    found
}

fn ask(server: (Ipv4Addr, u16), name: &str, timeout: Duration) -> Option<Vec<Ipv4Addr>> {
    let query = dns_query(std::process::id() as u16, name);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    socket.connect(server).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.send(&query).ok()?;
    let mut reply = [0u8; 4096];
    let len = socket.recv(&mut reply).ok()?;
    let reply = &reply[..len];
    (len >= query.len() && reply[..2] == query[..2]).then(|| addresses(query.len(), reply))
}

/// None for an address, which needs no lookup. Test builds use one.
fn host(url: &str) -> Option<&str> {
    let host = url.split_once("://")?.1.split(['/', ':']).next()?;
    host.parse::<IpAddr>().is_err().then_some(host)
}

fn client() -> Option<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).no_proxy().build().ok()
}

/// What the agent on this PC says about itself.
pub fn status() -> Result<Value, Verdict> {
    let ask = || {
        let reply = client()?.get("http://127.0.0.1/api/pause-status").send().ok()?;
        reply.error_for_status().ok()?.json().ok()
    };
    let answer = ask();
    let listening = listeners((Ipv4Addr::LOCALHOST, 80));
    if !listening.is_empty() && !is_agent(&listening, running("ContentFilterAgent").and_then(|s| s.process_id)) {
        return Err(Verdict::Bad("another program uses the filter's address"));
    }
    answer.filter(|_| !listening.is_empty()).ok_or(Verdict::Silent("the filter does not answer"))
}

pub fn check(expected: impl Fn(&Value) -> Result<(), &'static str>) -> Verdict {
    let connects = || {
        // Any reply will do: it came through the filter's DNS and firewall.
        let reached = |url: &str| client().is_some_and(|c| c.get(url).send().is_ok());
        reached(SERVER) || reached(&format!("{DOWNLOAD_BASE}/{MANIFEST}"))
    };
    let lookup = |name: &str| ask((Ipv4Addr::LOCALHOST, 53), name, DNS_TIMEOUT);
    judge(status(), running("ContentFilterWatchdog").is_some(), expected, [host(SERVER), host(DOWNLOAD_BASE)], lookup, connects)
}

/// This PC is on no network at all. A firewall rule gives another error, so a filter that blocks
/// everything does not count as that.
pub fn no_network() -> bool {
    let result = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("1.1.1.1:53"));
    result.is_err_and(|e| e.raw_os_error() == Some(NETWORK_UNREACHABLE))
}

/// Looks until the filter works or a limit is reached.
pub fn wait(begun: Instant, limits: &Limits, look: impl FnMut() -> Verdict) -> Verdict {
    settle(limits, look, || begun.elapsed(), thread::sleep)
}

fn settle(
    limits: &Limits,
    mut look: impl FnMut() -> Verdict,
    elapsed: impl Fn() -> Duration,
    sleep: impl Fn(Duration),
) -> Verdict {
    let (mut waited, mut seen_at) = (Duration::ZERO, Duration::ZERO);
    let mut bad_in_a_row = 0;
    loop {
        sleep(Duration::from_secs(3));
        let mut last = look();
        if matches!(last, Verdict::Working(_) | Verdict::NoInternet(_)) {
            bad_in_a_row = 0;
            // Twice, so a version that starts and then stops does not count.
            sleep(Duration::from_secs(15));
            last = look();
        }
        let now = elapsed();
        waited += now.saturating_sub(seen_at).min(LONGEST_ROUND);
        seen_at = now;
        let limit = match last {
            Verdict::Working(_) => return last,
            Verdict::NoInternet(_) => {
                bad_in_a_row = 0;
                limits.offline
            }
            Verdict::Silent(_) | Verdict::Bad(_) => {
                bad_in_a_row += 1;
                if matches!(last, Verdict::Silent(_)) { limits.silent } else { limits.bad }
            }
        };
        if waited >= limit && bad_in_a_row != 1 {
            return last;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::Cell;

    const REAL: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const HOSTS: [Option<&str>; 2] = [Some("server.example"), Some("download.example")];

    fn look(status: Value, lookup: impl Fn(&str) -> Option<Vec<Ipv4Addr>>, connects: bool) -> Verdict {
        judge(Ok(status), true, |_| Ok(()), HOSTS, lookup, || connects)
    }

    fn filtering(name: &str) -> Option<Vec<Ipv4Addr>> {
        Some(vec![if ALWAYS_BLOCKED.contains(&name) { Ipv4Addr::LOCALHOST } else { REAL }])
    }

    #[test]
    fn a_version_that_answers_but_does_not_filter_is_not_healthy() {
        let on = || json!({"paused": false, "watch_only": false});
        assert_eq!(look(on(), filtering, true), Verdict::Working(Mode::Blocking));
        assert!(matches!(look(on(), |_| Some(vec![REAL]), true), Verdict::Bad(_)), "lets everything through");
        assert!(matches!(look(on(), |_| Some(vec![Ipv4Addr::LOCALHOST]), true), Verdict::Bad(_)), "blocks everything");
        assert!(matches!(look(on(), |_| None, true), Verdict::Silent(_)), "no DNS");
        assert_eq!(judge(Err(Verdict::Silent("x")), true, |_| Ok(()), HOSTS, filtering, || true), Verdict::Silent("x"));
        assert_eq!(judge(Ok(on()), true, |_| Err("other"), HOSTS, filtering, || true), Verdict::Bad("other"));
        let without_watchdog = judge(Ok(on()), false, |_| Ok(()), HOSTS, filtering, || true);
        assert_eq!(without_watchdog, Verdict::Bad("its second service is not running"));
        // Version 0.4.0 does not know watch-only mode.
        assert_eq!(look(json!({"paused": false}), filtering, true), Verdict::Working(Mode::Blocking));
    }

    #[test]
    fn the_check_fits_the_mode_and_the_settings() {
        let open = |_: &str| Some(vec![REAL]);
        assert_eq!(look(json!({"watch_only": true, "paused": false}), open, true), Verdict::Working(Mode::WatchOnly));
        assert_eq!(look(json!({"watch_only": false, "paused": true}), open, true), Verdict::Working(Mode::Paused));
        // Allowed sites only, or no-internet hours: everything but our server is blocked.
        let strict = |name: &str| Some(vec![if name == "server.example" { REAL } else { Ipv4Addr::LOCALHOST }]);
        assert_eq!(look(json!({}), strict, true), Verdict::Working(Mode::Blocking));
        // The manager allowed one of the names.
        let one_allowed = |name: &str| if name == ALWAYS_BLOCKED[0] { open(name) } else { filtering(name) };
        assert_eq!(look(json!({}), one_allowed, true), Verdict::Working(Mode::Blocking));
    }

    #[test]
    fn during_full_internet_block_the_agent_says_whether_it_is_online() {
        let only_server = |name: &str| Some(vec![if name == "server.example" { REAL } else { Ipv4Addr::LOCALHOST }]);
        let on = |reached: bool, paused: bool| json!({"full_block": true, "server_reached": reached, "paused": paused});
        assert_eq!(look(on(true, false), only_server, false), Verdict::Working(Mode::Blocking), "a good update would be undone");
        assert_eq!(look(on(false, false), only_server, true), Verdict::NoInternet(Mode::Blocking));
        assert_eq!(look(on(true, true), only_server, false), Verdict::NoInternet(Mode::Paused));
    }

    #[test]
    fn no_internet_is_not_the_same_as_not_filtering() {
        let offline = |name: &str| if ALWAYS_BLOCKED.contains(&name) { filtering(name) } else { Some(vec![]) };
        assert_eq!(look(json!({}), offline, false), Verdict::NoInternet(Mode::Blocking));
        assert_eq!(look(json!({}), filtering, false), Verdict::NoInternet(Mode::Blocking), "the firewall lets nothing out");
        assert!(matches!(look(json!({}), |_| Some(vec![]), false), Verdict::Bad(_)), "must block without internet too");
    }

    #[test]
    fn waits_longer_for_the_internet_than_for_the_filter() {
        let run = |verdicts: &[Verdict], slept: u64| {
            let (clock, n) = (Cell::new(Duration::ZERO), Cell::new(0));
            let look = || {
                n.set(n.get() + 1);
                if n.get() == 2 {
                    clock.set(clock.get() + Duration::from_secs(slept));
                }
                verdicts[(n.get() - 1).min(verdicts.len() - 1)]
            };
            let limits = Limits { silent: Duration::from_secs(60), bad: Duration::from_secs(90), offline: Duration::from_secs(300) };
            (settle(&limits, look, || clock.get(), |d| clock.set(clock.get() + d)), clock.get().as_secs())
        };
        let (good, bad, offline) = (Verdict::Working(Mode::Blocking), Verdict::Bad("x"), Verdict::NoInternet(Mode::Blocking));
        assert_eq!(run(&[bad, good], 0), (good, 21));
        assert_eq!(run(&[good, bad], 0), (bad, 90), "it started and then stopped");
        assert_eq!(run(&[bad], 0), (bad, 90));
        assert_eq!(run(&[Verdict::Silent("x")], 0), (Verdict::Silent("x"), 60), "no answer means no internet either");
        assert_eq!(run(&[offline], 0), (offline, 306));
        assert_eq!(run(&[offline, offline, offline, good], 0), (good, 36));

        // An hour of sleep counts as one minute at most.
        assert_eq!(run(&[bad, bad, bad, good], 3600), (good, 3600 + 27));
        assert_eq!(run(&[offline, offline, bad, good], 3600), (good, 3600 + 39));
        // One bad look after a long wait for the internet does not end it, and two do.
        let after_long = |rest: &[Verdict]| [&[offline; 20][..], rest].concat();
        assert_eq!(run(&after_long(&[bad, good]), 0).0, good);
        assert_eq!(run(&after_long(&[bad, bad, good]), 0), (bad, 186));
    }

    #[test]
    fn what_the_agent_says_is_wrong_counts() {
        let on = |mode: &str| json!({"watch_only": mode == "watch", "paused": mode == "paused", "problems": ["lists", "firewall"]});
        assert_eq!(look(on(""), filtering, true), Verdict::Bad("its firewall rules are not in place"));
        let open = |_: &str| Some(vec![REAL]);
        assert_eq!(look(on("watch"), open, true), Verdict::Working(Mode::WatchOnly));
        assert_eq!(look(on("paused"), open, true), Verdict::Working(Mode::Paused));
        for problems in [json!([]), json!(["lists", "settings_not_saved", "pages"]), Value::Null] {
            assert_eq!(look(json!({"problems": problems}), filtering, true), Verdict::Working(Mode::Blocking));
        }
    }

    #[test]
    fn only_the_agent_itself_may_answer_for_it() {
        assert!(is_agent(&[7], Some(7)));
        assert!(!is_agent(&[8], Some(7)) && !is_agent(&[7, 8], Some(7)), "another program shares the address");
        assert!(!is_agent(&[7], None) && !is_agent(&[], Some(7)));

        let here = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = here.local_addr().unwrap().port();
        assert_eq!(listeners((Ipv4Addr::LOCALHOST, port)), [std::process::id()]);
        assert!(listeners((Ipv4Addr::new(127, 0, 0, 2), port)).is_empty());
    }

    #[test]
    fn asks_windows_about_services() {
        assert!(service("ShalomKarrNoSuchService").unwrap().is_none());
        assert!(running("EventLog").is_some_and(|s| s.process_id.is_some()));
        assert!(running("ShalomKarrNoSuchService").is_none());
    }

    #[test]
    fn reads_the_answers_of_a_dns_server() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let answering = thread::spawn(move || {
            let mut query = [0u8; 512];
            let (len, from) = server.recv_from(&mut query).unwrap();
            let mut reply = query[..len].to_vec();
            (reply[2], reply[7]) = (0x81, 2);
            // An alias, then its address.
            reply.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 3, 1, b'a', 0]);
            reply.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            server.send_to(&reply, from).unwrap();
            (query[..len].to_vec(), reply)
        });
        let found = ask((Ipv4Addr::LOCALHOST, port), "dns.google", Duration::from_secs(5));
        assert_eq!(found, Some(vec![Ipv4Addr::LOCALHOST]));
        let (query, reply) = answering.join().unwrap();
        assert_eq!(query[12..], *b"\x03dns\x06google\0\0\x01\0\x01");
        assert!(addresses(query.len(), &reply[..reply.len() - 1]).is_empty(), "cut off");
        assert_eq!(ask((Ipv4Addr::LOCALHOST, port), "dns.google", Duration::from_millis(200)), None);
    }

    #[test]
    fn the_agent_blocks_these_names_in_its_own_code() {
        let agent = include_str!("../../agent/src/dns/blocklist.rs");
        let list = agent.split_once("const ENCRYPTED_DNS").unwrap().1.split_once("];").unwrap().0;
        assert!(ALWAYS_BLOCKED.iter().all(|name| list.contains(&format!("\"{name}\""))));
    }

    #[test]
    fn finds_the_host_of_an_address() {
        assert_eq!(host("https://filter.example/a/b"), Some("filter.example"));
        assert_eq!(host("http://filter.example:8787"), Some("filter.example"));
        assert_eq!(host("http://10.0.2.2:8787/x"), None);
    }
}
