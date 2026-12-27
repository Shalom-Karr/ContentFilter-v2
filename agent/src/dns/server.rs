use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::dns::blocklist::{BlockedDomainCache, BlocklistManager};
use crate::dns::netcfg::{self, Networks};
use crate::pause::PauseManager;

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);
/// How long to wait before also asking the next server.
const PATIENCE: Duration = Duration::from_millis(700);
const AVOID_SILENT: Duration = Duration::from_secs(30);
/// How long a name that does not exist may take longer, to ask the network's own server too.
const NETWORK_PATIENCE: Duration = Duration::from_millis(300);
/// For names that only the network's own server is asked for.
const OWNER_PATIENCE: Duration = Duration::from_secs(2);
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NO_SUCH_NAME: u8 = 3;
const RCODE_REFUSED: u8 = 5;

const fn server(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), 53)
}

/// OpenDNS FamilyShield: another company, for when the usual family service cannot be reached.
const FAMILY_SPARE: SocketAddr = server(208, 67, 222, 123);
/// Answer without any filtering of their own, unlike the family services.
const PLAIN_UPSTREAM: [SocketAddr; 4] = [server(1, 1, 1, 1), server(1, 0, 0, 1), server(9, 9, 9, 10), server(8, 8, 8, 8)];

static SILENT: Mutex<Vec<(SocketAddr, Instant)>> = Mutex::new(Vec::new());
const MAX_DNS_PACKET: usize = 4096;

const DNS_HEADER_LEN: usize = 12;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_SVCB: u16 = 64;
const DNS_TYPE_HTTPS: u16 = 65;
const DNS_CLASS_IN: u16 = 1;

pub struct DnsServer {
    bind_addr: SocketAddr,
    upstream_primary: SocketAddr,
    upstream_secondary: SocketAddr,
    blocklist: Arc<BlocklistManager>,
    blocked_cache: Arc<BlockedDomainCache>,
    pause: Arc<PauseManager>,
    shutdown: watch::Receiver<bool>,
}

impl DnsServer {
    pub fn new(
        bind_addr: SocketAddr,
        upstream: &str,
        blocklist: Arc<BlocklistManager>,
        pause: Arc<PauseManager>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self::with_cache(bind_addr, upstream, blocklist, Arc::new(BlockedDomainCache::new()), pause, shutdown)
    }

    pub fn with_cache(
        bind_addr: SocketAddr,
        upstream: &str,
        blocklist: Arc<BlocklistManager>,
        blocked_cache: Arc<BlockedDomainCache>,
        pause: Arc<PauseManager>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let primary: SocketAddr = format!("{upstream}:53")
            .parse()
            .unwrap_or_else(|_| "1.1.1.3:53".parse().unwrap());
        let secondary: SocketAddr = "1.0.0.3:53".parse().unwrap();
        Self {
            bind_addr,
            upstream_primary: primary,
            upstream_secondary: secondary,
            blocklist,
            blocked_cache,
            pause,
            shutdown,
        }
    }

    pub async fn run(&self) -> std::io::Result<()> {
        let udp = UdpSocket::bind(self.bind_addr).await?;
        let tcp = TcpListener::bind(self.bind_addr).await?;
        info!(addr = %self.bind_addr, "DNS server listening");

        let blocklist = self.blocklist.clone();
        let blocked_cache = self.blocked_cache.clone();
        let pause = self.pause.clone();
        let primary = self.upstream_primary;
        let secondary = self.upstream_secondary;
        let mut shutdown_udp = self.shutdown.clone();
        let udp_handle = tokio::spawn(async move {
            run_udp(udp, blocklist, blocked_cache, pause, primary, secondary, &mut shutdown_udp).await;
        });

        let blocklist = self.blocklist.clone();
        let blocked_cache = self.blocked_cache.clone();
        let pause = self.pause.clone();
        let primary = self.upstream_primary;
        let secondary = self.upstream_secondary;
        let mut shutdown_tcp = self.shutdown.clone();
        let tcp_handle = tokio::spawn(async move {
            run_tcp(tcp, blocklist, blocked_cache, pause, primary, secondary, &mut shutdown_tcp).await;
        });

        tokio::select! {
            _ = udp_handle => {},
            _ = tcp_handle => {},
        }
        Ok(())
    }
}

async fn run_udp(
    socket: UdpSocket,
    blocklist: Arc<BlocklistManager>,
    blocked_cache: Arc<BlockedDomainCache>,
    pause: Arc<PauseManager>,
    primary: SocketAddr,
    secondary: SocketAddr,
    shutdown: &mut watch::Receiver<bool>,
) {
    let socket = Arc::new(socket);
    let mut buf = vec![0u8; MAX_DNS_PACKET];

    loop {
        tokio::select! {
            result = socket.recv_from(&mut buf) => {
                match result {
                    Ok((len, src)) => {
                        let packet = buf[..len].to_vec();
                        let sock = socket.clone();
                        let bl = blocklist.clone();
                        let bc = blocked_cache.clone();
                        let pm = pause.clone();
                        tokio::spawn(async move {
                            match handle_query(&packet, &bl, &bc, &pm, primary, secondary).await {
                                Ok(response) => {
                                    if let Err(e) = sock.send_to(&response, src).await {
                                        error!(error = %e, "UDP send failed");
                                    }
                                }
                                Err(e) => {
                                    error!(error = %e, "Failed to handle DNS query");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        error!(error = %e, "UDP recv failed");
                    }
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("DNS UDP shutting down");
                    return;
                }
            }
        }
    }
}

async fn run_tcp(
    listener: TcpListener,
    blocklist: Arc<BlocklistManager>,
    blocked_cache: Arc<BlockedDomainCache>,
    pause: Arc<PauseManager>,
    primary: SocketAddr,
    secondary: SocketAddr,
    shutdown: &mut watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            result = listener.accept() => {
                match result {
                    Ok((stream, peer)) => {
                        let bl = blocklist.clone();
                        let bc = blocked_cache.clone();
                        let pm = pause.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_tcp_client(stream, peer, &bl, &bc, &pm, primary, secondary).await {
                                error!(peer = %peer, error = %e, "TCP client error");
                            }
                        });
                    }
                    Err(e) => {
                        error!(error = %e, "TCP accept failed");
                    }
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("DNS TCP shutting down");
                    return;
                }
            }
        }
    }
}

async fn handle_tcp_client(
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    blocklist: &BlocklistManager,
    blocked_cache: &BlockedDomainCache,
    pause: &PauseManager,
    primary: SocketAddr,
    secondary: SocketAddr,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    loop {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).await.is_err() {
            return Ok(());
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if !(DNS_HEADER_LEN..=MAX_DNS_PACKET).contains(&msg_len) {
            return Ok(());
        }

        let mut msg = vec![0u8; msg_len];
        stream.read_exact(&mut msg).await?;

        let response = handle_query(&msg, blocklist, blocked_cache, pause, primary, secondary)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        let resp_len = (response.len() as u16).to_be_bytes();
        stream.write_all(&resp_len).await?;
        stream.write_all(&response).await?;
        debug!(peer = %peer, "TCP query handled");
    }
}

async fn handle_query(
    packet: &[u8],
    blocklist: &BlocklistManager,
    blocked_cache: &BlockedDomainCache,
    pause: &PauseManager,
    primary: SocketAddr,
    secondary: SocketAddr,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    answer_query(packet, blocklist, blocked_cache, pause, primary, secondary, &netcfg::networks()).await
}

async fn answer_query(
    packet: &[u8],
    blocklist: &BlocklistManager,
    blocked_cache: &BlockedDomainCache,
    pause: &PauseManager,
    primary: SocketAddr,
    secondary: SocketAddr,
    networks: &Networks,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if packet.len() < DNS_HEADER_LEN {
        return Err("Packet too short".into());
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let (domain, qtype, _qclass, question_end) = parse_question(packet)?;

    debug!(domain = %domain, "DNS query");

    // Firefox turns its own encrypted DNS off when this name has no address.
    if domain.eq_ignore_ascii_case("use-application-dns.net") {
        return Ok(build_empty_response(packet, id, question_end));
    }

    let paused = pause.is_paused().await;
    let watching = blocklist.is_watching();
    if watching && !paused {
        if let Some(category) = blocklist.is_blocked(&domain) {
            if blocked_cache.record_watched(&domain) {
                if let Some(l) = crate::logging::logger() {
                    l.log_would_block("would_block", &domain, &format!("{category:?}"));
                }
            }
        }
    }
    let lifted = paused || watching;
    // A name with an IPv4 address inside the network can have a public IPv6 one. Windows would take "no such name" as
    // the answer for both.
    let not_inside = |found: &Found| match found {
        Found::Public if qtype != DNS_TYPE_A => build_empty_response(packet, id, question_end),
        _ => build_error_response(packet, id, question_end, RCODE_NO_SUCH_NAME),
    };
    let mut upstream = if !lifted && blocklist.wants_family_dns(&domain) {
        vec![primary, secondary, FAMILY_SPARE]
    } else {
        PLAIN_UPSTREAM.to_vec()
    };
    // Some hotels, schools and sign-in pages allow only their own server. Our lists still apply to its answers.
    upstream.extend(&networks.given);
    if !lifted {
        // A printer. Such a name is asked only inside the house, and must not lead out of it.
        if blocklist.is_closed() && netcfg::is_never_public(&domain) {
            let servers = networks.owner(&domain).filter(|_| !finds_a_proxy(&domain)).map(|owner| owner.servers).unwrap_or_default();
            let found = ask_network(packet, &servers, OWNER_PATIENCE, |name| !netcfg::is_never_public(name)).await;
            return Ok(match found {
                Found::Reply(reply) => reply,
                // Never the block page's address: Windows would stop looking for the printer in other ways.
                other => not_inside(&other),
            });
        }
        if let Some(category) = blocklist.is_blocked(&domain) {
            info!(domain = %domain, category = ?category, "Blocked");
            // Every program here keeps looking for the internet, and a list of all that would hide the rest.
            if blocked_cache.record(&domain, category) && category != crate::config::FilterCategory::FullBlock {
                if let Some(l) = crate::logging::logger() {
                    l.log_dns_query(&domain, &qtype.to_string(), &format!("{category:?}"), true);
                }
            }
            return Ok(build_blocked_response(packet, id, question_end));
        }
        if let Some(host) = blocklist.safe_host(&domain) {
            let mut answer = build_empty_response(packet, id, question_end);
            if qtype == DNS_TYPE_A || qtype == DNS_TYPE_AAAA {
                let reply = forward_upstream(&build_query(id, host, qtype), &upstream).await;
                answer[3] |= reply[3] & RCODE_SERVFAIL;
                let addresses = answer_addresses(&reply);
                crate::wfp::gate::allow(host, &addresses);
                addresses.into_iter().for_each(|ip| add_address(&mut answer, ip));
            }
            return Ok(answer);
        }
    }

    // These records carry the key with which a browser hides a site's name (ECH), and nothing needs them. Also during
    // a pause, because browsers would go on using the key after it.
    if matches!(qtype, DNS_TYPE_SVCB | DNS_TYPE_HTTPS) {
        return Ok(build_empty_response(packet, id, question_end));
    }

    debug!(domain = %domain, "Forwarding upstream");
    let why_blocked = |name: &str| blocklist.why_not_led_to(&domain, name);
    let blocked = |name: &str| !lifted && why_blocked(name).is_some();
    let owner = networks.owner(&domain);
    let found = match &owner {
        None => Found::Public,
        Some(_) if finds_a_proxy(&domain) => Found::NoSuchName,
        Some(owner) if owner.servers.is_empty() => Found::NoSuchName,
        Some(owner) => ask_network(packet, &owner.servers, OWNER_PATIENCE, &blocked).await,
    };
    let mut response = match found {
        Found::Reply(reply) => reply,
        Found::Public if owner.is_none_or(|owner| owner.may_be_public) => {
            let reply = forward_upstream(packet, &upstream).await;
            if reply[3] & 0x0F != RCODE_NO_SUCH_NAME || finds_a_proxy(&domain) {
                reply
            } else {
                match ask_network(packet, &networks.all_servers(), NETWORK_PATIENCE, &blocked).await {
                    Found::Reply(known) => {
                        debug!(domain = %domain, "Known only to the network's own server");
                        known
                    }
                    found @ Found::Public => not_inside(&found),
                    _ => reply,
                }
            }
        }
        Found::Silent => build_error_response(packet, id, question_end, RCODE_SERVFAIL),
        found => not_inside(&found),
    };
    limit_remembering(&mut response);
    let addresses = answer_addresses(&response);
    if names_this_pc(&addresses) {
        warn!(domain = %domain, "Refused an answer that points at this PC");
        return Ok(build_empty_response(packet, id, question_end));
    }
    // An allowed name can be only another name for a blocked site.
    let targets = cname_targets(&response);
    if let Some((target, category)) = targets.iter().find_map(|name| Some((name, why_blocked(name)?))) {
        if !lifted {
            info!(domain = %domain, target = %target, category = ?category, "Blocked, because of where it leads");
            if blocked_cache.record(&domain, category) {
                if let Some(l) = crate::logging::logger() {
                    l.log_dns_query(&domain, &qtype.to_string(), &format!("{category:?}"), true);
                }
            }
            return Ok(build_blocked_response(packet, id, question_end));
        }
        if watching && !paused && blocked_cache.record_watched(&domain) {
            if let Some(l) = crate::logging::logger() {
                l.log_would_block("would_block", &domain, &format!("{category:?}"));
            }
        }
    }
    let path = [std::slice::from_ref(&domain), &targets].concat().join(" ");
    crate::wfp::gate::allow(&path, &addresses);
    // The rules can have become stricter while the answer was on its way. Looked at after the permit: of a change that
    // comes later still, `forget_old_answers` takes the permit back.
    let lifted_now = pause.is_paused().await || blocklist.is_watching();
    if !lifted_now && (lifted || blocklist.is_blocked(&domain).is_some() || targets.iter().any(|name| why_blocked(name).is_some())) {
        crate::wfp::gate::recheck(|opened| opened == path);
        return Box::pin(answer_query(packet, blocklist, blocked_cache, pause, primary, secondary, networks)).await;
    }
    Ok(response)
}

/// A website could otherwise give its own name this PC's address and talk to the pages we serve here.
fn names_this_pc(addresses: &[IpAddr]) -> bool {
    addresses.iter().any(|ip| ip.to_canonical().is_loopback())
}

/// Browsers look for a proxy server under this name, and nobody here should be able to give them one.
fn finds_a_proxy(domain: &str) -> bool {
    domain.split('.').next().is_some_and(|first| first.eq_ignore_ascii_case("wpad"))
}

enum Found {
    Reply(Vec<u8>),
    /// The name leads out of the network, so only the public servers may answer for it.
    Public,
    NoSuchName,
    Silent,
}

/// Asks the network's own servers, for a printer or an office server. Whoever controls the router controls
/// these answers, so none may lead out of the network: our firewall opens every address we hand out.
async fn ask_network(query: &[u8], servers: &[SocketAddr], patience: Duration, blocked: impl Fn(&str) -> bool) -> Found {
    let mut asks = tokio::task::JoinSet::new();
    for &server in servers {
        let query = query.to_vec();
        asks.spawn(async move { ask(&query, server).await });
    }
    let mut deadline = tokio::time::Instant::now() + patience;
    let mut found = Found::Silent;
    while let Ok(Some(done)) = tokio::time::timeout_at(deadline, asks.join_next()).await {
        let Ok(Ok(reply)) = done else { continue };
        // One server that is down must not hold up what another one said.
        deadline = deadline.min(tokio::time::Instant::now() + NETWORK_PATIENCE);
        let answers = reply[6..8] != [0, 0];
        match (check_network_reply(reply, &blocked), &found) {
            (Found::Reply(reply), _) if answers => return Found::Reply(reply),
            // The name exists without this type of record. Another network may still know more.
            (Found::Reply(reply), _) => found = Found::Reply(reply),
            (Found::Public, Found::Silent | Found::NoSuchName) => found = Found::Public,
            (Found::NoSuchName, Found::Silent) => found = Found::NoSuchName,
            _ => {}
        }
    }
    found
}

fn check_network_reply(reply: Vec<u8>, blocked: impl Fn(&str) -> bool) -> Found {
    let count = (6..12).step_by(2).map(|n| u16::from_be_bytes([reply[n], reply[n + 1]]) as usize).sum();
    let records = records(&reply, count);
    let allowed = |(kind, data): &(u16, Range<usize>)| {
        *kind != DNS_TYPE_CNAME || read_domain_name(&reply, data.start).is_ok_and(|(name, _)| !blocked(&name))
    };
    let inside = |(kind, data): &(u16, Range<usize>)| match *kind {
        DNS_TYPE_A | DNS_TYPE_AAAA => address(*kind, &reply[data.clone()]).is_some_and(is_private),
        // These can carry addresses too.
        DNS_TYPE_SVCB | DNS_TYPE_HTTPS => false,
        _ => true,
    };
    if reply[3] & 0x0F != 0 || records.len() != count || !records.iter().all(allowed) {
        Found::NoSuchName
    } else if records.iter().all(inside) {
        Found::Reply(reply)
    } else {
        Found::Public
    }
}

pub(super) fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_private() || (ip.octets()[0] == 100 && ip.octets()[1] & 0xC0 == 64),
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

/// Looks up the servers the filter itself downloads from. The PC's own rules must not stop its updates:
/// with "Allowed sites only" on, our DNS server would refuse these names.
struct OwnLookups;

impl reqwest::dns::Resolve for OwnLookups {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addresses = own_lookup(name.as_str()).await;
            if addresses.is_empty() {
                return Err(format!("{} could not be found", name.as_str()).into());
            }
            Ok(Box::new(addresses.into_iter().map(|ip| SocketAddr::new(ip, 0))) as reqwest::dns::Addrs)
        })
    }
}

async fn own_lookup(host: &str) -> Vec<IpAddr> {
    let mut upstream = PLAIN_UPSTREAM.to_vec();
    upstream.extend(netcfg::networks().given);
    let (a, aaaa) = (build_query(rand::random(), host, DNS_TYPE_A), build_query(rand::random(), host, DNS_TYPE_AAAA));
    let (a, aaaa) = tokio::join!(forward_upstream(&a, &upstream), forward_upstream(&aaaa, &upstream));
    let addresses = [answer_addresses(&a), answer_addresses(&aaaa)].concat();
    crate::wfp::gate::allow(host, &addresses);
    addresses
}

/// For everything the filter downloads.
pub fn download_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder().timeout(timeout).dns_resolver(Arc::new(OwnLookups)).build().unwrap_or_default()
}

// --- DNS wire format ---

fn parse_question(
    packet: &[u8],
) -> Result<(String, u16, u16, usize), Box<dyn std::error::Error + Send + Sync>> {
    let (domain, offset) = read_domain_name(packet, DNS_HEADER_LEN)?;
    if offset + 4 > packet.len() {
        return Err("Question section truncated".into());
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    Ok((domain, qtype, qclass, offset + 4))
}

fn read_domain_name(
    packet: &[u8],
    start: usize,
) -> Result<(String, usize), Box<dyn std::error::Error + Send + Sync>> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos: Option<usize> = None;
    let mut jumps = 0;

    loop {
        if pos >= packet.len() {
            return Err("Domain name extends past packet".into());
        }
        let len_byte = packet[pos];

        if len_byte == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }

        if len_byte & 0xC0 == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("Compression pointer truncated".into());
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = ((len_byte as usize & 0x3F) << 8) | packet[pos + 1] as usize;
            if ptr >= packet.len() {
                return Err("Compression pointer out of range".into());
            }
            jumps += 1;
            if jumps > 10 {
                return Err("Too many compression jumps".into());
            }
            pos = ptr;
            continue;
        }

        let label_len = len_byte as usize;
        pos += 1;
        if pos + label_len > packet.len() {
            return Err("Label extends past packet".into());
        }
        let label = std::str::from_utf8(&packet[pos..pos + label_len])
            .map_err(|_| "Invalid UTF-8 in label")?;
        labels.push(label.to_string());
        pos += label_len;
    }

    let domain = labels.join(".");
    Ok((domain, end_pos.unwrap_or(pos)))
}

fn encode_domain_name(domain: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in domain.split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// The type of each record after the question, and where its data is. Stops at the first malformed one.
fn records(packet: &[u8], count: usize) -> Vec<(u16, Range<usize>)> {
    let mut found = Vec::new();
    let Ok((_, _, _, mut pos)) = parse_question(packet) else { return found };
    for _ in 0..count {
        let Ok((_, header)) = read_domain_name(packet, pos) else { break };
        let Some(fixed) = packet.get(header..header + 10) else { break };
        let start = header + 10;
        pos = start + u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        if pos > packet.len() {
            break;
        }
        found.push((u16::from_be_bytes([fixed[0], fixed[1]]), start..pos));
    }
    found
}

fn address(kind: u16, data: &[u8]) -> Option<IpAddr> {
    match kind {
        DNS_TYPE_A => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
        DNS_TYPE_AAAA => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
        _ => None,
    }
}

/// Programs must ask again while the firewall still has the address open.
fn limit_remembering(packet: &mut [u8]) {
    let longest = crate::wfp::gate::REMEMBER.as_secs() as u32;
    let count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    for (_, data) in records(packet, count) {
        // The time stands before the length of the data.
        let time = &mut packet[data.start - 6..data.start - 2];
        let seconds = longest.min(u32::from_be_bytes([time[0], time[1], time[2], time[3]]));
        time.copy_from_slice(&seconds.to_be_bytes());
    }
}

/// The names an answer goes through to its addresses.
fn cname_targets(packet: &[u8]) -> Vec<String> {
    let count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let names = records(packet, count).into_iter().filter(|(kind, _)| *kind == DNS_TYPE_CNAME);
    names.filter_map(|(_, data)| read_domain_name(packet, data.start).ok().map(|(name, _)| name)).collect()
}

/// The A and AAAA records in a reply.
fn answer_addresses(packet: &[u8]) -> Vec<IpAddr> {
    let count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    records(packet, count).into_iter().filter_map(|(kind, data)| address(kind, &packet[data])).collect()
}

fn build_empty_response(query: &[u8], id: u16, question_end: usize) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end + 16);
    resp.extend_from_slice(&id.to_be_bytes());
    resp.extend_from_slice(&[
        0x81, 0x80, // QR=1, RD=1, RA=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
    ]);
    resp.extend_from_slice(&query[DNS_HEADER_LEN..question_end]);
    resp
}

fn build_error_response(query: &[u8], id: u16, question_end: usize, code: u8) -> Vec<u8> {
    let mut resp = build_empty_response(query, id, question_end);
    resp[3] |= code;
    resp
}

fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(&encode_domain_name(domain));
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    query
}

/// Appends an answer for the name in the question.
fn add_address(resp: &mut Vec<u8>, ip: IpAddr) {
    let (kind, data) = match ip {
        IpAddr::V4(ip) => (DNS_TYPE_A, ip.octets().to_vec()),
        IpAddr::V6(ip) => (DNS_TYPE_AAAA, ip.octets().to_vec()),
    };
    resp[7] += 1; // ANCOUNT
    resp.extend_from_slice(&[0xC0, DNS_HEADER_LEN as u8]);
    resp.extend_from_slice(&kind.to_be_bytes());
    resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
    resp.extend_from_slice(&(data.len() as u16).to_be_bytes());
    resp.extend_from_slice(&data);
}

/// Sends IPv4 lookups to the block page. Other types get a valid empty answer: Windows treats an
/// IPv4 record in reply to an IPv6 question as a failed lookup, and the block page never opens.
fn build_blocked_response(query: &[u8], id: u16, question_end: usize) -> Vec<u8> {
    let mut resp = build_empty_response(query, id, question_end);
    if query[question_end - 4..question_end - 2] != DNS_TYPE_A.to_be_bytes() {
        return resp;
    }
    add_address(&mut resp, std::net::Ipv4Addr::LOCALHOST.into());
    resp
}

/// Asks one server after another until one answers, and never fails: programs get an error reply
/// at once instead of waiting for an answer that is not coming.
async fn forward_upstream(query: &[u8], servers: &[SocketAddr]) -> Vec<u8> {
    match ask_in_turn(query, by_recent_health(servers)).await {
        Some(reply) => reply,
        None => {
            warn!("No DNS server answered");
            let id = u16::from_be_bytes([query[0], query[1]]);
            let end = parse_question(query).map_or(query.len(), |(_, _, _, end)| end);
            build_error_response(query, id, end, RCODE_SERVFAIL)
        }
    }
}

/// Servers that recently stayed silent go last, so one that is down does not slow every lookup.
fn by_recent_health(servers: &[SocketAddr]) -> Vec<SocketAddr> {
    let silent = SILENT.lock().unwrap();
    let mut servers = servers.to_vec();
    servers.sort_by_key(|s| silent.iter().any(|(server, since)| server == s && since.elapsed() < AVOID_SILENT));
    servers
}

async fn ask_in_turn(query: &[u8], servers: Vec<SocketAddr>) -> Option<Vec<u8>> {
    let mut asked: Vec<SocketAddr> = Vec::new();
    let mut asks = tokio::task::JoinSet::new();
    let mut next_at = Instant::now();
    loop {
        let more = asked.len() < servers.len();
        tokio::select! {
            _ = tokio::time::sleep_until(next_at.into()), if more => {
                let server = servers[asked.len()];
                asked.push(server);
                let query = query.to_vec();
                asks.spawn(async move { (server, ask(&query, server).await) });
                next_at = Instant::now() + PATIENCE;
            }
            Some(done) = asks.join_next(), if !asks.is_empty() => match done {
                Ok((server, Ok(reply))) => {
                    let mut silent = SILENT.lock().unwrap();
                    silent.retain(|(s, since)| *s != server && !asked.contains(s) && since.elapsed() < AVOID_SILENT);
                    silent.extend(asked.iter().take_while(|s| **s != server).map(|s| (*s, Instant::now())));
                    return Some(reply);
                }
                Ok((server, Err(e))) => {
                    debug!(%server, error = %e, "DNS server did not help");
                    next_at = Instant::now();
                }
                Err(_) => next_at = Instant::now(),
            },
            else => return None,
        }
    }
}

async fn ask(query: &[u8], server: SocketAddr) -> std::io::Result<Vec<u8>> {
    let socket = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    // Connected, so Windows drops replies from anyone else.
    socket.connect(server).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; MAX_DNS_PACKET];
    let deadline = tokio::time::Instant::now() + UPSTREAM_TIMEOUT;
    loop {
        let len = tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await??;
        if len < DNS_HEADER_LEN || buf[..2] != query[..2] || buf[2] & 0x80 == 0 {
            continue;
        }
        if matches!(buf[3] & 0x0F, RCODE_SERVFAIL | RCODE_REFUSED) {
            return Err(std::io::Error::other("the server could not look it up"));
        }
        buf.truncate(len);
        return Ok(buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_query(domain: &str) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&encode_domain_name(domain));
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt
    }

    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn downloads_find_their_own_servers() {
        assert!(own_lookup("github.com").await.iter().any(|ip| ip.is_ipv4()));
        assert!(own_lookup("no-such-name.invalid").await.is_empty());
        let reply = download_client(Duration::from_secs(20)).get("https://github.com/robots.txt").send().await.unwrap();
        assert!(reply.status().is_success());
    }

    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn the_encrypted_dns_addresses_are_current() {
        for (name, listed) in crate::wfp::rules::DOH_SERVERS.iter().filter(|(name, _)| !name.contains(' ')) {
            let found = own_lookup(name).await;
            assert!(!found.is_empty(), "{name} was not found");
            for ip in found {
                assert!(listed.contains(&ip.to_string().as_str()), "{name} now also uses {ip}");
            }
        }
    }

    #[test]
    fn answers_that_point_at_this_pc_are_refused() {
        let named = |ip: &str| names_this_pc(&["93.184.216.34".parse().unwrap(), ip.parse().unwrap()]);
        assert!(named("127.0.0.1") && named("127.8.8.8") && named("::1") && named("::ffff:127.0.0.1"));
        assert!(!named("192.168.1.5") && !named("0.0.0.0") && !named("2606:4700::1"));
    }

    #[test]
    fn test_parse_question() {
        let pkt = build_test_query("example.com");
        let (domain, qtype, qclass, _end) = parse_question(&pkt).unwrap();
        assert_eq!(domain, "example.com");
        assert_eq!(qtype, 1);
        assert_eq!(qclass, 1);
    }

    #[test]
    fn test_blocked_response() {
        let query = build_test_query("blocked.com");
        let question_end = DNS_HEADER_LEN + encode_domain_name("blocked.com").len() + 4;
        let resp = build_blocked_response(&query, 0xABCD, question_end);
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xABCD);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        assert_eq!(&resp[resp.len() - 4..], &[127, 0, 0, 1]);
    }

    #[test]
    fn blocked_ipv6_lookup_gets_a_valid_empty_answer() {
        let mut query = build_test_query("blocked.com");
        let end = query.len();
        query[end - 3] = 28;
        let resp = build_blocked_response(&query, 0xABCD, end);
        assert_eq!(resp[7], 0);
        assert_eq!(resp.len(), end);
    }

    #[test]
    fn reads_addresses_from_a_reply_and_survives_a_cut_off_one() {
        let mut reply = build_blocked_response(&build_test_query("a.com"), 1, build_test_query("a.com").len());
        assert_eq!(answer_addresses(&reply), ["127.0.0.1".parse::<IpAddr>().unwrap()]);
        reply[7] = 2;
        reply.extend_from_slice(&[0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        reply.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        assert_eq!(answer_addresses(&reply).len(), 2);
        reply.truncate(reply.len() - 1);
        assert_eq!(answer_addresses(&reply).len(), 1);
    }

    #[test]
    fn test_encode_domain_name() {
        let encoded = encode_domain_name("example.com");
        assert_eq!(encoded, vec![7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
    }

    #[test]
    fn safe_search_query_and_answer_are_well_formed() {
        let query = build_query(7, "forcesafesearch.google.com", DNS_TYPE_AAAA);
        assert_eq!(parse_question(&query).unwrap().0, "forcesafesearch.google.com");
        let question = build_query(7, "www.google.com", DNS_TYPE_AAAA);
        let mut answer = build_empty_response(&question, 7, question.len());
        let ip: IpAddr = "2001:db8::7".parse().unwrap();
        add_address(&mut answer, ip);
        assert_eq!(answer_addresses(&answer), [ip]);
    }

    /// A DNS server on this PC. `reply` turns the question into the answer, or returns false to stay silent.
    async fn fake(reply: impl Fn(&mut Vec<u8>) -> bool + Send + 'static) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                let mut answer = buf[..len].to_vec();
                answer[2] |= 0x80;
                if reply(&mut answer) {
                    let _ = socket.send_to(&answer, from).await;
                }
            }
        });
        address
    }

    async fn no_such_name() -> SocketAddr {
        fake(|a| { a[3] |= RCODE_NO_SUCH_NAME; true }).await
    }

    async fn answers_with(ips: &'static [&'static str]) -> SocketAddr {
        fake(|a| { ips.iter().for_each(|ip| add_address(a, ip.parse().unwrap())); true }).await
    }

    fn add_record(reply: &mut Vec<u8>, kind: u16, data: &[u8]) {
        reply[7] += 1;
        reply.extend_from_slice(&[0xC0, 0x0C]);
        reply.extend_from_slice(&kind.to_be_bytes());
        reply.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
        reply.extend_from_slice(data);
    }

    #[tokio::test]
    async fn no_answer_is_remembered_longer_than_its_address_stays_open() {
        let public = fake(|a| {
            for days in [0u8, 7] {
                add_record(a, DNS_TYPE_A, &[203, 0, 113, 99]);
                let time = a.len() - 10;
                a[time + 1] = days;
            }
            // Additional: here the same field holds flags.
            a[11] = 1;
            a.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
            true
        })
        .await;
        let (cache, pause) = (BlockedDomainCache::new(), PauseManager::new());
        let reply = answer_query(&build_test_query("shop.example"), &lists(), &cache, &pause, public, public, &Networks::default()).await.unwrap();
        let times: Vec<_> = records(&reply, 2).iter().map(|(_, data)| u32::from_be_bytes(reply[data.start - 6..data.start - 2].try_into().unwrap())).collect();
        assert_eq!(times, [60, 3600]);
        assert_eq!(reply[reply.len() - 11..], [0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
    }

    /// Uses the family servers, so that a test can put its own in their place.
    fn lists() -> BlocklistManager {
        let lists = BlocklistManager::new();
        lists.load_directory(std::path::Path::new("missing"), &[crate::config::FilterCategory::Adult]);
        lists
    }

    /// The error code and addresses a program on this PC gets.
    async fn look_up(name: &str, lists: &BlocklistManager, public: SocketAddr, network: &[SocketAddr]) -> (u8, Vec<String>) {
        look_up_on(name, lists, public, &connected(&[("", network)])).await
    }

    /// Networks by the ending they claim and their servers.
    fn connected(networks: &[(&str, &[SocketAddr])]) -> Networks {
        let network = |(suffix, servers): &(&str, &[SocketAddr])| netcfg::Network {
            suffixes: suffix.split_whitespace().map(String::from).collect(),
            servers: servers.to_vec(),
        };
        let given = networks.iter().flat_map(|(_, servers)| servers.to_vec()).collect();
        Networks { connected: networks.iter().map(network).collect(), given, ..Default::default() }
    }

    async fn look_up_on(name: &str, lists: &BlocklistManager, public: SocketAddr, network: &Networks) -> (u8, Vec<String>) {
        let (cache, pause) = (BlockedDomainCache::new(), PauseManager::new());
        let reply = answer_query(&build_test_query(name), lists, &cache, &pause, public, public, network).await.unwrap();
        (reply[3] & 0x0F, answer_addresses(&reply).iter().map(|ip| ip.to_string()).collect())
    }

    #[tokio::test]
    async fn an_answer_that_comes_after_the_rules_became_stricter_opens_nothing() {
        let lists = std::sync::Arc::new(lists());
        let changed = lists.clone();
        let public = fake(move |a| {
            changed.set_hours(Some(crate::config::Opens::Nothing));
            add_address(a, "203.0.113.77".parse().unwrap());
            true
        })
        .await;
        let (_, found) = look_up("late.example", &lists, public, &[]).await;
        assert!(!found.contains(&"203.0.113.77".to_string()), "{found:?}");
        assert!(!crate::wfp::gate::permits("203.0.113.77".parse().unwrap()));
    }

    /// A public server whose answer goes through these names before the address.
    async fn leads_through(names: &'static [&'static str]) -> SocketAddr {
        fake(move |a| {
            names.iter().for_each(|name| add_record(a, DNS_TYPE_CNAME, &encode_domain_name(name)));
            add_address(a, "203.0.113.88".parse().unwrap());
            true
        })
        .await
    }

    #[tokio::test]
    async fn an_address_closes_when_the_name_behind_it_is_blocked_later() {
        let lists = lists();
        let ip: IpAddr = "203.0.113.61".parse().unwrap();
        let leads = fake(move |a| {
            add_record(a, DNS_TYPE_CNAME, &encode_domain_name("www.later.example"));
            add_address(a, ip);
            true
        });
        assert_eq!(look_up("short.example", &lists, leads.await, &[]).await, (0, vec![ip.to_string()]));
        crate::wfp::gate::recheck(|opened| lists.closes(opened));
        assert!(crate::wfp::gate::permits(ip));
        lists.replace_category(crate::config::FilterCategory::Gambling, ["later.example".to_string()].into());
        crate::wfp::gate::recheck(|opened| lists.closes(opened));
        assert!(!crate::wfp::gate::permits(ip));

        lists.add_whitelist("chosen.example");
        assert!(lists.closes("other.example edge.example www.later.example"));
        assert!(!lists.closes("www.chosen.example www.later.example"), "the manager opened that name");
        lists.add_blacklist("later.example");
        assert!(lists.closes("www.chosen.example www.later.example"), "and blocked this one");
    }

    #[tokio::test]
    async fn an_allowed_name_that_leads_to_a_blocked_one_is_blocked() {
        let lists = lists();
        lists.add_blacklist("chosen.example");
        lists.replace_category(crate::config::FilterCategory::Gambling, ["bet.example".to_string()].into());
        let (block_page, opens) = ((0, vec!["127.0.0.1".to_string()]), (0, vec!["203.0.113.88".to_string()]));
        let direct = leads_through(&["www.bet.example"]).await;
        let in_the_middle = leads_through(&["edge.cdn.example", "www.bet.example", "host.cdn.example"]).await;
        let harmless = leads_through(&["edge.cdn.example", "host.cdn.example"]).await;
        let to_chosen = leads_through(&["chosen.example"]).await;
        assert_eq!(look_up("front.example", &lists, direct, &[]).await, block_page);
        assert!(!crate::wfp::gate::permits("203.0.113.88".parse().unwrap()), "the address of the blocked site was opened");
        assert_eq!(look_up("front.example", &lists, in_the_middle, &[]).await, block_page);
        assert_eq!(look_up("front.example", &lists, to_chosen, &[]).await, block_page);
        assert_eq!(look_up("front.example", &lists, harmless, &[]).await, opens);
    }

    /// Asked inside the network, because an allowed site goes to real public servers. The check is the same.
    #[tokio::test]
    async fn a_site_the_manager_allowed_opens_wherever_it_leads_except_to_one_the_manager_blocked() {
        let leads_to = |target: &'static str| fake(move |a| {
            add_record(a, DNS_TYPE_CNAME, &encode_domain_name(target));
            add_address(a, "192.168.1.20".parse().unwrap());
            true
        });
        let (public, to_category, to_chosen) = (no_such_name().await, leads_to("bet.example").await, leads_to("chosen.example").await);
        let lists = lists();
        lists.add_blacklist("chosen.example");
        lists.replace_category(crate::config::FilterCategory::Gambling, ["bet.example".to_string()].into());
        let (refused, opens) = ((RCODE_NO_SUCH_NAME, vec![]), (0, vec!["192.168.1.20".to_string()]));
        assert_eq!(look_up("nas.lan", &lists, public, &[to_category]).await, refused);
        lists.add_whitelist("nas.lan");
        assert_eq!(look_up("nas.lan", &lists, public, &[to_category]).await, opens);
        assert_eq!(look_up("nas.lan", &lists, public, &[to_chosen]).await, refused);
        // Only the asked name has to be on the list, not every name of its host.
        lists.set_whitelist_only(true);
        assert_eq!(look_up("nas.lan", &lists, public, &[to_category]).await, opens);
    }

    #[tokio::test]
    async fn names_only_the_network_knows_are_found() {
        let (public, silent) = (no_such_name().await, fake(|_| false).await);
        let nas = answers_with(&["192.168.1.20"]).await;
        let found = (0, vec!["192.168.1.20".to_string()]);
        for name in ["printer.corp.example", "nas.lan", "nas"] {
            assert_eq!(look_up(name, &lists(), public, &[nas]).await, found, "{name}");
        }
        let empty = fake(|_| true).await;
        assert_eq!(look_up("nas.lan", &lists(), public, &[silent, empty, public, nas]).await, found, "several networks");
        assert_eq!(look_up("nas.lan", &lists(), public, &[empty]).await, (0, vec![]), "no address of this type");

        let known = answers_with(&["203.0.113.9"]).await;
        assert_eq!(look_up("shop.example", &lists(), known, &[nas]).await, (0, vec!["203.0.113.9".to_string()]));
    }

    #[tokio::test]
    async fn the_network_cannot_send_a_made_up_name_out_of_the_network() {
        let public = no_such_name().await;
        let refused = (RCODE_NO_SUCH_NAME, vec![]);
        for ips in [&["203.0.113.9"][..], &["192.168.1.20", "203.0.113.9"], &["127.0.0.1"], &["0.0.0.0"], &["2001:db8::1"]] {
            let router = answers_with(ips).await;
            assert_eq!(look_up("made-up.example", &lists(), public, &[router]).await, refused, "{ips:?}");
        }
        let hint = fake(|a| { add_record(a, DNS_TYPE_HTTPS, &[0, 1, 0]); true }).await;
        assert_eq!(look_up("made-up.example", &lists(), public, &[hint]).await, refused, "can hold addresses");
        let cut_off = fake(|a| { add_address(a, "192.168.1.20".parse().unwrap()); a[7] = 2; true }).await;
        assert_eq!(look_up("made-up.example", &lists(), public, &[cut_off]).await, refused, "cannot be read");
        let extra = fake(|a| {
            add_address(a, "192.168.1.20".parse().unwrap());
            add_address(a, "203.0.113.9".parse().unwrap());
            (a[7], a[11]) = (1, 1);
            true
        });
        assert_eq!(look_up("made-up.example", &lists(), public, &[extra.await]).await, refused, "in the last section");
        let nas = answers_with(&["192.168.1.20"]).await;
        assert_eq!(look_up("WPAD.corp.example", &lists(), public, &[nas]).await, refused, "a proxy for the browser");
    }

    #[tokio::test]
    async fn keys_that_hide_site_names_are_not_handed_out() {
        let public = fake(|a| { add_record(a, DNS_TYPE_HTTPS, &[0, 1, 0, 0, 5, 0, 2, 1, 1]); true }).await;
        for (pause, kind) in [(false, DNS_TYPE_HTTPS), (true, DNS_TYPE_HTTPS), (false, DNS_TYPE_SVCB)] {
            let pauses = PauseManager::new();
            if pause {
                pauses.activate_pause(5).await.unwrap();
            }
            let query = build_query(7, "shop.example", kind);
            let answer = answer_query(&query, &lists(), &BlockedDomainCache::new(), &pauses, public, public, &Networks::default()).await.unwrap();
            assert_eq!((answer[3] & 0x0F, &answer[6..8]), (0, &[0, 0][..]), "{kind}");
        }
    }

    #[tokio::test]
    async fn blocked_names_stay_blocked_when_the_network_knows_them() {
        let public = no_such_name().await;
        let nas = answers_with(&["192.168.1.20"]).await;
        let lists = lists();
        lists.add_blacklist("bet.example");
        let block_page = (0, vec!["127.0.0.1".to_string()]);
        assert_eq!(look_up("www.bet.example", &lists, public, &[nas]).await, block_page);

        let leads_to = |target: &'static str| fake(move |a| {
            add_record(a, DNS_TYPE_CNAME, &encode_domain_name(target));
            add_address(a, "192.168.1.20".parse().unwrap());
            true
        });
        let (to_blocked, to_server) = (leads_to("www.bet.example").await, leads_to("storage.lan").await);
        assert_eq!(look_up("nas.lan", &lists, public, &[to_blocked]).await, (RCODE_NO_SUCH_NAME, vec![]));
        let found = (0, vec!["192.168.1.20".to_string()]);
        assert_eq!(look_up("nas.lan", &lists, public, &[to_server]).await, found);

        lists.set_whitelist_only(true);
        assert_eq!(look_up("nas.lan", &lists, public, &[nas]).await, block_page, "not an allowed site");
        lists.add_whitelist("nas.lan");
        assert_eq!(look_up("nas.lan", &lists, public, &[to_server]).await.0, 0);
    }

    #[tokio::test]
    async fn with_only_some_kinds_allowed_a_network_name_may_lead_to_an_unknown_one_but_not_to_a_blocked_one() {
        use crate::config::{FilterCategory::{Adult, Education, Gaming}, Mode};
        let dir = std::env::temp_dir().join(format!("kinds-dns-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("education.txt"), "school.example").unwrap();
        std::fs::write(dir.join("gaming.txt"), "game.example").unwrap();
        let lists = lists();
        lists.load_directory(&dir, &[Adult, Gaming]);
        lists.allow_kinds(&dir, &[Education]);
        lists.add_blacklist("bet.example");
        lists.set_mode(Mode::Kinds);
        std::fs::remove_dir_all(&dir).unwrap();

        let public = no_such_name().await;
        let leads_to = |target: &'static str| fake(move |a| {
            add_record(a, DNS_TYPE_CNAME, &encode_domain_name(target));
            add_address(a, "192.168.1.20".parse().unwrap());
            true
        });
        let found = (0, vec!["192.168.1.20".to_string()]);
        let unknown = leads_to("storage.lan").await;
        assert_eq!(look_up("files.school.example", &lists, public, &[unknown]).await, found);
        for target in ["www.game.example", "www.bet.example"] {
            let network = leads_to(target).await;
            assert_eq!(look_up("files.school.example", &lists, public, &[network]).await, (RCODE_NO_SUCH_NAME, vec![]), "{target}");
        }
        let block_page = (0, vec!["127.0.0.1".to_string()]);
        let known = answers_with(&["203.0.113.9"]).await;
        assert_eq!(look_up("storage.lan", &lists, public, &[unknown]).await, block_page, "asked for by its own name");
        assert_eq!(look_up("other.example", &lists, known, &[]).await, block_page);
        assert_eq!(look_up("www.school.example", &lists, known, &[]).await, (0, vec!["203.0.113.9".to_string()]));
    }

    #[tokio::test]
    async fn during_full_block_only_printers_and_our_server_are_found() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let public = fake(move |a| { count.fetch_add(1, Ordering::SeqCst); add_address(a, "203.0.113.9".parse().unwrap()); true }).await;
        let (printer, outside) = (answers_with(&["192.168.1.20"]).await, answers_with(&["203.0.113.9"]).await);
        let lists = lists();
        lists.set_server("filter.example");
        lists.add_whitelist("school.example");
        lists.set_closed(true);
        let block_page = (0, vec!["127.0.0.1".to_string()]);
        for name in ["news.example", "school.example", "secret-text.filter.example"] {
            assert_eq!(look_up(name, &lists, public, &[printer]).await, block_page, "{name}");
        }
        for name in ["printer", "office-printer.lan", "Printer.local"] {
            assert_eq!(look_up(name, &lists, public, &[printer]).await, (0, vec!["192.168.1.20".to_string()]), "{name}");
            assert_eq!(look_up(name, &lists, public, &[outside]).await, (RCODE_NO_SUCH_NAME, vec![]), "leads out: {name}");
        }
        assert_eq!(look_up("wpad.lan", &lists, public, &[printer]).await, (RCODE_NO_SUCH_NAME, vec![]));
        assert_eq!(asked.load(Ordering::SeqCst), 0, "a name left the house");
        assert_eq!(look_up("filter.example", &lists, public, &[]).await, (0, vec!["203.0.113.9".to_string()]));
    }

    #[tokio::test]
    async fn a_mistyped_name_is_not_slowed_down_by_a_silent_network_server() {
        let (public, silent) = (no_such_name().await, fake(|_| false).await);
        let refused = (RCODE_NO_SUCH_NAME, vec![]);
        assert_eq!(look_up("exmaple.example", &lists(), public, &[]).await, refused, "no server of its own");
        let started = Instant::now();
        assert_eq!(look_up("exmaple.example", &lists(), public, &[silent]).await, refused);
        assert!(started.elapsed() < PATIENCE, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn the_network_is_asked_only_after_the_public_servers() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let network = fake(move |_| { count.fetch_add(1, Ordering::SeqCst); true }).await;
        let known = answers_with(&["203.0.113.9"]).await;
        look_up("shop.example", &lists(), known, &[network]).await;
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        look_up("files.corp.example", &lists(), no_such_name().await, &[network]).await;
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn names_of_the_network_never_reach_a_public_server() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let leaked = Arc::new(AtomicUsize::new(0));
        let count = leaked.clone();
        let public = fake(move |a| { count.fetch_add(1, Ordering::SeqCst); add_address(a, "203.0.113.9".parse().unwrap()); true }).await;
        let (nas, unknown, silent) = (answers_with(&["10.0.0.5"]).await, no_such_name().await, fake(|_| false).await);
        let office = |server| connected(&[("corp.example", &[server])]);
        for name in ["files.corp.example", "printer", "nas.lan", "tv.local", "a.home.arpa", "db.internal", "5.0.0.10.in-addr.arpa"] {
            assert_eq!(look_up_on(name, &lists(), public, &office(nas)).await, (0, vec!["10.0.0.5".into()]), "{name}");
            assert_eq!(look_up_on(name, &lists(), public, &office(unknown)).await, (RCODE_NO_SUCH_NAME, vec![]), "{name}");
        }
        assert_eq!(look_up_on("files.corp.example", &lists(), public, &office(silent)).await, (RCODE_SERVFAIL, vec![]));
        assert_eq!(look_up("nas.lan", &lists(), public, &[]).await, (RCODE_NO_SUCH_NAME, vec![]), "no server of its own");
        let outside = answers_with(&["198.51.100.7"]).await;
        assert_eq!(look_up("nas.lan", &lists(), public, &[outside]).await, (RCODE_NO_SUCH_NAME, vec![]));
        assert_eq!(look_up_on("wpad.corp.example", &lists(), public, &office(nas)).await, (RCODE_NO_SUCH_NAME, vec![]));
        assert_eq!(leaked.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_public_ipv6_address_does_not_hide_a_name_of_the_network() {
        // Has an IPv4 address inside and an IPv6 address outside, as home routers answer.
        let nas = fake(|a| {
            let ipv6 = a[a.len() - 3] == DNS_TYPE_AAAA as u8;
            add_address(a, if ipv6 { "2001:db8::5" } else { "192.168.1.20" }.parse().unwrap());
            true
        });
        let (nas, public, lists, closed) = (nas.await, no_such_name().await, lists(), lists());
        closed.set_closed(true);
        for (lists, name) in [(&lists, "nas.lan"), (&lists, "nas.corp.example"), (&lists, "nas.other.example"), (&closed, "nas.lan")] {
            let networks = connected(&[("corp.example", &[nas])]);
            let (cache, pause) = (BlockedDomainCache::new(), PauseManager::new());
            let query = build_query(1, name, DNS_TYPE_AAAA);
            let reply = answer_query(&query, lists, &cache, &pause, public, public, &networks).await.unwrap();
            assert_eq!((reply[3] & 0x0F, answer_addresses(&reply)), (0, vec![]), "{name} exists, and the address is not given out");
            assert_eq!(look_up_on(name, lists, public, &networks).await, (0, vec!["192.168.1.20".into()]), "{name}");
        }
    }

    #[tokio::test]
    async fn a_name_goes_only_to_the_network_that_owns_it() {
        let (home, office) = (answers_with(&["192.168.1.20"]).await, answers_with(&["10.0.0.5"]).await);
        let networks = connected(&[("home.example", &[home]), ("corp.example", &[office])]);
        let public = no_such_name().await;
        for _ in 0..10 {
            assert_eq!(look_up_on("files.corp.example", &lists(), public, &networks).await.1, ["10.0.0.5"]);
            assert_eq!(look_up_on("tv.home.example", &lists(), public, &networks).await.1, ["192.168.1.20"]);
        }
    }

    #[tokio::test]
    async fn a_router_that_claims_a_website_cannot_open_or_replace_it() {
        let public = answers_with(&["203.0.113.9"]).await;
        let router = answers_with(&["198.51.100.7"]).await;
        let networks = connected(&[("chat.example", &[router])]);
        let lists = lists();
        assert_eq!(look_up_on("www.chat.example", &lists, public, &networks).await.1, ["203.0.113.9"], "the public answer counts");
        lists.add_blacklist("chat.example");
        assert_eq!(look_up_on("www.chat.example", &lists, public, &networks).await.1, ["127.0.0.1"], "still blocked");
    }

    #[tokio::test]
    async fn a_silent_server_does_not_hold_up_another_ones_answer() {
        let (silent, unknown) = (fake(|_| false).await, no_such_name().await);
        let started = Instant::now();
        assert_eq!(look_up("nas.lan", &lists(), unknown, &[silent, unknown]).await.0, RCODE_NO_SUCH_NAME);
        assert!(started.elapsed() < PATIENCE, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn servers_with_an_ipv6_address_can_be_asked() {
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, from) = socket.recv_from(&mut buf).await.unwrap();
            buf[2] |= 0x80;
            socket.send_to(&buf[..len], from).await.unwrap();
        });
        assert!(ask(&build_test_query("nas.lan"), server).await.is_ok());
    }

    #[test]
    fn only_addresses_inside_a_network_are_private() {
        let private = |ip: &str| is_private(ip.parse().unwrap());
        for ip in ["10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.0.1", "100.64.0.1", "100.127.255.255", "fc00::1", "fd12::1", "::ffff:10.0.0.1"] {
            assert!(private(ip), "{ip}");
        }
        for ip in ["172.32.0.1", "100.63.255.255", "100.128.0.1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "8.8.8.8", "::1", "fe80::1", "2001:db8::1", "::ffff:8.8.8.8"] {
            assert!(!private(ip), "{ip}");
        }
    }

    #[tokio::test]
    async fn a_silent_or_lying_server_does_not_cost_the_answer() {
        let query = build_test_query("example.com");
        let silent = fake(|_| false).await;
        let wrong_id = fake(|a| { a[0] ^= 1; true }).await;
        let refuses = fake(|a| { a[3] |= RCODE_REFUSED; true }).await;
        let good = fake(|_| true).await;

        let started = Instant::now();
        let reply = forward_upstream(&query, &[silent, wrong_id, refuses, good]).await;
        assert_eq!((&reply[..2], reply[3] & 0x0F), (&query[..2], 0));
        assert!(started.elapsed() < Duration::from_secs(3));

        // The silent ones are now asked last.
        let started = Instant::now();
        forward_upstream(&query, &[silent, wrong_id, good]).await;
        assert!(started.elapsed() < PATIENCE);

        let failed = forward_upstream(&query, &[refuses]).await;
        assert_eq!((&failed[..2], failed[3] & 0x0F), (&query[..2], RCODE_SERVFAIL));
    }

    #[test]
    fn test_compression_pointer() {
        let mut pkt = vec![0u8; 12];
        pkt.extend_from_slice(&encode_domain_name("example.com"));
        let name_end = pkt.len();
        pkt.push(0xC0);
        pkt.push(0x0C);

        let (domain, end) = read_domain_name(&pkt, name_end).unwrap();
        assert_eq!(domain, "example.com");
        assert_eq!(end, name_end + 2);
    }
}
