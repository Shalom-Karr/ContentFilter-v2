use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::dns::blocklist::{BlockedDomainCache, BlocklistManager};
use crate::dns::netcfg;
use crate::pause::PauseManager;

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);
/// How long to wait before also asking the next server.
const PATIENCE: Duration = Duration::from_millis(700);
const AVOID_SILENT: Duration = Duration::from_secs(30);
const RCODE_SERVFAIL: u8 = 2;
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
const DNS_TYPE_AAAA: u16 = 28;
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
        if msg_len < DNS_HEADER_LEN || msg_len > MAX_DNS_PACKET {
            return Ok(());
        }

        let mut msg = vec![0u8; msg_len];
        stream.read_exact(&mut msg).await?;

        let response = handle_query(&msg, blocklist, blocked_cache, pause, primary, secondary)
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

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
    let mut upstream = if !lifted && blocklist.wants_family_dns(&domain) {
        vec![primary, secondary, FAMILY_SPARE]
    } else {
        PLAIN_UPSTREAM.to_vec()
    };
    // Some hotels, schools and sign-in pages allow only their own server. Our lists still apply to its answers.
    upstream.extend(netcfg::network_servers().iter().map(|ip| SocketAddr::new((*ip).into(), 53)));
    if !lifted {
        if let Some(category) = blocklist.is_blocked(&domain) {
            info!(domain = %domain, category = ?category, "Blocked");
            if blocked_cache.record(&domain, category) {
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

    debug!(domain = %domain, "Forwarding upstream");
    let response = forward_upstream(packet, &upstream).await;
    let addresses = answer_addresses(&response);
    if names_this_pc(&addresses) {
        warn!(domain = %domain, "Refused an answer that points at this PC");
        return Ok(build_empty_response(packet, id, question_end));
    }
    // Blocking can come back while the answer was on its way.
    if watching && !blocklist.is_watching() {
        return Box::pin(handle_query(packet, blocklist, blocked_cache, pause, primary, secondary)).await;
    }
    crate::wfp::gate::allow(&domain, &addresses);
    Ok(response)
}

/// A website could otherwise give its own name this PC's address and talk to the pages we serve here.
fn names_this_pc(addresses: &[IpAddr]) -> bool {
    addresses.iter().any(|ip| ip.to_canonical().is_loopback())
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
    upstream.extend(netcfg::network_servers().iter().map(|ip| SocketAddr::new((*ip).into(), 53)));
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

/// The A and AAAA records in a reply. Stops at the first malformed record.
fn answer_addresses(packet: &[u8]) -> Vec<IpAddr> {
    let mut found = Vec::new();
    let Ok((_, _, _, mut pos)) = parse_question(packet) else { return found };
    for _ in 0..u16::from_be_bytes([packet[6], packet[7]]) {
        let Ok((_, header)) = read_domain_name(packet, pos) else { break };
        let Some(fixed) = packet.get(header..header + 10) else { break };
        let start = header + 10;
        pos = start + u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        let Some(data) = packet.get(start..pos) else { break };
        if let (1, Ok(ip)) = (u16::from_be_bytes([fixed[0], fixed[1]]), <[u8; 4]>::try_from(data)) {
            found.push(ip.into());
        } else if let (28, Ok(ip)) = (u16::from_be_bytes([fixed[0], fixed[1]]), <[u8; 16]>::try_from(data)) {
            found.push(ip.into());
        }
    }
    found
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
            let mut reply = build_empty_response(query, id, end);
            reply[3] |= RCODE_SERVFAIL;
            reply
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
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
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

    #[tokio::test]
    async fn a_silent_or_lying_server_does_not_cost_the_answer() {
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
