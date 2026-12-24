use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpAction {
    Block,
    Permit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpProtocol {
    Tcp,
    Udp,
    Any,
}

impl WfpProtocol {
    pub fn iana_number(self) -> Option<u8> {
        match self {
            WfpProtocol::Tcp => Some(6),
            WfpProtocol::Udp => Some(17),
            WfpProtocol::Any => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WfpRule {
    pub description: String,
    /// None means every address, both IPv4 and IPv6.
    pub ip: Option<IpAddr>,
    /// How many of the first bits of `ip` count. None means all.
    pub prefix: Option<u8>,
    pub port: Option<u16>,
    pub protocol: WfpProtocol,
    pub app_path: Option<String>,
    pub action: WfpAction,
    pub weight: u8,
    pub persistent: bool,
}

impl WfpRule {
    pub fn block(description: &str) -> Self {
        Self {
            description: description.to_string(),
            ip: None,
            prefix: None,
            port: None,
            protocol: WfpProtocol::Any,
            app_path: None,
            action: WfpAction::Block,
            weight: 10,
            persistent: true,
        }
    }

    fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    fn ip(mut self, ip: impl Into<IpAddr>) -> Self {
        self.ip = Some(ip.into());
        self
    }

    fn net(mut self, ip: IpAddr, prefix: u8) -> Self {
        self.prefix = Some(prefix);
        self.ip(ip)
    }

    fn protocol(mut self, proto: WfpProtocol) -> Self {
        self.protocol = proto;
        self
    }

    fn weight(mut self, w: u8) -> Self {
        self.weight = w;
        self
    }

    fn permit(mut self) -> Self {
        self.action = WfpAction::Permit;
        self
    }

    fn app(mut self, path: &str) -> Self {
        self.app_path = Some(path.to_string());
        self
    }
}

/// Public encrypted DNS servers: a name to compare the addresses with, or a note, and the addresses.
/// docs/architecture.md says what this list adds and how to check it.
pub const DOH_SERVERS: [(&str, &[&str]); 16] = [
    ("dns.google", &["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"]),
    ("one.one.one.one", &["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]),
    ("cloudflare-dns.com", &["104.16.248.249", "104.16.249.249", "2606:4700::6810:f8f9", "2606:4700::6810:f9f9"]),
    ("dns.quad9.net", &["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"]),
    ("doh.opendns.com", &["146.112.41.2", "2620:119:fc::2"]),
    ("OpenDNS, plain", &["208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53"]),
    // The name leads to a nearby server, a different one in each place. Those are not listed.
    ("NextDNS, shared", &["45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"]),
    ("dns.adguard-dns.com", &["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"]),
    ("doh.cleanbrowsing.org", &["185.228.168.10", "185.228.168.168"]),
    ("CleanBrowsing, others", &["185.228.169.168", "2a0d:2a00:1::", "2a0d:2a00:2::"]),
    ("dns.mullvad.net", &["194.242.2.2", "2a07:e340::2"]),
    ("freedns.controld.com", &["76.76.2.11", "2606:1a40::11"]),
    ("dns.controld.com", &["76.76.2.22", "2606:1a40::22"]),
    ("Control D, plain", &["76.76.2.0", "76.76.10.0", "2606:1a40::", "2606:1a40:1::"]),
    ("dns.sb", &["185.222.222.222", "45.11.45.11", "2a09::", "2a11::"]),
    ("doh.libredns.gr", &["116.202.176.26", "2a01:4f8:1c0c:8274::1"]),
];

/// SSH, L2TP and IKEv2, which people also need for work.
const WORK_PORTS: [u16; 4] = [22, 1701, 500, 4500];

/// Above ALL_OTHER_ADDRESSES and below every named block, which so also counts for permitted addresses.
pub const PERMITTED_ADDRESS: u8 = 5;
const ALL_OTHER_ADDRESSES: u8 = 1;

const LOCAL_V4: [(Ipv4Addr, u8); 8] = [
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    // A PC asks for its own address (DHCP) this way.
    (Ipv4Addr::BROADCAST, 32),
];
const LOCAL_V6: [(Ipv6Addr, u8); 4] = [
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

/// Blocks every address that `gate` has not permitted. These rules stay when the agent dies, so
/// ending it closes the internet instead of opening it.
fn address_rules(strict_udp: bool) -> Vec<WfpRule> {
    let local = LOCAL_V4.map(|(ip, prefix)| (IpAddr::from(ip), prefix)).into_iter();
    let local = local.chain(LOCAL_V6.map(|(ip, prefix)| (IpAddr::from(ip), prefix)));
    let mut rules: Vec<_> = local
        .map(|(ip, prefix)| WfpRule::block("Permit local network").permit().net(ip, prefix).weight(PERMITTED_ADDRESS))
        .collect();
    let others = |protocol| WfpRule::block("Block address not from DNS").protocol(protocol).weight(ALL_OTHER_ADDRESSES);
    // All TCP, because Tor and similar programs use any port.
    rules.push(others(WfpProtocol::Tcp));
    // Of UDP only QUIC, unless strict: calls and games use other ports by address.
    rules.push(if strict_udp { others(WfpProtocol::Udp) } else { others(WfpProtocol::Udp).port(443) });
    rules
}

pub fn default_rules(allow_work_tools: bool, strict_udp: bool) -> Vec<WfpRule> {
    let self_exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut rules = address_rules(strict_udp);

    // Permit our own process for DNS (high weight so it overrides the blocks)
    rules.push(
        WfpRule::block("Permit own process UDP DNS")
            .permit()
            .port(53)
            .protocol(WfpProtocol::Udp)
            .app(&self_exe)
            .weight(15),
    );
    rules.push(
        WfpRule::block("Permit own process TCP DNS")
            .permit()
            .port(53)
            .protocol(WfpProtocol::Tcp)
            .app(&self_exe)
            .weight(15),
    );

    // Connections to our own resolver pass the same firewall layer, so they need a permit too
    for protocol in [WfpProtocol::Udp, WfpProtocol::Tcp] {
        for ip in [IpAddr::from(Ipv4Addr::LOCALHOST), Ipv6Addr::LOCALHOST.into()] {
            rules.push(
                WfpRule::block(&format!("Permit DNS to the filter ({protocol:?})"))
                    .permit()
                    .ip(ip)
                    .port(53)
                    .protocol(protocol)
                    .weight(15),
            );
        }
    }

    // Block all outbound DNS
    rules.push(
        WfpRule::block("Block outbound DNS (UDP)")
            .port(53)
            .protocol(WfpProtocol::Udp),
    );
    rules.push(
        WfpRule::block("Block outbound DNS (TCP)")
            .port(53)
            .protocol(WfpProtocol::Tcp),
    );

    for ip in DOH_SERVERS.iter().flat_map(|(_, addresses)| *addresses) {
        let ip: IpAddr = ip.parse().expect("the list holds only addresses");
        rules.push(
            WfpRule::block(&format!("Block DoH {ip}:443"))
                .ip(ip)
                .port(443)
                .protocol(WfpProtocol::Tcp),
        );
    }

    // Block DoT (port 853)
    rules.push(
        WfpRule::block("Block DoT (TCP 853)")
            .port(853)
            .protocol(WfpProtocol::Tcp),
    );

    // Block VPN ports
    let vpn_ports: &[(u16, WfpProtocol, &str)] = &[
        (1194, WfpProtocol::Any, "OpenVPN"),
        (51820, WfpProtocol::Udp, "WireGuard"),
        (1701, WfpProtocol::Udp, "L2TP"),
        (1723, WfpProtocol::Tcp, "PPTP"),
        (500, WfpProtocol::Udp, "IKEv2"),
        (4500, WfpProtocol::Udp, "IKEv2 NAT-T"),
        (22, WfpProtocol::Tcp, "SSH"),
        (2408, WfpProtocol::Udp, "WARP"),
        (8080, WfpProtocol::Tcp, "HTTP Proxy"),
        (3128, WfpProtocol::Tcp, "Squid Proxy"),
        (9150, WfpProtocol::Tcp, "Tor Browser"),
    ];
    for &(port, proto, name) in vpn_ports {
        if allow_work_tools && WORK_PORTS.contains(&port) {
            continue;
        }
        match proto {
            WfpProtocol::Any => {
                rules.push(
                    WfpRule::block(&format!("Block {name} TCP {port}"))
                        .port(port)
                        .protocol(WfpProtocol::Tcp),
                );
                rules.push(
                    WfpRule::block(&format!("Block {name} UDP {port}"))
                        .port(port)
                        .protocol(WfpProtocol::Udp),
                );
            }
            _ => {
                rules.push(
                    WfpRule::block(&format!("Block {name} {port}"))
                        .port(port)
                        .protocol(proto),
                );
            }
        }
    }

    // Block SOCKS and Tor
    rules.push(
        WfpRule::block("Block SOCKS proxy (1080)")
            .port(1080)
            .protocol(WfpProtocol::Tcp),
    );
    rules.push(
        WfpRule::block("Block Tor SOCKS (9050)")
            .port(9050)
            .protocol(WfpProtocol::Tcp),
    );
    rules.push(
        WfpRule::block("Block Tor Browser SOCKS (9150)")
            .port(9150)
            .protocol(WfpProtocol::Tcp),
    );

    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_dns_is_blocked_by_ipv4_and_ipv6_address() {
        let rules = default_rules(true, false);
        let blocked = |ip: &str| {
            let ip: IpAddr = ip.parse().unwrap();
            rules.iter().any(|r| r.ip == Some(ip) && r.port == Some(443) && r.action == WfpAction::Block)
        };
        assert!(blocked("8.8.8.8") && blocked("2001:4860:4860::8888") && blocked("2606:4700:4700::1111"));
        assert!(!blocked("127.0.0.1") && !blocked("::1"));
        let mut all: Vec<_> = DOH_SERVERS.iter().flat_map(|(_, addresses)| *addresses).collect();
        let listed = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), listed, "an address is listed twice");
    }

    /// What Windows does with these rules alone, so while the agent is dead: the heaviest match decides.
    fn opens(strict_udp: bool, ip: &str, port: u16, protocol: WfpProtocol) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        let bits = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => (u32::from(ip) as u128) << 96,
            IpAddr::V6(ip) => u128::from(ip),
        };
        let covers = |rule: &WfpRule| {
            let same_net = rule.ip.is_none_or(|net| {
                let prefix = rule.prefix.unwrap_or(if net.is_ipv4() { 32 } else { 128 });
                net.is_ipv4() == ip.is_ipv4() && (bits(net) ^ bits(ip)) >> (128 - prefix) == 0
            });
            let same_protocol = rule.protocol == WfpProtocol::Any || rule.protocol == protocol;
            same_net && same_protocol && rule.port.is_none_or(|p| p == port) && rule.app_path.is_none()
        };
        let rules = default_rules(false, strict_udp);
        assert!(rules.iter().all(|rule| rule.persistent), "a rule would go when the agent dies");
        let decides = rules.iter().filter(|rule| covers(rule)).max_by_key(|rule| rule.weight);
        decides.is_none_or(|rule| rule.action == WfpAction::Permit)
    }

    #[test]
    fn without_the_agent_only_local_addresses_can_be_reached() {
        use WfpProtocol::{Tcp, Udp};
        for ip in ["203.0.113.7", "2001:db8::7"] {
            assert!(!opens(false, ip, 443, Tcp) && !opens(false, ip, 80, Tcp) && !opens(false, ip, 9001, Tcp));
            assert!(!opens(false, ip, 443, Udp) && !opens(false, ip, 53, Udp));
            assert_eq!((opens(false, ip, 3478, Udp), opens(true, ip, 3478, Udp)), (true, false));
        }
        for ip in ["127.0.0.1", "::1", "10.0.2.2", "172.31.0.1", "192.168.1.1", "fe80::1"] {
            assert!(opens(true, ip, 443, Tcp) && opens(true, ip, 5000, Udp), "{ip}");
        }
        assert!(opens(true, "255.255.255.255", 67, Udp), "the PC could not get an address");
        assert!(!opens(true, "192.168.1.1", 53, Udp) && !opens(true, "192.168.1.1", 1080, Tcp), "a named block counts everywhere");
        assert!(!opens(true, "172.32.0.1", 443, Tcp) && !opens(true, "11.0.0.1", 443, Tcp));
    }

    #[test]
    fn work_tools_open_only_their_own_ports() {
        let blocked = |allow| {
            let rules = default_rules(allow, false).into_iter().filter(|r| r.weight == 10 && r.ip.is_none());
            rules.map(|r| (r.port.unwrap(), r.protocol.iana_number())).collect::<Vec<_>>()
        };
        let (all, fewer) = (blocked(false), blocked(true));
        let opened: Vec<_> = all.iter().filter(|rule| !fewer.contains(rule)).copied().collect();
        assert_eq!(opened, [(1701, Some(17)), (500, Some(17)), (4500, Some(17)), (22, Some(6))]);
        assert!([53, 853, 1194, 51820, 1080, 9050].iter().all(|port| fewer.iter().any(|(p, _)| p == port)));
    }

    #[test]
    fn our_own_dns_server_can_be_reached_over_both_protocols() {
        for ip in ["127.0.0.1", "::1"] {
            let permits = default_rules(false, false).into_iter().filter(|r| r.ip == Some(ip.parse().unwrap()) && r.port == Some(53));
            assert_eq!(permits.filter(|r| r.action == WfpAction::Permit && r.weight == 15).count(), 2, "{ip}");
        }
    }
}
