use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::engine::{host, Net, Way};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpAction {
    Block,
    Permit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpProtocol {
    Tcp,
    Udp,
    Icmp,
    Igmp,
    Icmpv6,
    /// What IPsec sends its data in, when nothing on the way needs it inside UDP.
    Esp,
    Any,
}

impl WfpProtocol {
    pub fn iana_number(self) -> Option<u8> {
        match self {
            WfpProtocol::Tcp => Some(6),
            WfpProtocol::Udp => Some(17),
            WfpProtocol::Icmp => Some(1),
            WfpProtocol::Igmp => Some(2),
            WfpProtocol::Icmpv6 => Some(58),
            WfpProtocol::Esp => Some(50),
            WfpProtocol::Any => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WfpRule {
    pub description: String,
    pub way: Way,
    /// Empty means every address, both IPv4 and IPv6.
    pub nets: Vec<Net>,
    /// Empty means every port.
    pub ports: Vec<u16>,
    pub icmp_types: Vec<u16>,
    pub protocol: WfpProtocol,
    /// Empty means every program.
    pub apps: Vec<String>,
    pub action: WfpAction,
    pub weight: u8,
    pub persistent: bool,
}

impl WfpRule {
    pub fn block(description: &str) -> Self {
        Self {
            description: description.to_string(),
            way: Way::Out,
            nets: Vec::new(),
            ports: Vec::new(),
            icmp_types: Vec::new(),
            protocol: WfpProtocol::Any,
            apps: Vec::new(),
            action: WfpAction::Block,
            weight: 10,
            persistent: true,
        }
    }

    fn way(mut self, way: Way) -> Self {
        self.way = way;
        self
    }

    fn port(self, port: u16) -> Self {
        self.ports(&[port])
    }

    fn ports(mut self, ports: &[u16]) -> Self {
        self.ports = ports.to_vec();
        self
    }

    fn ip(self, ip: impl Into<IpAddr>) -> Self {
        self.nets(&[host(ip.into())])
    }

    fn nets(mut self, nets: &[Net]) -> Self {
        self.nets = nets.to_vec();
        self
    }

    fn icmp_types(mut self, types: &[u16]) -> Self {
        self.icmp_types = types.to_vec();
        self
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
        self.apps = vec![path.to_string()];
        self
    }
}

pub fn own_program() -> String {
    std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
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

/// SSH, L2TP, IKEv2, OpenVPN and WireGuard, which people also need for work.
const WORK_PORTS: [u16; 6] = [22, 1701, 500, 4500, 1194, 51820];

/// Above ALL_OTHER_ADDRESSES and below every named block, which so also counts for permitted addresses.
pub const PERMITTED_ADDRESS: u8 = 5;
const ALL_OTHER_ADDRESSES: u8 = 1;
/// Above ALL_OTHER_ADDRESSES: what may go to any address.
const ANYWHERE: u8 = 2;
/// Above ANYWHERE and still below PERMITTED_ADDRESS.
const NOT_EVEN_ANYWHERE: u8 = 3;

/// "Cannot get there", "too many steps" and "malformed": without them large packets can get lost for good.
const ERRORS_V4: [u16; 3] = [3, 11, 12];
/// The same with "too large", then how IPv6 finds routers, neighbours and groups. Without those there is no IPv6.
const ERRORS_AND_NEIGHBOURS_V6: [u16; 12] = [1, 2, 3, 4, 130, 131, 132, 133, 134, 135, 136, 143];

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
        .map(|(ip, prefix)| WfpRule::block("Permit local network").permit().nets(&[(ip, prefix)]).weight(PERMITTED_ADDRESS))
        .collect();
    // Every port, because Tor and similar programs use any, and every protocol: GRE, ESP, 6in4 and others carry tunnels.
    rules.push(WfpRule::block("Block address not from DNS").weight(ALL_OTHER_ADDRESSES));
    let anywhere = |what: &str, protocol| WfpRule::block(&format!("Permit {what}")).permit().protocol(protocol).weight(ANYWHERE);
    rules.push(anywhere("network messages", WfpProtocol::Icmp).icmp_types(&ERRORS_V4));
    rules.push(anywhere("network messages", WfpProtocol::Icmpv6).icmp_types(&ERRORS_AND_NEIGHBOURS_V6));
    if !strict_udp {
        // Calls and games use UDP by address, on any port but that of QUIC.
        rules.push(anywhere("UDP", WfpProtocol::Udp));
        rules.push(WfpRule::block("Block QUIC to an address not from DNS").port(443).protocol(WfpProtocol::Udp).weight(NOT_EVEN_ANYWHERE));
        // No condition of the firewall sees how much a ping carries, so a tunnel made of pings gets through.
        rules.push(anywhere("ping", WfpProtocol::Icmp).icmp_types(&[8]));
        rules.push(anywhere("ping", WfpProtocol::Icmpv6).icmp_types(&[128]));
    }
    rules
}

pub fn default_rules(allow_work_tools: bool, strict_udp: bool) -> Vec<WfpRule> {
    let self_exe = own_program();

    let mut rules = address_rules(strict_udp);
    if allow_work_tools {
        rules.push(WfpRule::block("Permit IPsec of a work VPN").permit().protocol(WfpProtocol::Esp).weight(ANYWHERE));
    }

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
    rules.push(WfpRule::block("Block DNS over QUIC (UDP 853)").port(853).protocol(WfpProtocol::Udp));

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

/// Lets Windows' own DNS client, and no other program, ask the DNS servers of a work VPN.
pub fn vpn_dns_rules(servers: &[IpAddr]) -> Vec<WfpRule> {
    // An empty list of addresses would mean every address.
    if servers.is_empty() {
        return Vec::new();
    }
    let servers: Vec<Net> = servers.iter().copied().map(host).collect();
    let permit = |protocol| {
        let rule = WfpRule::block("Permit DNS of a work VPN").permit().port(53).protocol(protocol).weight(15);
        rule.nets(&servers).app(r"C:\Windows\System32\svchost.exe")
    };
    vec![permit(WfpProtocol::Udp), permit(WfpProtocol::Tcp)]
}

/// Addresses inside the house or office. Not 100.64.0.0/10, which providers use outside it too.
const HOUSE: [&str; 6] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"];
/// Everyone in the same network: that is how printers are found.
const EVERYONE_NEAR: [&str; 4] = ["224.0.0.0/24", "239.255.255.250/32", "255.255.255.255/32", "ff02::/16"];
/// IPP, LPD, raw printing with its neighbours, and Windows' own way (WSD).
const PRINT_PORTS: [u16; 12] = [631, 515, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107, 5357, 5358];
/// mDNS, WSD, SNMP and LLMNR, all UDP.
const FIND_PORTS: [u16; 4] = [5353, 3702, 161, 5355];
/// The parts of Windows that print. A browser is none of them, so a web proxy on a printer port is no way out.
const PRINT_PROGRAMS: [&str; 4] = ["spoolsv.exe", "spoolsvworker.exe", "PrintIsolationHost.exe", "dasHost.exe"];

fn nets(list: &[&str]) -> Vec<Net> {
    let net = |text: &&str| {
        let (ip, prefix) = text.split_once('/').expect("the lists hold only networks");
        (ip.parse().expect("the lists hold only networks"), prefix.parse().expect("the lists hold only networks"))
    };
    list.iter().map(net).collect()
}

/// Full Internet Block: all that is left is this PC itself, the filter, staying in the network, and printers.
/// `gate` adds the addresses of our server and downloads, for our program alone.
pub fn full_block_rules() -> Vec<WfpRule> {
    let system = |name: &str| format!(r"C:\Windows\System32\{name}");
    let printing = PRINT_PROGRAMS.map(system).into_iter().filter(|path| std::path::Path::new(path).exists()).collect();
    full_rules(&own_program(), &system("svchost.exe"), printing)
}

fn full_rules(us: &str, services: &str, printing: Vec<String>) -> Vec<WfpRule> {
    use WfpProtocol::{Icmp, Icmpv6, Igmp, Tcp, Udp};
    let permit = |what: &str| WfpRule::block(&format!("Full block: permit {what}")).permit().weight(PERMITTED_ADDRESS);
    let everything = |way| WfpRule::block("Full block: everything else").way(way).weight(ALL_OTHER_ADDRESSES);
    let mut rules: Vec<_> = [Way::Out, Way::In, Way::Through].map(everything).into();

    let house = nets(&HOUSE);
    let near = [house.clone(), nets(&EVERYONE_NEAR)].concat();
    for way in [Way::Out, Way::In] {
        rules.push(permit("this PC").way(way).nets(&nets(&["127.0.0.0/8", "::1/128"])));
        rules.push(permit("getting an address").way(way).protocol(Udp).ports(&[67, 547]).app(services));
        rules.push(permit("groups").way(way).protocol(Igmp).nets(&[house.clone(), nets(&["224.0.0.0/4"])].concat()));
        // Finding the router and other devices over IPv6. Without it there is no IPv6 at all.
        rules.push(permit("IPv6 neighbours").way(way).protocol(Icmpv6).icmp_types(&[130, 131, 132, 133, 134, 135, 136, 143]));
    }
    // Without these, a large packet to our server can get lost for good.
    rules.push(permit("packet too large").way(Way::In).protocol(Icmp).icmp_types(&[3]));
    rules.push(permit("packet too large").way(Way::In).protocol(Icmpv6).icmp_types(&[2]));
    rules.push(permit("our DNS").protocol(Udp).port(53).app(us));
    // A server given by address, or by a name that only this network knows, never passes `gate`.
    rules.push(permit("our server in the house").protocol(Tcp).nets(&house).app(us));

    // Other services here can fetch files for any program, so they get no port that takes print data.
    rules.push(permit("printers (WSD)").protocol(Tcp).ports(&[5357, 5358]).nets(&house).app(services));
    let mut finding = printing.clone();
    finding.push(services.to_string());
    let find = |way, nets: &[Net]| {
        let rule = permit("finding printers").way(way).protocol(Udp).ports(&FIND_PORTS).nets(nets);
        WfpRule { apps: finding.clone(), ..rule }
    };
    rules.extend([find(Way::Out, &near), find(Way::In, &house)]);
    // An empty list would mean every program.
    if !printing.is_empty() {
        rules.push(WfpRule { apps: printing, ..permit("printing").protocol(Tcp).ports(&PRINT_PORTS).nets(&house) });
    }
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
            rules.iter().any(|r| r.nets == [host(ip)] && r.ports == [443] && r.action == WfpAction::Block)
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
        let rules: Vec<_> = default_rules(false, strict_udp);
        permits(&rules, Way::Out, "", ip, port, protocol)
    }

    /// `port` is the type of message for ICMP. An empty `program` is any that no rule names.
    fn permits(rules: &[WfpRule], way: Way, program: &str, ip: &str, port: u16, protocol: WfpProtocol) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        let bits = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => (u32::from(ip) as u128) << 96,
            IpAddr::V6(ip) => u128::from(ip),
        };
        let covers = |rule: &WfpRule| {
            let same_net = rule.nets.is_empty()
                || rule.nets.iter().any(|&(net, prefix)| {
                    net.is_ipv4() == ip.is_ipv4() && (bits(net) ^ bits(ip)) >> (128 - prefix) == 0
                });
            let same_program = rule.apps.is_empty() || rule.apps.iter().any(|app| app.eq_ignore_ascii_case(program));
            let ports = if rule.icmp_types.is_empty() { &rule.ports } else { &rule.icmp_types };
            let same_protocol = rule.protocol == WfpProtocol::Any || rule.protocol == protocol;
            rule.way == way && same_net && same_protocol && same_program && (ports.is_empty() || ports.contains(&port))
        };
        assert!(rules.iter().all(|rule| rule.persistent), "a rule would go when the agent dies");
        let decides = rules.iter().filter(|rule| covers(rule)).max_by_key(|rule| rule.weight);
        decides.is_none_or(|rule| rule.action == WfpAction::Permit)
    }

    #[test]
    fn without_the_agent_only_local_addresses_can_be_reached() {
        use WfpProtocol::{Tcp, Udp};
        for ip in ["203.0.113.7", "2001:db8::7"] {
            assert!(!opens(false, ip, 443, Tcp) && !opens(false, ip, 80, Tcp) && !opens(false, ip, 9001, Tcp));
            assert!(!opens(false, ip, 443, Udp) && !opens(false, ip, 53, Udp) && !opens(false, ip, 853, Udp));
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
    fn protocols_that_carry_tunnels_leave_only_for_the_house() {
        use WfpProtocol::{Any, Esp, Icmp, Icmpv6, Tcp};
        for ip in ["203.0.113.7", "2001:db8::7"] {
            for strict in [false, true] {
                // `Any` stands for a protocol that no rule names, such as GRE.
                assert!(!opens(strict, ip, 0, Any) && !opens(strict, ip, 0, Esp), "{ip}");
                assert!(!opens(strict, ip, 13, Icmp) && !opens(strict, ip, 137, Icmpv6), "messages nobody needs: {ip}");
                assert!(ERRORS_V4.iter().all(|kind| opens(strict, ip, *kind, Icmp)));
                assert!(ERRORS_AND_NEIGHBOURS_V6.iter().all(|kind| opens(strict, ip, *kind, Icmpv6)));
                assert_eq!((opens(strict, ip, 8, Icmp), opens(strict, ip, 128, Icmpv6)), (!strict, !strict), "ping {ip}");
            }
            let work = |protocol| permits(&default_rules(true, true), Way::Out, "", ip, 0, protocol);
            assert!(work(Esp) && !work(Any) && !work(Tcp), "work tools open IPsec and nothing else");
        }
        for ip in ["192.168.1.1", "127.0.0.1", "fe80::1", "224.0.0.22"] {
            assert!(opens(true, ip, 0, Any) && opens(true, ip, 8, Icmp), "{ip}");
        }
    }

    #[test]
    fn work_tools_open_only_their_own_ports() {
        let blocked = |allow| {
            let rules = default_rules(allow, false).into_iter().filter(|r| r.weight == 10 && r.nets.is_empty());
            rules.map(|r| (r.ports[0], r.protocol.iana_number())).collect::<Vec<_>>()
        };
        let (all, fewer) = (blocked(false), blocked(true));
        let opened: Vec<_> = all.iter().filter(|rule| !fewer.contains(rule)).copied().collect();
        let vpns = [(1194, Some(6)), (1194, Some(17)), (51820, Some(17)), (1701, Some(17)), (500, Some(17)), (4500, Some(17))];
        assert_eq!(opened, [&vpns[..], &[(22, Some(6))]].concat());
        assert!([53, 853, 1723, 2408, 1080, 9050].iter().all(|port| fewer.iter().any(|(p, _)| p == port)));
    }

    #[test]
    fn only_windows_may_ask_the_dns_server_of_a_work_vpn() {
        use WfpProtocol::{Tcp, Udp};
        assert!(vpn_dns_rules(&[]).is_empty());
        let mut rules = default_rules(true, false);
        rules.extend(vpn_dns_rules(&["10.8.0.53".parse().unwrap(), "fd00::53".parse().unwrap()]));
        for protocol in [Udp, Tcp] {
            for ip in ["10.8.0.53", "fd00::53"] {
                assert!(permits(&rules, Way::Out, SERVICES, ip, 53, protocol), "{ip}");
                assert!(!permits(&rules, Way::Out, BROWSER, ip, 53, protocol), "{ip}");
            }
            for ip in ["10.8.0.54", "192.168.1.1", "8.8.8.8", "2001:db8::53"] {
                assert!(!permits(&rules, Way::Out, SERVICES, ip, 53, protocol), "{ip}");
            }
        }
    }

    #[test]
    fn our_own_dns_server_can_be_reached_over_both_protocols() {
        for ip in ["127.0.0.1", "::1"] {
            let permits = default_rules(false, false).into_iter().filter(|r| r.nets == [host(ip.parse().unwrap())] && r.ports == [53]);
            assert_eq!(permits.filter(|r| r.action == WfpAction::Permit && r.weight == 15).count(), 2, "{ip}");
        }
    }

    const US: &str = r"C:\filter\agent.exe";
    const SERVICES: &str = r"C:\Windows\System32\svchost.exe";
    const SPOOLER: &str = r"C:\Windows\System32\spoolsv.exe";
    const BROWSER: &str = r"C:\Program Files\Browser\browser.exe";

    fn full() -> Vec<WfpRule> {
        full_rules(US, SERVICES, vec![SPOOLER.into()])
    }

    #[test]
    fn full_block_leaves_no_way_to_the_internet() {
        use WfpProtocol::{Icmp, Icmpv6, Igmp, Tcp, Udp};
        let rules = full();
        for ip in ["203.0.113.7", "8.8.8.8", "100.64.0.1", "2001:db8::7", "2606:4700:4700::1111", "::ffff:203.0.113.7"] {
            for program in [BROWSER, SPOOLER, US, SERVICES, ""] {
                for port in [80, 443, 22, 631, 9100, 5357, 8080, 40000] {
                    assert!(!permits(&rules, Way::Out, program, ip, port, Tcp), "{program} {ip} {port}");
                }
                for port in [443, 123, 3478, 3702, 5353, 40000] {
                    assert!(!permits(&rules, Way::Out, program, ip, port, Udp), "{program} {ip} {port}");
                    assert!(!permits(&rules, Way::In, program, ip, port, Udp), "a device outside began it: {program} {ip} {port}");
                }
                assert!(!permits(&rules, Way::Out, program, ip, 53, Udp) || program == US, "{program} {ip}");
                assert!(!permits(&rules, Way::Out, program, ip, 53, Tcp) && !permits(&rules, Way::Through, program, ip, 443, Tcp));
            }
            assert!(!permits(&rules, Way::Out, "", ip, 8, Icmp) && !permits(&rules, Way::Out, "", ip, 128, Icmpv6), "ping {ip}");
            assert!(!permits(&rules, Way::Out, "", ip, 0, Igmp) && !permits(&rules, Way::Out, "", ip, 0, WfpProtocol::Any));
        }
    }

    #[test]
    fn full_block_lets_only_windows_talk_to_printers_and_only_in_the_house() {
        use WfpProtocol::{Tcp, Udp};
        let rules = full();
        for ip in ["192.168.1.20", "10.0.2.2", "172.31.0.9", "169.254.7.7", "fe80::20", "fd12::20"] {
            for port in PRINT_PORTS {
                assert!(permits(&rules, Way::Out, SPOOLER, ip, port, Tcp), "{ip} {port}");
                assert!(!permits(&rules, Way::Out, BROWSER, ip, port, Tcp), "a web proxy on a printer port: {ip} {port}");
                assert_eq!(permits(&rules, Way::Out, SERVICES, ip, port, Tcp), [5357, 5358].contains(&port), "{ip} {port}");
            }
            for port in [80, 443, 445, 3128, 8080, 1080] {
                assert!(!permits(&rules, Way::Out, SPOOLER, ip, port, Tcp) && !permits(&rules, Way::Out, BROWSER, ip, port, Tcp), "{port}");
            }
            for port in FIND_PORTS {
                assert!(permits(&rules, Way::Out, SERVICES, ip, port, Udp) && permits(&rules, Way::In, SPOOLER, ip, port, Udp));
                assert!(!permits(&rules, Way::Out, BROWSER, ip, port, Udp) && !permits(&rules, Way::In, BROWSER, ip, port, Udp));
            }
            assert!(!permits(&rules, Way::In, BROWSER, ip, 40000, Udp), "a phone in the house began it");
        }
        for (ip, port) in [("224.0.0.251", 5353), ("224.0.0.252", 5355), ("239.255.255.250", 3702), ("ff02::c", 3702), ("255.255.255.255", 161)] {
            assert!(permits(&rules, Way::Out, SERVICES, ip, port, Udp), "{ip}");
        }

        let none = full_rules(US, SERVICES, Vec::new());
        assert!(!permits(&none, Way::Out, BROWSER, "192.168.1.20", 9100, Tcp), "no print program must not mean every program");
    }

    #[test]
    fn full_block_keeps_the_pc_in_its_network_and_the_filter_reachable() {
        use WfpProtocol::{Icmp, Icmpv6, Igmp, Tcp, Udp};
        let rules = full();
        for way in [Way::Out, Way::In] {
            assert!(permits(&rules, way, BROWSER, "127.0.0.1", 80, Tcp) && permits(&rules, way, BROWSER, "::1", 53, Udp));
            assert!(permits(&rules, way, SERVICES, "255.255.255.255", 67, Udp) && permits(&rules, way, SERVICES, "ff02::1:2", 547, Udp));
            assert!(!permits(&rules, way, BROWSER, "203.0.113.7", 67, Udp), "only the service that asks for an address");
            assert!(permits(&rules, way, "", "224.0.0.22", 0, Igmp));
            for kind in [133, 134, 135, 136, 143] {
                assert!(permits(&rules, way, "", "fe80::1", kind, Icmpv6), "{kind}");
            }
        }
        assert!(permits(&rules, Way::In, "", "203.0.113.7", 3, Icmp) && permits(&rules, Way::In, "", "2001:db8::7", 2, Icmpv6));
        assert!(permits(&rules, Way::Out, US, "10.0.2.2", 8787, Tcp) && !permits(&rules, Way::Out, SERVICES, "10.0.2.2", 8787, Tcp));
        assert!(permits(&rules, Way::Out, US, "1.1.1.3", 53, Udp) && !permits(&rules, Way::Out, BROWSER, "1.1.1.3", 53, Udp));
    }
}
