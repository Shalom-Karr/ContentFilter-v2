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

pub fn default_rules() -> Vec<WfpRule> {
    let self_exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut rules = Vec::new();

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

    // Block DoH endpoints by IP:443
    let doh_ips: &[Ipv4Addr] = &[
        // Google
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(8, 8, 4, 4),
        // Cloudflare
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(1, 0, 0, 1),
        Ipv4Addr::new(104, 16, 248, 249),
        Ipv4Addr::new(104, 16, 249, 249),
        // Quad9
        Ipv4Addr::new(9, 9, 9, 9),
        // OpenDNS
        Ipv4Addr::new(208, 67, 222, 222),
        Ipv4Addr::new(208, 67, 220, 220),
        // NextDNS
        Ipv4Addr::new(45, 90, 28, 0),
        Ipv4Addr::new(45, 90, 30, 0),
        // AdGuard
        Ipv4Addr::new(94, 140, 14, 14),
        Ipv4Addr::new(94, 140, 15, 15),
        // CleanBrowsing
        Ipv4Addr::new(185, 228, 168, 168),
        Ipv4Addr::new(185, 228, 169, 168),
        // Mullvad
        Ipv4Addr::new(194, 242, 2, 2),
        // Control D
        Ipv4Addr::new(76, 76, 2, 0),
        Ipv4Addr::new(76, 76, 10, 0),
        // DNS.SB
        Ipv4Addr::new(185, 222, 222, 222),
        Ipv4Addr::new(185, 184, 222, 222),
        // LibreDNS
        Ipv4Addr::new(116, 202, 176, 26),
    ];
    for &ip in doh_ips {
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
