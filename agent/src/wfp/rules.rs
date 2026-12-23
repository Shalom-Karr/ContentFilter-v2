use std::net::Ipv4Addr;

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
    pub ip: Option<Ipv4Addr>,
    pub port: Option<u16>,
    pub protocol: WfpProtocol,
    pub app_path: Option<String>,
    pub action: WfpAction,
    pub weight: u8,
    pub persistent: bool,
}

impl WfpRule {
    fn block(description: &str) -> Self {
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

    fn ip(mut self, ip: Ipv4Addr) -> Self {
        self.ip = Some(ip);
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
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(8, 8, 4, 4),
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(1, 0, 0, 1),
        Ipv4Addr::new(9, 9, 9, 9),
        Ipv4Addr::new(208, 67, 222, 222),
        Ipv4Addr::new(208, 67, 220, 220),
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

    rules
}
