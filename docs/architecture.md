# ShalomKarr Filter — Architecture

A complete technical reference for every component, protocol, and security layer in the filter.

---

## Overview

ShalomKarr Filter is a multi-layer Windows content filter that blocks unwanted internet access at every level of the network stack, resists tampering, and is managed remotely via a web dashboard.

It was built from scratch in Rust and TypeScript, so its Windows programs need no runtime.

**Components:**

| Component | Language | Role |
|-----------|----------|------|
| `content-filter-agent.exe` | Rust (async, tokio) | Main filtering engine — DNS, WFP, process monitor, block page (HTTP + TLS), config hot-reload, logging |
| `content-filter-watchdog.exe` | Rust (std threads) | Guardian — monitors agent, protects registry, verifies binary integrity |
| `ShalomKarrFilterTray.exe` | Rust (Win32) | System tray app — status display, dashboard shortcut, uninstall |
| Cloudflare Worker | TypeScript | Remote API + dashboard at `filter.shalomkarr.com` — device management, config sync, blocklists, admin/account pages |
| `ShalomKarrFilterSetup.exe` | Rust (Win32 GUI) | Installer/uninstaller — activation key, service install, Add/Remove Programs |
| Browser Extension | JavaScript (MV3) | Chrome/Edge/Firefox/Brave/Vivaldi/Opera/Zen extension — per-tab filter status, unblock request button |
| D1 Database | SQLite (Cloudflare) | Persistent storage for accounts, devices, blocklists, activity logs, OTPs, rate limits |

**Security layers:**

- **Email OTP 2FA** — login requires password + 6-digit email verification code
- **Email verification** — new accounts must verify email before access
- **Rate limiting** — 5 attempts per 15-min window, 30-min lockout (per IP+email)
- **Row-level security** — users see only their own devices/logs; admins see all
- **PBKDF2-SHA256** — 100K iterations for password hashing
- **Encrypted config** — by Windows (DPAPI), for the SYSTEM account
- **Email notifications** — account approval/denial, device enrollment, password reset via Resend
- **Service ACL hardening** — only SYSTEM can stop, change or delete the services

---

## System Architecture

```
 User opens browser
        |
        v
 +--------------------------+
 | DNS Query (port 53)      |   All DNS traffic is captured by WFP and
 | e.g. "example.com"       |   redirected to the local resolver.
 +------------+-------------+
              |
              v
 +------------+-------------+
 |      DNS Filter           |
 |  Listening: 127.0.0.1:53 |
 |                           |
 |  1. Parse DNS wire format |
 |  2. Extract domain name   |
 |  3. Check blocklist       |
 +-----+-------------+------+
       |             |
    ALLOWED       BLOCKED
       |             |
       v             v
  Forward to    Respond with
  upstream      A 127.0.0.1
  (1.1.1.3)         |
       |             v
       v     +-------+--------+
  Real IP    | Block Page     |
  returned   | 127.0.0.1:80   |
  to browser | "Access Blocked"|
             | filter.         |
             | shalomkarr.com  |
             +----------------+

 Meanwhile, running in parallel:

 +-------------------+  +-------------------+  +-------------------+
 | WFP Engine        |  | Process Monitor   |  | Registry Guard    |
 | Blocks:           |  | Kills:            |  | Protects:         |
 | - VPN ports       |  | - tor.exe         |  | - DNS settings    |
 | - DoH endpoints   |  | - openvpn.exe     |  | - Proxy settings  |
 | - DoT (port 853)  |  | - wireguard.exe   |  | - hosts file      |
 | - SOCKS / Tor     |  | - proxifier.exe   |  | Reverts changes   |
 | - Proxy ports     |  | - cloudflared.exe |  | within 3 seconds  |
 | Auto-repairs      |  | - ... 12+ apps    |  |                   |
 | every 15 seconds  |  | Checks every 2s   |  |                   |
 +-------------------+  +-------------------+  +-------------------+

 +-------------------+          +-------------------+
 |    Agent Service  | <------> |  Watchdog Service  |
 |  Heartbeat every  |  mutual  |  Heartbeat every   |
 |  5 seconds via    |  restart |  5 seconds via     |
 |  named events     |          |  named events      |
 +--------+----------+          +-------------------+
          |
          v (every 30 s config / 60 s logs)
 +--------+----------+
 |   Backend API     |
 |   Config sync     |
 |   Log upload      |
 |   Blocklist pull  |
 +-------------------+
```

---

## Layer 1: DNS Filtering

The first and most important layer. Every website visit starts with a DNS lookup, so intercepting DNS gives us visibility into all browsing.

### How it works

1. **On startup, all network adapters' DNS is set to 127.0.0.1** (and `::1` for IPv6) via `netsh`. Original settings are backed up and restored on uninstall. Additionally, **WFP blocks all outbound DNS** (port 53 UDP/TCP) except queries from our own process (which are permitted at a higher weight so the agent can forward to upstream). This double layer means apps that hardcode DNS servers still can't bypass the filter.

2. **Local DNS resolver** binds to `127.0.0.1:53` and handles both UDP and TCP.

3. For each incoming query, the server:
   - Parses the DNS wire format (12-byte header + question section)
   - Extracts the queried domain name from the question section
   - Checks the domain against the blocklist manager
   - **If blocked:** IPv4 lookups are answered with `127.0.0.1` (the block page); other record types get an empty answer
   - **If allowed:** forwards the query to upstream DNS and relays the response back

### DNS protocol parsing

DNS messages follow RFC 1035. Our parser handles:

- **Header** (12 bytes): ID, flags (QR, opcode, AA, TC, RD, RA, RCODE), question count, answer count, authority count, additional count
- **Question section**: domain name in label format (length-prefixed segments, terminated by 0x00), query type (A, AAAA, etc.), query class (IN)
- **Compression pointers**: 0xC0 prefix indicates a pointer to an earlier position in the message (max 10 jumps to prevent infinite loops)

### Blocklist manager

Domains are stored in `HashSet<String>` collections, one per category. A site on several lists is always reported under the first of these: Malware, Adult, Gambling, Drugs, Violence, Proxy, Dating, Chat, SocialMedia, Gaming, Streaming. Malware leads because the public adult, gambling and social media lists repeat the whole malware list. The order is that of `FilterCategory` in `agent/src/config/mod.rs`.

Three more reasons are not lists: `BlockedByManager` (the manager's own blocked sites), `OffHours` (no-internet hours) and `NotListed` ("Allowed sites only").

**Public blocklists:** Until signed lists are published (see [Category lists](#category-lists)), the agent downloads blocklists from public sources:
- **Steven Black hosts** — unified hosts, porn, gambling, social media variants
- **OISD** — open-source security blocklist (small and nsfw tiers)

Downloaded lists are **merged** with existing curated entries (HashSet union) rather than overwriting, so manually added domains survive public list updates. Cached for 24 hours in `C:\ProgramData\ContentFilter\blocklists\`.

**Loading:** Reads `.txt` files from `C:\ProgramData\ContentFilter\blocklists\`. Supports formats:
- Bare domain: `example.com`
- Hosts format: `0.0.0.0 example.com` or `127.0.0.1 example.com`
- Comments: lines starting with `#`

**Priority order:**
1. **Whitelist** (always allow, overrides everything)
2. **Blacklist** (always block, overrides categories)
3. **Category lists** (block if category is enabled in config)

**Thread safety:** `std::sync::RwLock` allows concurrent reads during lookups and exclusive write access during reloads.

### Domain matching

For a query like `images.sub.example.com`, the matcher walks up the domain tree:

```
Check: images.sub.example.com  → not in blocklist
Check: sub.example.com         → not in blocklist
Check: example.com             → MATCH in Adult category → BLOCKED
```

This means blocking `example.com` automatically blocks all subdomains.

### Upstream forwarding

Allowed queries are forwarded in this order:
- **Order:** `1.1.1.3`, `1.0.0.3` (Cloudflare, also block malware and adult content), `208.67.222.123` (OpenDNS FamilyShield), then the server the network itself gives out
- **Without the family service:** `1.1.1.1`, `1.0.0.1`, `9.9.9.10`, `8.8.8.8`, then the network's server
- **Timing:** the next server is also asked after 0.7 seconds without an answer, and the first good answer wins. A server that stayed silent is asked last for 30 seconds
- **Nobody answers:** programs get an error reply at once

The network's own server is there for hotels, schools and sign-in pages that block all others. Our category lists still apply to its answers.

The filter's own downloads (updates and category lists) are looked up the same way but skip the PC's own rules, so "Allowed sites only", no-internet hours or a block on GitHub cannot stop updates.

---

### Safe search

`agent/src/dns/safesearch.rs` answers lookups for Google (all country sites), Bing, DuckDuckGo and YouTube with the address of their own safe version, for example `forcesafesearch.google.com`. YouTube uses the moderate setting. Other search engines are not covered.

### Upstream DNS

Lookups go to Cloudflare's family service (`1.1.1.3`), which adds its own adult blocking and forces safe search on Google, Bing and DuckDuckGo. It cannot be told otherwise, so `1.1.1.1` is used instead during a pause, for whitelisted sites, when the Adult category is off, and for search sites when safe search is off.

### No-internet hours

The dashboard stores days, a start and an end, plus the manager's time zone. The server turns the time zone into `utc_offset_minutes` on every sync, because any Windows user can change the PC's own time zone. During these hours every site is blocked except whitelisted ones. The agent checks every 10 seconds, and open connections are ended.

### Web page checking (HTTPS inspection)

Off unless the dashboard turns it on (`inspect_https`). `agent/src/inspect` runs a proxy on `127.0.0.1:17443`, and browser policies point Chrome, Edge, Brave, Vivaldi, Opera, Firefox and Zen at it. It signs pages with this PC's own CA, the one the block page uses.

- **Blocks** single pages (`host/path` starts, compared in one spelling so `/G%61mes` matches `/games`) and file types, by `Content-Type` and by the ending of the address for programs.
- **Never reads** banks (UT1 list, refreshed daily), a built-in list of government, health and payment sites, and the manager's own private sites. If the bank list cannot be loaded, nothing is inspected.
- **Bad certificates** are not hidden. The site is checked against the public roots first, and if that fails the connection is passed through so the browser shows its own warning.
- **Site blocking still applies**, because the proxy looks names up through the DNS filter and its own traffic passes the same firewall rules.
- **Limits:** programs that ignore the browser policies get site blocking only. Pages use HTTP/1.1. A site that sends video under another content type is not recognised.

Page content is neither stored nor logged. The certificates of the 1000 sites used last are kept in memory.

### Category lists

The agent takes the lists from our signed channel: `lists.json` (version, and SHA-384 of each file) and `lists.json.sig`, next to the program updates and signed with the same key (`agent/src/lists.rs`). It checks every 6 hours and when "Check for updates" is pressed, and downloads only lists that changed and are in use. A bad signature, a changed file or an older version is refused and the current lists stay. Until a first signed set is published, the agent collects the lists from the public sources itself.

To publish new lists:

1. `cargo run --release -p content-filter-agent --example build_lists <new folder>` collects them from the sources below and adds our own few sites from `blocklists/`. It stops if a list is suspiciously short; compare the counts it prints with last time.
2. `release-sign lists <key file> <folder> <year.month.day>`
3. Upload every `.txt` file, `lists.json` and `lists.json.sig` to the latest GitHub release. Every later release needs them too, because PCs read from the latest one.

| Category | Source |
|---|---|
| Adult, Gambling, Malware, Social media | StevenBlack hosts, OISD |
| Drugs | The Block List Project |
| VPNs and proxies | HaGeZi |
| Video and music, Games, Dating, Chat, Violence | UT1 blacklists, Université Toulouse Capitole, CC BY-SA 4.0 |

The Chat (268 sites) and Violence (360 sites) lists are small.

---

## Layer 2: WFP Network Blocking

WFP (Windows Filtering Platform) is a kernel-integrated firewall framework built into Windows. It operates at a lower level than application firewalls and cannot be bypassed by user-mode applications.

### Our WFP sublayer

We create a persistent sublayer with a fixed GUID and weight `0x8000`. All our filter rules live in this sublayer. The sublayer persists across service restarts.

### Default rules

Installed atomically in a WFP transaction on startup:

| Rule | Port/Protocol | Action | Purpose |
|------|---------------|--------|---------|
| Permit DNS to the filter | 53 UDP/TCP, loopback | **PERMIT** (weight 15) | Let programs reach our resolver |
| Permit own process DNS | 53 UDP/TCP | **PERMIT** (weight 15) | Let our agent forward DNS queries |
| Block all DNS | 53 UDP/TCP | BLOCK | Prevent direct DNS to external resolvers |
| Block DoH, one rule per address | 443 TCP | BLOCK | Encrypted DNS servers of 11 providers, IPv4 and IPv6 (`DOH_SERVERS` in `rules.rs`) |
| Block DoT | 853 TCP | BLOCK | DNS over TLS |
| Block OpenVPN | 1194 UDP/TCP | BLOCK | OpenVPN protocol |
| Block WireGuard | 51820 UDP | BLOCK | WireGuard protocol |
| Block L2TP | 1701 UDP | BLOCK | L2TP VPN |
| Block PPTP | 1723 TCP | BLOCK | PPTP VPN |
| Block IKEv2 | 500, 4500 UDP | BLOCK | IPsec/IKEv2 VPN |
| Block SOCKS | 1080 TCP | BLOCK | SOCKS proxy |
| Block Tor | 9050, 9150 TCP | BLOCK | Tor SOCKS proxy |
| Block SSH | 22 TCP | BLOCK | SSH tunnels |
| Block WARP | 2408 UDP | BLOCK | Cloudflare WARP |
| Block web proxies | 8080, 3128 TCP | BLOCK | HTTP and Squid proxies |

**`allow_work_tools`** (off unless the server sends it) leaves out the rules for SSH (22), IKEv2 (500, 4500) and L2TP (1701), for git over SSH and a VPN from work. The other rules stay, and connections still only go to addresses our DNS server handed out. The price: with SSH or such a VPN, a person who has a server elsewhere can go around the filter. Use it for someone who needs these tools for work, not for a child.

### What the list of encrypted DNS addresses adds

While the agent runs, the list adds little. Programs can only connect to addresses our DNS server handed out (next section), and it does not hand out names on the Proxy list (when that category is on) or on the built-in list of encrypted DNS names. The list matters in two cases:

- **The agent is not running.** The limit on addresses ends with it, but these rules stay. Encrypted DNS servers that are not on the list can then be reached.
- **Someone points an ordinary name at such a server.** Our DNS server would hand out the address, and this block still wins.

It covers TCP only. HTTP/3 to these servers uses UDP 443, which only the limit on addresses stops.

The list is part of the program, so it changes only with an update. Before a release, run `cargo test -p content-filter-agent -- --ignored encrypted_dns_addresses`. It looks up each provider and names any address that is missing. NextDNS answers with a different server in each place, so only its shared addresses are listed.

### Connections only to addresses from our DNS

`agent/src/wfp/gate.rs` blocks all TCP and UDP 443 (QUIC) to every address, except:

- the local network and this PC
- addresses our DNS server returned for an allowed site. The permit is added before the DNS answer is sent

When a site becomes blocked or a pause ends, addresses used only by blocked sites are withdrawn. Permits not renewed by a lookup for 24 hours are dropped. These filters have their own sublayer in a dynamic WFP session, so Windows removes them if the agent stops. The agent checks them every 15 seconds.

Limits:

- A blocked site that shares an address with an allowed site in use can still be reached by a program that skips DNS. Separating them needs a signed kernel driver.
- UDP on other ports is not limited, because calls in Zoom, Teams and browsers and many games use it by address. A VPN that only uses UDP on an unusual port is not stopped by this, unless its program is known (Layer 3) or `strict_udp` is on.
- Programs that connect to built-in addresses without DNS stop working. Telegram Desktop is a likely example; not tested.

**`strict_udp`** (off unless the server sends it) limits UDP on every port the same way. DNS, the local network and getting an address from the router keep working. Calls by address stop, or fall back to TCP if the program can, and many online games stop. It is meant for a PC where a VPN of this kind was found. Known VPN ports are blocked either way.

### Persistence and auto-repair

- Rules are created as **persistent** (survive engine restarts)
- Every **15 seconds**, the manager compares the installed rules with the expected set
- If they differ, all rules are reinstalled. The same check retries when the Windows firewall service starts late
- Rules stay in place when the service stops, so Safe Mode is not a way around them. Only uninstall removes them
- During normal operation, the dual-service watchdog keeps the agent running, so rules stay active

### Safe wrapper

All WFP API calls (`FwpmEngineOpen0`, `FwpmFilterAdd0`, etc.) are wrapped in safe Rust abstractions using the `windows` crate. Error codes are converted to `Result<_, windows::core::Error>`. The engine handle is closed on `Drop`.

### What still looks at fixed times, and why

| What | How often | Why not a message from Windows |
|---|---|---|
| Firewall rules | 15 seconds | `FwpmFilterSubscribeChanges0` exists, but it would also report every address the agent itself permits, many a minute. Only an administrator can change the rules, and it can only be tested by changing a PC's firewall |
| Running programs | 2 seconds | Without polling this needs either a signed kernel driver or event tracing, which an administrator can stop without a trace. Reading the list of programs is quick, and each program is examined only once |
| Hosts file | 3 seconds | One small file. Reading it costs less than watching the folder |
| Browser proxy policies | 10 seconds | Part of the loop that also follows pauses and the list of banks |

---

## Windows commands that are still used

Most work goes through the Windows API. These places still start a Windows program, on purpose:

| Program | Where | Why it stays |
|---|---|---|
| `netsh` | `agent/src/dns/netcfg.rs`: DNS servers of an adapter | The API for this (`SetInterfaceDnsSettings`) needs Windows 10 version 2004 or newer. This way is tested in the VM, and a mistake cuts the PC's internet |
| `ipconfig /flushdns` | `agent/src/dns/netcfg.rs` | Windows has no documented API for it |
| `ipconfig` | `agent/src/console.rs` | Its text is what the manager wants to read |
| `shutdown` | `agent/src/console.rs`: restart from the dashboard | It shows the notice and counts down. Only testable by restarting a PC |
| `sc` | Setup: create, start, stop, delete and query services, and set recovery | Updates and going back to the old version depend on it. Tested in the VM |
| `icacls` | Setup: permissions of the data folder | It resets a whole folder that another user may have prepared. The agent's own lock (`agent/src/lockdown.rs`) uses the API |
| `reg` | Setup: uninstall entry, tray start, browser policies | Can only be tested by changing a PC's registry, and would gain nothing |
| `dism` | Setup: Windows features | The API is a separate library that is loaded at run time, for no gain |
| `taskkill` | Setup: the tray, and a service that does not stop by itself | Only used after a normal stop failed, or for the tray |
| `cmd` | Setup: deletes the install folder after setup has closed. Tray: opens a web page | A program cannot delete itself. Opening a page has no risk |
| `icacls` | `release-sign`: the private key file | Runs only on the PC where releases are signed |

---

## Layer 3: Process Monitoring

Detects and kills applications that could be used to bypass the filter.

### How it works

1. **Polling loop** runs every 2 seconds using `CreateToolhelp32Snapshot` + `Process32First` / `Process32Next`
2. For each running process, check against the blocked app list:
   - **Name match** (case-insensitive): e.g., `tor.exe`
   - **Path match**: e.g., contains `\Tor Browser\`
   - **Original name**: the name the maker put inside the file, so renaming `openvpn.exe` does not help
   - **Maker**: part of the company name in the file's signature, for example `Psiphon`
   - **Contents**: Tor and its helpers are recognised by a text inside the file
3. If matched: `TerminateProcess` immediately
4. Log the blocked launch (app name, process name, PID, path, reason)

### Default blocked applications

| Application | Executable(s) | Why |
|-------------|---------------|-----|
| Tor Browser | `tor.exe`, `firefox.exe` (in Tor path) | Anonymous browsing |
| OpenVPN | `openvpn.exe` | VPN tunnel |
| WireGuard | `wireguard.exe` | VPN tunnel |
| NordVPN | `nordvpn.exe` | Commercial VPN |
| ExpressVPN | `expressvpn.exe` | Commercial VPN |
| Proxifier | `proxifier.exe` | Proxy tool |
| Psiphon | `psiphon.exe` | Censorship circumvention |
| Ultrasurf | `ultrasurf.exe` | Proxy tool |
| Lantern | `lantern.exe` | Proxy tool |
| DNSCrypt | `dnscrypt-proxy.exe` | Encrypted DNS |
| Stubby | `stubby.exe` | DNS-over-TLS client |
| Cloudflared | `cloudflared.exe` | Cloudflare DNS tunnel |

---

## Layer 4: Registry & Hosts Guard

Prevents bypassing the filter by changing system network settings.

### What it protects

| Setting | Registry Location | Attack it prevents |
|---------|-------------------|--------------------|
| Proxy per PC, not per user | `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\ProxySettingsPerUser` = 0 | Turning on a web proxy or proxy script, which would look names up without the filter |
| Browser proxy | `ProxyMode` (Chromium) and `Proxy\Mode` (Firefox, Zen) under `HKLM\SOFTWARE\Policies` | Giving a browser its own proxy in its settings, on its command line or with an extension |
| Hosts file | `C:\Windows\System32\drivers\etc\hosts` | Mapping blocked domains to real IPs |

### How it works

1. **On startup**, capture known-good values for all monitored settings
2. **When something under `HKLM\SOFTWARE\Policies` changes**, Windows tells the agent, which compares the browser policies a second later. It also looks every 15 seconds by itself. The hosts file is read every 3 seconds
3. **If changed:** revert immediately by writing the known-good values back. Values that are already right are not written or logged
4. **Hosts file:** stored as a SHA-256 hash + content backup in memory; if the hash changes, the file is overwritten with the backup
5. **Proxy settings** are policies written every 10 seconds, so there is nothing per user to watch. A PC that needs a proxy to reach the internet must have it set for the whole PC by an administrator. Uninstalling removes the policies

Both the agent and watchdog run independent registry guards — even if one is killed, the other continues protecting.

### DNS network adapter management

The agent's `dns::netcfg` module handles Windows adapter DNS:

1. **When an adapter or a DNS setting changes**, Windows tells the agent (`NotifyIpInterfaceChange` and `RegNotifyChangeKeyValue`), and a second later, or every 15 seconds in any case, it checks that every connected adapter uses the filter for IPv4 and IPv6, and corrects any that does not. This covers networks joined later and settings changed by hand. No other component sets DNS.
2. **Before the first change** to an adapter, its original setting is saved to `C:\ProgramData\ContentFilter\dns_backup.json`
3. **When the service stops**, adapters keep pointing at the filter. Without it running there is no DNS, so the PC has no internet rather than an unfiltered one
4. **On uninstall:** every adapter that points at the filter gets its original setting back, or automatic DNS if none was saved. Adapters that are unplugged are restored too.

---

## Layer 5: Block Page

When a domain is blocked, the DNS resolver returns `127.0.0.1`. The browser then connects to `127.0.0.1:80`, where our block page server is running.

### Block page server

- Lightweight async HTTP server using tokio `TcpListener`
- Listens on `127.0.0.1:80`
- Parses the `Host` header to identify which domain was blocked
- Injects the domain and category into the HTML template
- Returns a branded page with:
  - Shield icon and "Access Blocked" header
  - The blocked domain name
  - The category (Adult, Gambling, Malware, etc.), or "Blocked by the manager"
  - A timestamp
  - A **Request Unblock** link pointing to `filter.shalomkarr.com/request-unblock?domain=...`
  - A **Report a problem** form
  - Footer branding: `filter.shalomkarr.com`

### Embedding

The HTML template is embedded in the Rust binary at compile time via `include_str!("page.html")`. No external files are needed at runtime.

### Category labels

The `BlockedDomainCache` (a TTL cache with 5-minute expiry) bridges the DNS layer and block page. When the DNS server blocks a domain, it records `(domain → category)` in the cache. When the block page serves a request, it looks up the real category from the cache instead of showing a generic "Restricted" label.

### Dark mode

The page uses `@media (prefers-color-scheme: dark)` CSS to automatically switch between light and dark themes based on the user's system preference.

### TLS Block Page

HTTPS-only sites would show "connection refused" instead of a block page because the HTTP server on :80 can't serve HTTPS. The TLS block page solves this:

1. **Self-signed CA** — On first run, generates a CA certificate ("ShalomKarr Filter CA") and adds it to the PC's list of trusted roots (`agent/src/blockpage/ca_store.rs`)
2. **Per-domain certs** — When a TLS connection arrives on 127.0.0.1:443, the server peeks at the ClientHello to extract the SNI (Server Name Indication) domain, then generates a certificate for that domain signed by the CA
3. **Block page over HTTPS** — Serves the same styled block page with category label over the TLS connection
4. **CA persistence** — CA cert and key are stored at `C:\ProgramData\ContentFilter\ca.crt` and `ca-key.dat`, reused across service restarts. Each start puts the certificate back in the list of trusted roots if it is missing
5. **Period** — From 2026-01-01 until 10 years after it was made. In the last year, or if it was made before version 0.5.0 (valid from 1975 to 4096), it is made again with the same key. Browsers then accept our pages by the old and by the new certificate, so nothing breaks while they are open

What the certificate may sign:

- **Limited:** only certificates for websites (`serverAuth`), and no further authorities (path length 0). A stolen key cannot sign programs that Windows would trust.
- **Not limited to certain sites** (name constraints). The block page needs a certificate for any site that may be blocked, and web page checking needs one for almost every site. A list of allowed names would break both. A list of excluded names would only cover the built-in private sites, because the bank list and the manager's own private sites change all the time, and those sites would lose their block page when a manager blocks them. The key is different on every PC, so a stolen one is of use against that PC only.

Who can read the key: SYSTEM only, like everything in the data folder, plus administrators from setup until the first lock and after an accepted uninstall code. The file is also encrypted by Windows for SYSTEM, with the limits described under [Who can read it](#who-can-read-it). Versions before 0.5.0 kept it unencrypted in `ca.key`, which is removed 150 seconds after a start, like the old settings file.

The key is made at the first start and not at the first blocked page. Firefox reads the list of trusted roots when it starts, and other open browsers may not notice a new entry at once either. A certificate made at the moment of a block could then show an error instead of the block page until the browser is restarted.

This means `https://blocked-site.com` shows a proper block page with the correct domain and category, not a browser error.

---

## Tamper Resistance

### Dual-service architecture

Two independent Windows services run simultaneously and monitor each other:

```
+-------------------+          +-------------------+
|  Filter Agent     |  ------> |  Watchdog         |
|  (Rust + tokio)   |  <------ |  (Rust + std)     |
|                   |  mutual  |                   |
|  If watchdog is   |  restart |  If agent is      |
|  dead > 30s:      |          |  dead > 5s:       |
|  restart it       |          |  restart it       |
+-------------------+          +-------------------+
```

### Bidirectional heartbeat

Uses Windows named events for cross-process signaling:

- **Agent signals:** `Global\ContentFilter_AgentAlive` every 5 seconds
- **Watchdog signals:** `Global\ContentFilter_WatchdogAlive` every 5 seconds
- Each checks the other's event. If not signaled within 30 seconds, the unresponsive service is restarted via the Service Control Manager.

### Why two services?

| Property | Agent | Watchdog |
|----------|-------|----------|
| Runtime | tokio (async) | std threads (no runtime) |
| Dependencies | Many (DNS, WFP, SQLite, crypto) | Minimal (Win32 API, sha2) |
| Binary size | 11.3 MB | 0.6 MB |
| Attack surface | Larger | Minimal |

The watchdog is intentionally minimal. Even if an attacker finds a way to crash the agent (through a malformed DNS packet, for example), the watchdog has almost no attack surface and will restart the agent.

### File integrity

The watchdog computes SHA-256 of `C:\Program Files\ShalomKarr Filter\content-filter-agent.exe` on startup and stores it as a baseline. Every 30 seconds, it re-hashes the file and compares. If the hash changes (binary was replaced or patched), it logs a critical alert.

### WFP rule lifecycle

WFP filter rules are created as persistent (not tied to the engine session). During normal operation, even if the agent process crashes, the WFP rules remain active in the kernel. Every 15 seconds the agent compares the installed rules with the expected set and reinstalls them if they differ. A clean stop leaves them in place; only uninstall removes the rules and the sublayer.

### Registry protection

The agent and the watchdog each revert changes to the hosts file. DNS and proxy settings are kept by the agent alone, which the watchdog restarts if it stops.

### Service hardening

- Both services run as `LocalSystem` (highest privilege)
- **Locked to SYSTEM** (`agent/src/lockdown.rs`): the watchdog runs `content-filter-agent.exe --lock` each time it starts. Administrators can then see the services and start them, but not stop, change or delete them. They cannot open the data folder or change the program folder or the services' registry keys
- When the server accepts an uninstall code, the agent gives administrators access again, and the uninstaller runs as before. If the uninstall is abandoned, the lock returns when the watchdog next starts
- An administrator can still take ownership of the files or run a program as SYSTEM. The person being filtered should have a standard Windows account
- Recovery policy: auto-restart with 0-second delay, 3 retries

---

## Configuration & Encryption

### Config file

Stored at `C:\ProgramData\ContentFilter\config.dat`.

**Contents (before encryption):**

```json
{
  "device_id": "a1b2c3d4...",
  "account_id": "uuid",
  "api_endpoint": "https://filter.shalomkarr.com",
  "dns_upstream": "1.1.1.3",
  "categories": ["Adult", "Gambling", "Malware", "Drugs", "Proxy"],
  "whitelisted_domains": [],
  "blacklisted_domains": [],
  "blocked_apps": [],
  "schedules": [],
  "pin_hash": null,
  "max_pause_minutes": 0,
  "pin_permissions": []
}
```

### Who can read it

What protects the file is the folder: only SYSTEM may open it (see Service hardening). An administrator who takes ownership, or runs a program as SYSTEM, can read everything in it.

The file is also encrypted by Windows (DPAPI) for the SYSTEM account of this PC (`agent/src/secret.rs`). That helps only when the file leaves the folder, for example in a backup. It is no protection against someone who has the whole disk, because Windows keeps its keys there too, unless the disk is encrypted with BitLocker.

Versions before 0.5.0 wrote `config.enc`, encrypted with a key made from the serial numbers of the processor, disk and mainboard. Any program can read those, so that added nothing once the file was out of the folder. The agent still reads such a file and writes the new one at once. It removes the old file 150 seconds after a start, when setup can no longer go back to the previous version, which knows only the old file.

### Plaintext fallback

The installer writes `config.json` (plaintext) to the install directory. On first boot, the agent:
1. Tries to load `config.enc`, then `config.dat` (encrypted config)
2. If both are missing, tries `config.json` (plaintext from installer)
3. Parses the JSON, encrypts it via `save()`, and deletes the plaintext file

This bridges the gap between installer (writes plaintext) and agent (reads encrypted).

### Safe defaults

If the config file is missing, corrupt, or cannot be decrypted, the agent falls back to safe defaults: **all categories blocked, no whitelist, all bypass tools blocked**. This prevents a "delete the config to disable filtering" attack.

### Config hot-reload

Dashboard config changes take effect within 2 minutes without restarting the service:

1. **Sync loop** (`agent/src/sync.rs`): every 30 seconds the agent calls `POST /api/devices/sync`
2. **SharedConfig**: when the returned revision differs, the new policy is saved and broadcast on a `tokio::sync::watch` channel
3. **DNS filter**: `dns::run()` builds the new blocklist in full, swaps it in, then marks the revision as applied
4. **Confirmation**: the agent calls sync again with the applied revision, and the dashboard shows that the PC has the latest changes

5. **Auto-whitelist** — The API endpoint domain (`filter.shalomkarr.com`) is automatically whitelisted so config sync always works, even in whitelist-only mode

### Whitelist-only mode

An optional per-device mode where **all** domains are blocked by default, and only explicitly whitelisted domains are accessible:

- **Config field:** `FilterConfig.whitelist_only: bool` (serde default `false`)
- **BlocklistManager** has `whitelist_only: RwLock<bool>`, updated via `set_whitelist_only()`
- **Domain check order:** whitelist (allow) → whitelist-only mode (block all non-whitelisted) → blacklist → categories
- Toggled per-device from the dashboard; synced via config hot-reload

### Watch-only mode

`FilterConfig.watch_only` (default `false`). The checks still run, but their answer is only recorded:

| Part | In watch-only mode |
|------|--------------------|
| DNS | Answers every site, records `would_block` with the site and category |
| Firewall | Our blocking rules are taken out, and the address gate lets every address through. What the rules would have blocked is not recorded |
| Process monitor | Closes nothing, records `would_block_app` |
| Web page checking | Lets every page through |

- **Who can turn it on:** the setting comes only from the server, in the policy a PC gets with its own token. The server takes it from the PC's manager or a super admin. The local web server on the PC has no way to set it, and only SYSTEM can write the config file.
- **Turning it off:** the next sync puts the rules back and withdraws every address that was looked up meanwhile. The PC tells the server when its firewall is open (`devices.unprotected`), and the dashboard shows "Not protected" until the PC says it is closed again.
- **Never saved:** the config file does not hold it, so a restarted PC blocks until the first sync. It also ends after 10 minutes without an answer from the server, so blocking our server does not keep a PC open.
- `PUT /api/devices/{id}` takes it as its own `watch_only` field. In `settings` it is ignored, so a page opened earlier cannot turn it back on.
- The server records each change in `audit_log`, and the PC reports `watch_only_on` or `watch_only_off`.
- Versions before 0.5.0 ignore the setting and keep blocking, so the dashboard does not offer it for them.

### Presets

`dashboard/presets.js` holds the four presets. They are ordinary settings: categories, safe search, allowed sites and no-internet hours. The server and the PC do not know which preset was used.

---

## Installer & Activation Flow

### GUI installer (`ShalomKarrFilterSetup.exe`)

Native Win32 GUI built in Rust using the `windows` crate (0.58). Statically linked CRT (no VC++ runtime dependency). Three-screen flow:

1. **Key entry screen** — auto-focused text field for 32-character hex activation key; supports keyboard input and `/KEY=` command-line pre-fill
2. **Progress screen** — validates key format, calls activation API, installs services, writes a first gambling list
3. **Done screen** — shows success with link to `filter.shalomkarr.com/account`

### Activation key flow

```
Admin Dashboard                     Installer on Device
───────────────                     ───────────────────
1. "Add Device" → name it
2. Server generates 32-char hex
   activation_key, stores in DB
3. Shows key to admin
                                    4. User downloads installer
                                    5. Pastes activation key
                                    6. POST /api/devices/activate
                                       { activation_key, hostname }
                                    7. Server returns { device_id, account_id,
                                       device_token } and clears the key (single-use)
                                    8. Installer writes config.json with
                                       those three + api_endpoint
                                    9. Installs + starts agent/watchdog services
                                    10. Agent encrypts config on first boot
```

The activation key is single-use — once consumed, it's set to NULL in the database. This prevents key reuse across multiple machines.

### What the installer does

0. **Activate device** — POST to `/api/devices/activate`, get device_id, account_id and device_token
1. **Create install directory** — `C:\Program Files\ShalomKarr Filter\`
2. **Write config** — `config.json` with device_id, account_id, device_token, api_endpoint
3. **Download programs** — agent, watchdog and tray from the latest GitHub release, checked against the signed `update.json`, into the install directory
4. **First gambling list** — Writes the 10 sites of `blocklists/gambling.txt` to `C:\ProgramData\ContentFilter\blocklists\`. It matters only until the agent has downloaded the full lists, or while it cannot. The DNS server the agent asks (1.1.1.3) already blocks adult and malware sites, but not gambling
5. **Install services** — `sc.exe create` for both services as LocalSystem, auto-start
6. **Start services** — `sc.exe start` for both
7. **Register uninstaller** — Writes to `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ShalomKarrFilter` for Add/Remove Programs
8. **Create Start Menu shortcut** — Dashboard `.url` shortcut in Start Menu
9. **Register tray app** — Adds `ShalomKarrFilterTray.exe` to `HKLM\...\Run` for auto-start at login

### Uninstaller

The same EXE handles uninstall when invoked with `/uninstall` or `--uninstall`:

1. Asks for the uninstall code and has it checked (see Uninstall code below)
2. Stops the watchdog, then the agent, and ends the tray app
3. Runs `content-filter-agent.exe --cleanup`: original DNS back, firewall rules and certificate removed
4. Deletes both services
5. Removes our browser policies, and policy keys that are left empty
6. Turns Windows features back on only if the installer turned them off
7. Removes the data folder, Start Menu entries and registry entries, and the install folder once its window closes

It can be started from Windows Settings, the Start Menu or the tray menu.

---

## PIN System

### Admin-set device PIN

The admin sets a PIN of at least 4 characters for each device via the dashboard. The PIN hash (PBKDF2-SHA512, 100K iterations) is stored in the device config (synced from backend). Five wrong tries lock PIN entry for a minute.

### What the PIN can do

| Action | PIN required | Admin dashboard required |
|--------|-------------|------------------------|
| View filter status | No | No |
| Temporary pause | Yes (time-limited) | No |
| Request domain unblock | No | No (request goes to admin) |
| Change categories | — | Yes |
| Edit blocklists | — | Yes |
| Uninstall | — | Yes (one-time code) |

### Temporary pause

1. User opens the status page (`http://127.0.0.1/`, Start Menu or tray) and enters the PIN. Five wrong tries refuse all PINs for 1 minute, doubling each time up to 64
2. Selects pause duration (up to `max_pause_minutes` set by admin)
3. Agent pauses DNS blocking for that duration (WFP rules stay active)
4. Timer counts down; filtering resumes automatically, or at once with "Turn filter back on", which needs no PIN
5. The pause is logged and uploaded to the backend

---

## Uninstall Protection

### Uninstall code

1. The admin opens the device in the dashboard and chooses **Get uninstall code**
2. The user starts the uninstall from Windows Settings and types the 8-digit code
3. The uninstaller passes the code to the agent (`POST http://127.0.0.1/api/uninstall`), which checks it with the server using the device token
4. Only then are the services stopped, network settings restored, and files, policies and certificate removed

Codes are random, work once, expire after one hour, belong to one device, and are replaced when a new one is issued. Five wrong codes lock uninstall attempts for 30 minutes. Checking a code needs an internet connection and a running agent.

Without a code, administrators cannot stop or delete the services either (see [Service hardening](#service-hardening)).

---

## Backend API (Cloudflare Workers + D1)

### Stack

- **Runtime:** Cloudflare Workers (TypeScript)
- **Database:** Cloudflare D1 (SQLite at the edge)
- **Auth for managers:** a random session token, kept 24 hours in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie. Page scripts cannot read it. The database keeps only its hash, so signing out, changing or resetting the password, and suspending an account take effect at once. Requests that change something also need the header `X-Filter-Dashboard: 1` and, when the browser sends one, our own `Origin`
- **Auth for PCs:** a secret token for each device
- **Passwords:** PBKDF2-SHA-256 with 600,000 rounds. Older hashes had 100,000 and are replaced at the next sign-in
- **Page headers:** every answer carries a content security policy that allows no inline script. No other website may read the API (no CORS headers)
- **Email:** Resend API (free tier) for codes and notifications. Mail that anyone can ask for without a password stops at 50 a day, so sign-in codes still go out
- **Deployment:** `npx wrangler deploy` from repo root (config in `wrangler.jsonc`) to `filter.shalomkarr.com`
- **Dashboard assets:** served from `dashboard/` directory via Cloudflare Assets binding at `/admin/*`
- **Public pages:** `/download` (installer download), `/account` (device management), `/` (block page)

### Endpoints

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `POST` | `/api/auth/register` | None | Create IT partner account (pending email verify) |
| `POST` | `/api/auth/login` | None | Login → password check → sends OTP email |
| `POST` | `/api/auth/verify-email` | None | Verify email with 6-digit code → status becomes `pending` (admin approval) |
| `POST` | `/api/auth/verify-login-otp` | None | Complete login with the emailed code → session cookie |
| `POST` | `/api/auth/logout` | None | End this session |
| `POST` | `/api/auth/resend-otp` | None | Send a new code. For a login code it needs the challenge from `/api/auth/login` |
| `POST` | `/api/auth/forgot-password` | None | Send password reset code |
| `POST` | `/api/auth/reset-password` | None | Reset password with code |
| `GET` | `/api/account/profile` | Session | Get user profile |
| `PUT` | `/api/account/profile` | Session | Update profile |
| `POST` | `/api/account/change-password` | Session | Change password |
| `GET` | `/api/dashboard/stats` | Session | Dashboard stats (device count, active, blocked today, pending unblocks) |
| `GET` | `/api/logs` | Session | Global activity logs with device_id/event_type filtering |
| `GET` | `/api/devices` | Session | List user's devices |
| `POST` | `/api/devices` | Session | Create device → returns activation_key |
| `POST` | `/api/devices/activate` | None | Installer activates with key → gets device_id, account_id and device_token |
| `GET` | `/api/devices/{id}` | Session | Get device details |
| `PUT` | `/api/devices/{id}` | Session | Update device config (name, settings, pin_permissions, max_pause_minutes) |
| `DELETE` | `/api/devices/{id}` | Session | Remove device |
| `POST` | `/api/updates` | Session | Ask PCs to update now: `{"device_ids": [...]}`, or `{}` for all of the account's PCs |
| `PUT` | `/api/devices/{id}/pin` | Session | Set the PIN, whether it may pause, and the longest pause |
| `GET` | `/api/devices/{id}/logs` | Session | Activity logs of one PC. Same filters and paging as `/api/logs`; `X-Total-Count` gives the number of all matches |
| `GET` | `/api/devices/{id}/unblock-requests` | Session | Device-specific unblock requests |
| `POST` | `/api/devices/sync` | Device | Send the applied revision, get the current policy, its revision and any pause command. Also marks the device as seen |
| `POST` | `/api/devices/logs` | Device | Upload activity logs |
| `POST` | `/api/devices/unblock-request` | Device | Ask the admin to allow a domain |
| `POST` | `/api/devices/reports` | Device | Send a problem report. The PC picks the id, so sending twice stores it once. 20 per hour per PC |
| `GET` | `/api/reports` | Session | Problem reports from the account's PCs |
| `PUT` | `/api/reports/{id}` | Session | `{"done": true}` or `false` |
| `POST` | `/api/devices/{id}/pause` | Session | Pause filtering for `minutes` (1 to 1440) |
| `DELETE` | `/api/devices/{id}/pause` | Session | Resume filtering |
| `POST` | `/api/devices/{id}/commands` | Session | Remote console: ask the PC to run one of the fixed commands |
| `GET` | `/api/devices/{id}/commands` | Session | Commands and what the PC answered |
| `POST` | `/api/devices/commands/{id}` | Device | Send a command's answer |
| `POST` | `/api/devices/{id}/uninstall-code` | Session | Issue a one-time uninstall code |
| `POST` | `/api/devices/uninstall` | Device | Redeem an uninstall code |
| `GET` | `/api/partners` | Session | List partner accounts (filterable by status) |
| `PUT` | `/api/partners/{id}/approve` | Super Admin | Approve partner |
| `PUT` | `/api/partners/{id}/deny` | Super Admin | Deny partner |
| `PUT` | `/api/partners/{id}/suspend` | Super Admin | Suspend partner |
| `PUT` | `/api/partners/{id}/activate` | Super Admin | Reactivate partner |
| `GET` | `/api/unblock-requests` | Session | List all unblock requests (filterable by status) |
| `PUT` | `/api/unblock-requests/{id}` | Session | Approve or deny unblock request |
| `GET` | `/api/blocklist` | Session | List blocklist entries (filterable by category) |
| `POST` | `/api/blocklist` | Super Admin | Add blocklist entry |
| `DELETE` | `/api/blocklist/{id}` | Super Admin | Remove blocklist entry |

**Device auth:** `Authorization: Bearer <device_token>`. The token is issued once at activation and only its SHA-256 is stored. PINs are checked on the PC, so they work offline.

### Rate limiting

Counts are kept in D1.

- **Per address:** 5 wrong tries in 15 minutes lock that address out of the action for 30 minutes. For signing up, asking for a new code and asking for a password reset, every request counts.
- **Per account, from all addresses together:** 30 wrong passwords, 5 codes of each kind an hour.
- **Per code:** 5 wrong guesses, then the code is dead. A new code cancels the older ones, and every code works once.

An hourly cron job removes old counts.

### Signing in

1. `/api/auth/login` checks the password, sends a 6-digit code by email and returns a random `challenge`. The server keeps only its hash.
2. `/api/auth/verify-login-otp` needs the code and that challenge, so a code is worthless without the password. Asking for a new code needs the challenge too.

A forgotten password is replaced with an 8-digit code from an email. Someone who can read a manager's mailbox can therefore still take over the account.

### User roles and registration flow

| Role | Permissions |
|------|------------|
| `super_admin` | Manage all accounts, approve/deny/suspend partners, global blocklist management |
| `it_partner` | Manage own devices, view own device logs and unblock requests |

**Registration flow:**
1. The owner's account → `super_admin`, approved at once. It needs the server's `BOOTSTRAP_SECRET` and is refused once there is an owner
2. All other accounts → `it_partner`, `pending_verification`
3. User verifies email with 6-digit code → status becomes `pending`
4. Super admin approves → status becomes `approved`, notification email sent
5. Approved users can log in (password + OTP) and manage devices

### Database schema (D1)

```sql
accounts            (id TEXT PK, email UNIQUE, name, organization, application_reason,
                     password_hash, role, status, parent_id, reviewed_at, reviewed_by, created_at)
devices             (id TEXT PK, device_id TEXT UNIQUE, name, managed_by FK→accounts,
                     pin_hash, max_pause_minutes DEFAULT 0, pin_permissions DEFAULT '[]',
                     settings DEFAULT '{}', activation_key, last_heartbeat, token_hash, applied_revision,
                     applied_at, agent_version, update_state, created_at)
device_commands     (id TEXT PK, device_id FK, command, argument, created_by, created_at, sent_at, output)
device_pauses       (id TEXT PK, device_id FK, started_at, expires_at, cancelled DEFAULT 0, created_by)
activity_log        (id TEXT PK, device_id FK, event_type, details, created_at)
uninstall_challenges (id TEXT PK, device_id FK, challenge_code, response_code,
                     expires_at, used DEFAULT 0, created_at)
blocklist_entries   (id TEXT PK, category, domain, added_by, created_at)
unblock_requests    (id TEXT PK, device_id FK, domain, reason, status DEFAULT 'pending',
                     reviewed_by, reviewed_at, created_at)
problem_reports     (id TEXT PK, device_id FK, kind, domain, message, version, created_at, received_at, done_at)
email_otps          (id TEXT PK, account_id FK, code, purpose, expires_at, used DEFAULT 0, created_at, challenge_hash)
password_resets     (id TEXT PK, account_id FK, code, expires_at, used DEFAULT 0, created_at)
rate_limits         (key TEXT PK, attempts, first_attempt, last_attempt, locked_until)
```

---

## Activity Logging

### Local storage

SQLite database at `C:\ProgramData\ContentFilter\logs.db` with five tables:

| Table | Columns | What it logs |
|-------|---------|-------------|
| `dns_queries` | timestamp, domain, query_type, result (the category), blocked | Blocked sites, once in five minutes each |
| `blocked_apps` | timestamp, exe_name, reason | Closed programs. `exe_path` and `sha256` exist but stay empty |
| `bypass_attempts` | timestamp, attempt_type, details, reverted | Detected tamper attempts |
| `service_events` | timestamp, event_type, message | Service start/stop/errors |
| `reports` | id, created_at, kind, domain, message, version | Problem reports that are not sent yet, at most 20 |

### Problem reports

`POST http://127.0.0.1/api/report` takes `kind` (`should_open`, `should_block`, `other`), `domain` and `message`. `agent/src/report.rs` keeps only the site name from an address and removes personal details before anything is stored: email and street addresses, phone numbers, everything after the site name in a web address, the names of accounts and user folders on the PC, and words after "my name is". The page then shows the person the text that was kept. The agent sends waiting reports every minute, together with the logs, and deletes each one once the server has it.

### Retention

- Records older than **30 days** are automatically deleted
- Cleanup runs every **6 hours**
- Thread-safe access via `Mutex<rusqlite::Connection>`

### Backend upload

Every minute the agent sends up to 100 waiting entries of each kind to `POST /api/devices/logs`, and marks them as sent once the server has them. They wait on the PC while there is no internet.

---

## Remote console

The dashboard can run a fixed list of commands on a PC: `status`, `network`, `events`, `programs`, `check <site>`, `restart-filter`, `restart-pc`. There is no shell, and no port is opened on the PC.

1. `POST /api/devices/:id/commands` stores the command. Only the PC's manager or a super admin can do this, and it is written to the audit log.
2. The agent collects waiting commands with its normal sync (every 30 seconds, then every 3 seconds for 3 minutes). Each command is handed out once. One that is not collected within 10 minutes never runs.
3. The agent runs it (`agent/src/console.rs`) and sends the text back to `POST /api/devices/commands/:id`.

Results are cut at 16,000 characters. Commands older than 30 days are deleted when the next one is added. `programs` shows program names only, and `events` leaves out websites.

---

## Safe Mode

Windows starts only listed services in Safe Mode with Networking. The agent lists itself and the watchdog under `SafeBoot\Network` each time it starts, and uninstall removes both entries. Safe Mode without networking has no internet.

---

## Updates

A release is the four programs plus `update.json` (version and SHA-384 of each file) and `update.json.sig` (ECDSA P-384). The public key is built into the agent and setup from `release/update-key.pub`.

1. The agent checks every 6 hours, or at once when the dashboard asks: "Check for updates" on one PC, or "Update all PCs" / "Update chosen PCs" on the device list. A PC that is off gets the request when it is back. The list shows each PC's version and how its update went.
2. It ignores versions that are not higher than its own, and refuses a list with a bad signature or a file that does not match. Refusals appear in the device activity as `update_rejected`.
3. It downloads into the locked data folder and starts the new setup program with `/apply-update`.
4. Setup keeps the old programs and puts the new files in place while the filter still runs. Only then does it restart the service. The agent hands its list of allowed addresses to the new version, so open calls and downloads are not cut.
5. The new version has 90 seconds to answer with its version and download through its own DNS and firewall, twice, 15 seconds apart. Otherwise the old programs come back and the dashboard shows `update_failed`. That version is not tried again for a day.

New site names cannot be looked up while the service restarts. If the PC loses power during a failed update, the old programs are not put back by themselves.

Setup makes the same signature and file checks before it installs anything.

### Making a release

1. Raise `version` in the root `Cargo.toml` and build with `cargo build --locked --release --workspace`.
2. Sign the folder: `target/release/release-sign sign <key file> target/release`.
3. Add the signed category lists to the same release (see [Category lists](#category-lists)).
4. Upload the four programs, `update.json`, `update.json.sig`, `lists.json`, `lists.json.sig` and every `.txt` list to the GitHub release, and mark it as latest.

Keep the private key off GitHub and in more than one safe place. Without it, installed PCs cannot be updated.

---

## System Tray App

`ShalomKarrFilterTray.exe` is a lightweight Win32 app (no runtime) that sits in the system tray:

- **Context menu:** status, a line when web pages are checked, Status and pause, Report a problem, Open Dashboard, Uninstall, Exit
- **Status and pause:** Opens `http://127.0.0.1/`. If the agent does not answer, shows whether the two services run
- **Dashboard shortcut:** Opens `filter.shalomkarr.com/admin` in default browser
- **Auto-start:** Registered in `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` by installer

---

## Browser Extension

MV3 extension for per-tab filter visibility, force-installed via enterprise policy on all major browsers:

- **Manifest V3** — service worker (`background.js`) for Chromium, background scripts for Firefox/Zen + popup UI (`popup.html`)
- **Badge:** Updates based on pause status from `http://127.0.0.1/api/pause-status`
- **Popup:** Shows current domain, filter status (active/paused), and block state
- **Request Unblock:** Sends domain to `http://127.0.0.1/api/request-unblock`, which the agent forwards to the backend for admin review
- **Host permissions:** `http://127.0.0.1/*` only (communicates with the local agent)
- **Icons:** Blue shield with white lock (16, 48, 128px PNGs)
- **Gecko ID:** `shalomkarr-filter@shalomkarr.com` (for Firefox/Zen)

### Force-Install via Enterprise Policy

Two extension packages are built — CRX2 for Chromium browsers, XPI for Firefox-based browsers:

1. **Build:** `node extension/build-crx.js` generates `key.pem` (first run), packs `dashboard/shalomkarr-filter.crx` + `dashboard/shalomkarr-filter.xpi`, writes `dashboard/updates.xml`, and outputs the extension ID
2. **Hosting:** Worker serves `/shalomkarr-filter.crx` (`application/x-chrome-extension`), `/shalomkarr-filter.xpi` (`application/x-xpinstall`), and `/updates.xml` (`application/xml`)
3. **Chromium policy:** Installer adds an `ExtensionInstallForcelist` entry for Chrome, Edge, Brave, Vivaldi, and Opera, in the first free number so entries of other products stay:
   - `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist\<free number>` = `<extension-id>;https://filter.shalomkarr.com/updates.xml`
   - Same pattern for `Microsoft\Edge`, `BraveSoftware\Brave`, `Vivaldi`, `Opera Software\Opera`
4. **Firefox/Zen policy:** Installer adds our entry to the `ExtensionSettings` JSON policy and keeps what is already there:
   - `HKLM\SOFTWARE\Policies\Mozilla\Firefox` → `ExtensionSettings` = `{"shalomkarr-filter@shalomkarr.com": {"installation_mode": "force_installed", "install_url": "https://filter.shalomkarr.com/shalomkarr-filter.xpi"}}`
   - Same for `Policies\Zen\Zen`
5. **DoH policies:** Installer disables DNS-over-HTTPS for all browsers at install time (the agent puts them back when they change)
6. **Result:** All browsers auto-install the extension on next launch; user cannot uninstall it (managed by policy)
7. **Uninstall:** The uninstaller removes only our own extension entries and DoH policies

---

## Bypass Prevention — Windows Feature Disabling

The installer disables Windows features that provide isolated network stacks capable of bypassing DNS filtering:

| Feature | Why |
|---------|-----|
| **WSL** (`Microsoft-Windows-Subsystem-Linux`) | WSL2 runs a full Linux kernel with its own DNS resolver, bypassing the host filter entirely |
| **Virtual Machine Platform** (`VirtualMachinePlatform`) | Required by WSL2 and other VMs; disabling prevents WSL2 from functioning |
| **Windows Sandbox** (`Containers-DisposableClientVM`) | Isolated environment with its own network stack |
| **Hyper-V** (`Microsoft-Hyper-V-All`) | Full hypervisor that creates VMs with independent networking |

- Features are disabled via `dism /online /disable-feature /norestart` during install
- Failures are silently ignored (some features aren't available on Windows Home)
- The installer records which of them it turned off, and the uninstaller turns only those back on
- VirtualBox, VMware and similar programs are not blocked by this. Add them to the PC's blocked apps if needed

---

## Summary

Each line can be checked in the code. Other filters were not measured, so there is no comparison with them.

| Subject | What this filter does | Where |
|---|---|---|
| **Language** | Rust, compiled to native programs. No runtime to install | `agent/`, `watchdog/`, `installer/`, `tray/` |
| **Network filtering** | Windows Filtering Platform, IPv4 and IPv6 | `agent/src/wfp/` |
| **Encrypted DNS** | Known servers blocked by name (Proxy list) and by address (11 providers), DNS over TLS by port, and turned off in browsers by policy | `agent/src/wfp/rules.rs`, `agent/src/registry/` |
| **VPN and proxy ports** | OpenVPN, WireGuard, L2TP, PPTP, IKEv2, SSH, SOCKS, WARP, Tor. `allow_work_tools` opens SSH, L2TP and IKEv2 | `agent/src/wfp/rules.rs` |
| **Repair** | Agent and watchdog restart each other. Firewall rules, DNS settings, browser policies and the hosts file are put back | `watchdog/`, `agent/src/wfp/manager.rs`, `agent/src/registry/` |
| **Agent program** | The watchdog compares its SHA-256 every 30 seconds and writes a change to its own log. It does not undo it; the locked folder is what prevents it | `watchdog/src/file_integrity.rs` |
| **Settings file** | In a folder only SYSTEM can open, and encrypted by Windows | `agent/src/secret.rs`, `agent/src/lockdown.rs` |
| **Block page** | On the PC itself, with dark mode and pausing by PIN | `agent/src/blockpage/` |
| **Server** | Cloudflare Workers and D1. The source is in this repository | `workers/` |
| **Size** | Agent 11.3 MB, watchdog 0.6 MB, tray 0.3 MB, setup 5.5 MB (build of 2026-12-23) | |

Memory use has not been measured.
