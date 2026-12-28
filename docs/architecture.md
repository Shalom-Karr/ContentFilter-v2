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
| `content-filter-watchdog.exe` | Rust (std threads) | Starts the agent when it stops, replaces it when it hangs, and puts back a changed agent file or hosts file |
| `ShalomKarrFilterTray.exe` | Rust (Win32, WebView2) | Tray icon and desktop window: status, requests, dashboard, uninstall |
| Cloudflare Worker | TypeScript | Remote API + dashboard at `filter.shalomkarr.com` — device management, config sync, blocklists, admin/account pages |
| `ShalomKarrFilterSetup.exe` | Rust (Win32 GUI) | Installer/uninstaller — activation key, service install, Add/Remove Programs, blocklist seeding |
| Browser Extension | JavaScript (MV3) | Filter status and unblock requests in Chromium browsers and Firefox. Does not install by itself on a home PC yet |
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
 |  Sign of life     |  mutual  |  Sign of life      |
 |  every 5 seconds  |  restart |  every 5 seconds   |
 |  (named event)    |          |  (named event)     |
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

Domains are stored in `HashSet<String>` collections, one per category. A site on several lists is always reported under the first of these: Malware, Adult, Gambling, Drugs, Violence, Weapons, AlcoholTobacco, Proxy, RemoteControl, Piracy, Dating, Chat, Ai, SocialMedia, Gaming, Videos, Music, Comics, Astrology, Gossip, Sports, Forums, Webmail, FileSharing, Crypto, Money, Jobs, Travel, Food, Shopping, News, Health, Education, Religion, ShortLinks, Ads. Malware leads because the public adult, gambling and social media lists repeat the whole malware list. The order is that of `FilterCategory` in `agent/src/config/mod.rs`. A category name the agent does not know is left out, so one added later cannot make the settings unreadable. Agents before 0.5.0 stop taking changes when they meet a name they do not know.

Four more reasons are not lists: `BlockedByManager` (the manager's own blocked sites), `OffHours` (closed at this hour, see [Set hours](#set-hours)), `NotListed` (the PC opens only the sites on the list) and `Unknown` (the PC opens only some kinds of sites, and this one is on no list of theirs).

**Where they come from:** only our signed lists (see [Category lists](#category-lists)). Until a PC has them, it uses the first gambling list that setup wrote, reports the problem `lists`, and asks again every 15 minutes.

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

**Allowed and blocked under one another:** the closer name wins. With `school.example` allowed and `games.school.example` blocked, the games part stays blocked. The same name in both lists is allowed.

**Always open:** Windows Update, Defender's updates and the Windows clock are not touched by set hours or by the mode, because a PC that never gets them is less safe. A manager can still block them by name.

### Upstream forwarding

Allowed queries are forwarded in this order:
- **Order:** `1.1.1.3`, `1.0.0.3` (Cloudflare, also block malware and adult content), `208.67.222.123` (OpenDNS FamilyShield), then the server the network itself gives out
- **Without the family service:** `1.1.1.1`, `1.0.0.1`, `9.9.9.10`, `8.8.8.8`, then the network's server
- **Timing:** the next server is also asked after 0.7 seconds without an answer, and the first good answer wins. A server that stayed silent is asked last for 30 seconds
- **Nobody answers:** programs get an error reply at once

The network's own server is there for hotels, schools and sign-in pages that block all others. Our category lists still apply to its answers.

**Names of a network:** some names are asked only at the network's own DNS servers: names under a connected network's DNS suffix, the PC's domain or its search list, one-word names, `.local`, `.lan`, `.home.arpa`, `.internal`, and reverse lookups of private addresses. Servers given out by the network (DHCP) and servers typed in by hand both count, IPv4 and IPv6, but only if their own address is private or link-local. If two networks are connected, the one with the longest matching suffix is asked. Suffixes shared by everyone, such as `com`, are ignored.

If the network's server gives a public address for a name under a suffix, as offices do for their website, the public servers are asked and their answer counts. Local-only names such as `nas.lan` never go to a public server. If only the network knows a name and its IPv6 address is public, the IPv6 lookup gets an empty answer, not "no such name": Windows would take that as the answer for IPv4 too. If a suffix's network has no DNS server inside it, its names are looked up like any other.

All other names go to the public servers first. If those say the name does not exist, the network's servers are asked too, for at most 0.3 seconds. In every case the network's answer counts only if each address in it is private (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7) and it does not lead to a blocked name. Otherwise whoever controls the router could give a made-up name a blocked site's address. `wpad` is never accepted, because browsers look for a proxy under that name. In the modes `sites` and `kinds`, such names must be on the allowed list.

Limits: DNS servers typed in after the filter took over are not used. IPv6 servers known only from router announcements are missed. Windows sends names with a policy table (NRPT) rule straight to that rule's server, and the firewall blocks this, except for the servers of a work VPN (next paragraph).

**A work VPN with rules in Windows' policy table (NRPT).** Windows sends the names in such a rule straight to the rule's server, past the filter. With `allow_work_tools` on, the firewall lets `svchost.exe`, which holds Windows' DNS client, ask exactly the servers in those rules, on port 53, and only those with a private address (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7). The agent reads the rules every 15 seconds (`policy_servers` in `agent/src/dns/netcfg.rs`), both those of programs and those of a group policy. Why this is not a way around the filter:

- Only an administrator, or a member of Network Configuration Operators, can add a rule. No other program can ask these servers itself
- The answers do not pass the filter, so their public addresses are not permitted either (see [Connections only to addresses from our DNS](#connections-only-to-addresses-from-our-dns)). Only servers inside the work network open. A rule for all names therefore leaves the PC without websites, and so does a public website of the office that is named in a rule, unless its address was already permitted for another site


The filter's own downloads (updates and category lists) are looked up the same way but skip the PC's own rules, so a strict mode, set hours or a block on GitHub cannot stop updates.

---

### Safe search

`agent/src/dns/safesearch.rs` answers lookups for Google and Yandex (all country sites), Bing, DuckDuckGo, Brave Search and YouTube with the address of their own safe version, for example `forcesafesearch.google.com`. YouTube uses the moderate setting. Startpage lookups go to `safe.startpage.com` too, but it is not confirmed that this hides explicit results. Other search engines are not covered.

### Upstream DNS

Lookups go to Cloudflare's family service (`1.1.1.3`), which adds its own adult blocking and forces safe search on Google, Bing and DuckDuckGo. It cannot be told otherwise, so `1.1.1.1` is used instead during a pause, for whitelisted sites, when the Adult category is off, and for search sites when safe search is off.

### Set hours

The dashboard stores rows of days, a start, an end and `opens`, plus the manager's time zone. The server turns the time zone into `utc_offset_minutes` on every sync, because any Windows user can change the PC's own time zone. The agent checks every 10 seconds, and open connections are ended when something changes.

| `opens` | On screen | In these hours, in every mode |
|---------|-----------|-------------------------------|
| `nothing` | "Nothing opens" | No site opens, not even those on the manager's list |
| `list` | "Only the sites on your list open" | As in the mode `sites`: the manager's list opens and nothing else, also no allowed kinds and no page parts |
| missing | what it does in the current mode | Rows from before 0.5.1: `list` in the mode `all`, `nothing` in `sites` and `kinds` |

- **Overlap:** the strictest row counts (`Opens` in `agent/src/config/mod.rs` is in that order). In the mode `sites` a `list` row changes nothing.
- **Priority:** Full Internet Block, watch-only mode and a pause win over set hours. Our own server and the names under "Always open" stay open.
- **Page parts:** a site that loads parts from other names needs those names on the list too, as in the mode `sites`.
- **What is said:** `/api/status` gives `hours` (`list_opens` and `until`, or null) and `allowed_sites`, a number. The status page, the block page and the dashboard's Overview make one line of it. "Until" is when what opens changes, so two rows that follow each other count as one.
- **Older filters ignore `opens`.** 0.5.0 treats every row as one without it. 0.4.0 leaves the list open in every mode. So "nothing" could be less strict there than chosen, and "list" on 0.5.0 stricter. The server answers 409 "Needs filter version 0.5.1 for these hours" when a change would bring such a row, also when only the mode changes, and the dashboard does not offer it. If a PC goes back to an older version later, its row says what the PC does for now.

### Web page checking (HTTPS inspection)

Off unless the dashboard turns it on (`inspect_https`). `agent/src/inspect` runs a proxy on `127.0.0.1:17443`, and browser policies point Chrome, Edge, Brave, Vivaldi, Opera, Firefox and Zen at it. It signs pages with this PC's own CA, the one the block page uses.

- **Blocks** single pages (`host/path` starts, compared in one spelling so `/G%61mes` matches `/games`) and file types, by `Content-Type` and by the ending of the address for programs.
- **Never reads** banks (UT1 list, from our signed channel), a built-in list of government, health and payment sites, sign-in pages and patient portals found by their name on any site (such as `login.` or `mychart.`, unless the manager blocked a page there), and the manager's own private sites. If the bank list cannot be loaded, nothing is inspected.
- **Bad certificates** are not hidden. The site is checked against the public roots first, and if that fails the connection is passed through so the browser shows its own warning.
- **Site blocking still applies**, because the proxy looks names up through the DNS filter and its own traffic passes the same firewall rules.
- **Limits:** programs that ignore the browser policies get site blocking only. Pages use HTTP/1.1. A site that sends video under another content type is not recognised.

Page content is neither stored nor logged. The certificates of the 1000 sites used last are kept in memory.

### Category lists

The agent takes the lists from our signed channel: `lists.json` (version, and SHA-384 of each file) and `lists.json.sig`, next to the program updates and signed with the same key (`agent/src/lists.rs`). It checks every 6 hours and when "Check for updates" is pressed, and downloads only lists that changed and are in use. A bad signature, a changed file or an older version is refused and the current lists stay. The signature is kept next to the list and checked every time it is read, so a planted `lists.json` counts as none. The agent takes no list from anywhere else. A PC that never received signed lists keeps the first gambling list from setup and reports the problem `lists`.

To publish new lists:

1. `cargo run --release -p content-filter-agent --example build_lists <new folder>` collects them from the sources below and adds our own sites from `blocklists/` and the Polish gambling register. It stops if a list is suspiciously short, if any list blocks a site of `MUST_OPEN` (`agent/src/dns/blocklist.rs`), or if a basic kind blocks a site of `tests/lists/allow.txt`. Compare the counts it prints with last time, and measure: `node tests/lists/measure.mjs <new folder> <tranco csv> <phishing feed>`. The top sites come from https://tranco-list.eu, the feed from https://openphish.com/feed.txt; both can be left out. `DETAILS=1` also prints the missed and the wrongly blocked names.
2. `release-sign lists <key file> <folder> <year.month.day>`
3. Upload every `.txt` file, `lists.json` and `lists.json.sig` to the latest GitHub release. `LISTS-LICENSES.txt` and `GPL-3.0.txt` are among them: the build writes them, and they are not in `lists.json`, because a PC refuses a set with such names. Every later release needs them too, because PCs read from the latest one.

| Category | Public sources | Our own list (`blocklists/`) also has |
|---|---|---|
| Adult | OISD NSFW, HaGeZi NSFW | |
| Gambling | HaGeZi gambling, medium; the Polish register of blocked gambling sites | Sites with a British licence |
| Malware | HaGeZi threat intelligence feeds, medium | |
| Drugs | UT1 | Licensed cannabis shops in New York, sites that sell medicines illegally (Czech register), Curlie |
| Violence | UT1 (`agressif`, `dangerous_material`), ShadowWhisperer (`Shock`) | |
| VPNs and proxies | HaGeZi | |
| Dating | UT1 | Curlie |
| Social media | HaGeZi, UT1, v2fly | |
| Chat | UT1, v2fly | |
| AI | UT1, ShadowWhisperer, v2fly | |
| Illegal downloads, Ads and trackers | HaGeZi | |
| Videos, Games, Crypto, Forums and blogs, Web mail, File sharing, Celebrities, Remote control, Short links | UT1 | |
| Music, Shopping, News, Sports, Banking and money, Jobs, Comics | UT1 | Curlie |
| Religion, Education, Travel, Food, Health, Astrology, Weapons, Alcohol and tobacco | None | Curlie |

What the sources ask for (read on 2026-12-24):

| Source | Licence | What it asks for |
|---|---|---|
| [HaGeZi](https://github.com/hagezi/dns-blocklists) | [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) | A list made from it is under GPL-3.0 too, and a copy of the licence goes with it |
| [OISD](https://oisd.nl) | [GPL-3.0](https://github.com/sjhgvr/oisd/blob/main/LICENSE) | The same |
| [v2fly](https://github.com/v2fly/domain-list-community), as plain lists by [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat) | MIT, the plain lists [GPL-3.0](https://github.com/MetaCubeX/meta-rules-dat/blob/master/LICENSE) | The same |
| [UT1, Université Toulouse Capitole](https://dsi.ut-capitole.fr/blacklists/index_en.php), read from a [copy that is renewed daily](https://github.com/cbuijs/ut1) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) | Name the source; the same licence, or GPL-3.0 where it is mixed with a list above |
| [ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists) | [Unlicense](https://github.com/ShadowWhisperer/BlockLists/blob/master/LICENSE) | Nothing |
| [Curlie](https://curlie.org/docs/en/rdf.html) | [CC BY 3.0](https://curlie.org/docs/en/license.html) | This sentence: With content from Curlie.org - the largest human-edited directory of the web. Contribute by submitting a website or becoming an editor. |
| [Gambling Commission, Great Britain](https://www.gamblingcommission.gov.uk/public-register/businesses/download) | [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/) | This sentence: Contains public sector information licensed under the Open Government Licence v3.0. |
| [Polish register of gambling sites](https://hazard.mf.gov.pl/), Ministry of Finance of Poland | None stated, see below | We name it as the source |
| [New York, licensed cannabis shops](https://data.ny.gov/d/jskf-tt3q) | [OPEN-NY terms](https://data.ny.gov/dataset/OPEN-NY-Terms-Of-Use/77gx-ii52) | Lawful use |
| [SUKL, Czech Republic](https://opendata.sukl.cz) | [Its own open data terms](https://opendata.sukl.cz/podminky-uziti-otevrenych-dat) | Name SUKL as the source |

**Which data may be in one file:** `build_lists` knows the licence of every source and stops when a source is unknown or two do not go together. Then it writes `LISTS-LICENSES.txt`.

- **CC BY-SA 4.0 and GPL-3.0:** allowed in that direction, and the file is under GPL-3.0. [Creative Commons](https://creativecommons.org/share-your-work/licensing-considerations/compatible-licenses/) and the [FSF](https://www.gnu.org/licenses/license-list.html#ccbysa) both say so.
- **CC BY 3.0 (Curlie) and GPL-3.0:** kept apart. The FSF names only CC BY 4.0 as fit for the GPL. So Gambling and Chat have no names from Curlie. That costs one match: Chat has 15 of 54 instead of 16.
- **CC BY 3.0 and CC BY-SA 4.0:** together, under CC BY-SA 4.0. The [Creative Commons FAQ](https://creativecommons.org/faq/#can-i-combine-material-under-different-creative-commons-licenses-in-my-work) allows mixing BY into BY-SA. It does not speak of these two versions.
- **Open Government Licence v3.0:** its text says it fits CC BY 4.0, which fits the GPL.

**The Polish register** states no licence. We think its use is allowed, for these reasons from the Polish [act of 11 August 2021 on open data and the reuse of public sector information](https://eli.gov.pl/api/acts/DU/2023/1524/text.html): everyone may reuse what a public office offers in its own computer system (article 5), without conditions and free of charge except in the cases the act names (articles 14 and 17). An office that sets conditions has to say so where it offers the data (article 11, paragraph 4), and on 2026-12-24 we found none on the pages of the register or in its description for programs, only the line "Copyrights Ministerstwo Finansów" at the foot. One point stays open: the rule that silence means "no conditions" is written only for the official bulletin and the data portal (article 11, paragraph 5), and this register is on a site of its own. This is our reading, not legal advice.

The names from Curlie are front pages from a copy of 2026-02-02 that are also among the million most visited sites of Tranco, except under Dating, where all are in. The most visited ones were checked by hand. The names from the British, New York and Czech registers are of 2026-12-24 and do not renew themselves. In the British register only companies with a licence for remote casino, bingo or betting were taken: it also has charities with a lottery.

How many sites each list matches is in [PROOF.md](../PROOF.md). `misfiled` in `blocklist.rs` takes out known sites that a public list has in the wrong place, not all of them. Videos also closes YouTube Music, which is part of YouTube.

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
| Block DoT and DoQ | 853 TCP/UDP | BLOCK | DNS over TLS and over QUIC |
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
| Permit local network | Any, local addresses | **PERMIT** (weight 5) | This PC, the home network, DHCP |
| Block QUIC to an address not from DNS | 443 UDP | BLOCK (weight 3) | The address gate below permits the others |
| Permit UDP and ping | UDP, ICMP type 8, ICMPv6 type 128 | **PERMIT** (weight 2) | Calls and games use UDP by address. Left out with `strict_udp` |
| Permit network messages | ICMP types 3, 11, 12; ICMPv6 types 1 to 4, 130 to 136, 143 | **PERMIT** (weight 2) | "Packet too large" and "cannot get there", and how IPv6 finds routers and neighbours |
| Block address not from DNS | Every protocol and port | BLOCK (weight 1) | Everything the address gate below has not permitted: all TCP, and tunnels such as GRE, ESP and 6in4 |

**`allow_work_tools`** (off unless the server sends it) is for git over SSH and a VPN from work. It opens this and nothing else:

- The rules for SSH (22 TCP), IKEv2 (500, 4500 UDP), L2TP (1701 UDP), OpenVPN (1194 UDP and TCP) and WireGuard (51820 UDP) are left out, for every program
- The programs of WireGuard and OpenVPN are no longer closed: `wireguard.exe`, `openvpn.exe`, the folder `C:\Program Files\OpenVPN*`, and files signed by their makers. A program under Blocked apps is still closed. Other VPN programs on the list below stay closed. Some that are not on it bring their own `openvpn.exe` or `wireguard.exe`, and those parts are no longer closed either
- ESP (protocol 50) may go to any address. IPsec VPNs send their data in it when no router on the way changes addresses
- Windows may ask the DNS servers of a work VPN, see [Upstream forwarding](#upstream-forwarding)

The other rules stay, and connections still only go to addresses our DNS server handed out, also inside the tunnel. **The price:** with SSH or such a VPN, a person who has a server elsewhere can go around the filter, for example with a proxy on the server's private address. WireGuard and OpenVPN are free and need no permission from an office, so this is easier than with the older VPNs. Use the switch for someone who needs these tools for work, not for a child.

Limits, none tried with a real VPN yet: a VPN server given as an address and not as a name is not reached over TCP, and with `strict_udp` not over UDP either. A WireGuard tunnel for all traffic (`0.0.0.0/0`) with a DNS server in its settings lets the PC ask only that DNS server ([WireGuard's own rule](https://github.com/WireGuard/wireguard-windows/blob/master/docs/netquirk.md)), which the filter does not allow, so no name opens. Use a tunnel for the addresses of the office only.

### What the list of encrypted DNS addresses adds

While the agent runs, the list adds little. Programs can only connect to addresses our DNS server handed out (next section), and it does not hand out names on the Proxy list (when that category is on) or on the built-in list of encrypted DNS names. The list matters in two cases:

- **After an update to a version that has more addresses.** An address permitted a moment before is then closed.
- **Someone points an ordinary name at such a server.** Our DNS server would hand out the address, and this block still wins.

It covers TCP only. HTTP/3 to these servers uses UDP 443, which only the limit on addresses stops.

The list is part of the program, so it changes only with an update. Before a release, run `cargo test -p content-filter-agent -- --ignored encrypted_dns_addresses`. It looks up each provider and names any address that is missing. NextDNS answers with a different server in each place, so only its shared addresses are listed.

### Connections only to addresses from our DNS

The rules in `rules.rs` block TCP, UDP 443 (QUIC) and every protocol that is neither TCP, UDP nor ICMP, to every address. Only these are permitted:

- the local network and this PC
- addresses our DNS server returned for an allowed site, for TCP, UDP and ICMP. `agent/src/wfp/gate.rs` adds the permit before the DNS answer is sent

When a site becomes blocked or a pause ends, addresses used only by blocked sites are withdrawn. The agent checks the permits every 15 seconds.

**How long an address stays open:** 4 hours after the last lookup. An open TCP connection counts as a lookup, so a long download, a mail program or a remote session is not cut, and the 4 hours begin when it ends. No program is told to remember an answer for more than 1 hour (`limit_remembering` in `agent/src/dns/server.rs`), so Windows and browsers ask again long before the address closes. The other 3 hours are for programs that look a name up once and connect later. Before 0.5.1 it was 24 hours, also for open connections. What goes over UDP and needs a permit (QUIC, and with `strict_udp` calls and games too) is cut once when it lasts more than 4 hours without a new lookup, because Windows does not say where UDP goes.

**Why every port stays open:** mail, games, calls, printers and remote access use hundreds of ports. Someone with a server of their own can put a proxy on port 443 as well, so a list of ports would break programs and stop nobody. The ports in the table above are blocked for permitted addresses too.

**During a pause** every name is answered, so the address of every site that is looked up opens. The blocked ports and protocols stay blocked, and programs still cannot use an address without a lookup. When the pause ends, the addresses of blocked sites are withdrawn and connections to them end.

**It fails closed.** The blocking rules are persistent. The permits belong to the agent's own WFP session, so Windows removes them if the agent is killed, and only the local network can be reached until it runs again. A normal stop, which only SYSTEM can ask for, leaves the current permits in place so an update does not cut open calls and downloads. All of it is in the one sublayer that versions before 0.5.0 also empty at start, so going back to an older version does not leave the PC without internet.

Limits:

- A blocked site that shares an address with an allowed site in use can still be reached by a program that skips DNS. Separating them needs a signed kernel driver.
- **UDP on other ports is not limited**, because calls in Zoom, Teams and browsers and many games use it by address. A VPN or proxy that uses UDP on an unusual port is not stopped by this, unless its program is known (Layer 3) or `strict_udp` is on.
- **Ping is not limited** unless `strict_udp` is on. Any program can put data into a ping, and no condition of Windows' firewall sees its size or contents, so a slow tunnel made of pings gets through. Other ICMP messages that nobody needs are blocked.
- **The local network is open**, except the ports in the table above. A proxy or VPN server on another device in the house can be used on any other port. Browsers under our policy and Windows' own proxy setting cannot be pointed at it, but a program with a proxy setting of its own can. 100.64.0.0/10 counts as local too, because some providers and routers use it.
- **Virtual machines and shared connections.** A virtual machine in NAT mode (VirtualBox, VMware) uses the internet through a program on this PC, so the rules count for it. A bridged one puts its packets on the network card below Windows' own network code, where no rule of ours sees them, also not during Full Internet Block. The same is true for other programs with a network driver of their own, which only an administrator can install. Traffic that Windows itself passes on (its mobile hotspot, and virtual machines of Hyper-V) is not limited either: blocking it would end the mobile hotspot, and setup turns the Hyper-V features off. Put the programs of virtual machines under Blocked apps where they are not needed.
- **Connections that others start** to this PC are left to Windows' own firewall, which asks for an administrator before it lets a program accept them.
- Programs that connect to built-in addresses without DNS stop working. Telegram Desktop is a likely example; not tested.

**`strict_udp`** ("Block unknown calls", off unless the server sends it) limits UDP on every port, and ping, the same way. DNS, the local network and getting an address from the router keep working. Calls by address stop, or fall back to TCP if the program can, and many online games stop. It is meant for a PC where a VPN of this kind was found. Known VPN ports are blocked either way.

### Only installed programs can go online

`FilterConfig.only_installed`, off unless the server sends it (the Child preset turns it on). The rules above say which addresses are open, for every program alike. This switch says which programs may use them. `agent/src/wfp/programs.rs` holds the rules, `agent/src/process/online.rs` decides about each program.

**The rules** are in a sublayer of their own, "ShalomKarr Filter, programs". Windows lets a connection through only if both sublayers do, so neither can open what the other blocks. For IPv4 and IPv6, for connections that go out and those that come in:

| Weight | Rule |
|---|---|
| 6 | Block pings that go out, for everyone, also for Windows and administrators: Windows' core sends the pings of all programs, so the firewall cannot tell whose they are |
| 1 | Block TCP and UDP for everyone. Without an address, so it also counts inside the house and on this PC itself (127.0.0.1) |
| 5 | Permit SYSTEM, Windows' service accounts, and programs an administrator started with the Windows prompt (`ALE_USER_ID` with a security descriptor), and `System`, the core of Windows |
| 5 | Permit each installed program, by its exact path (`ALE_APP_ID`), four rules for each |

Other protocols are left to the rules above: a standard user cannot open them, and Windows needs some to find routers and neighbours.

**What counts as installed.** The file is on the drive of Windows, and nobody but Windows and administrators owns or can change the file or its folder, or can move or delete one of the folders above it. The rights are read, not guessed from the path: some folders in Program Files and Windows are open to everyone. Of the Store apps only those count that come with Windows (`COME_WITH_WINDOWS`), because anyone can install from the Store without an administrator: the apps that Microsoft names as preinstalled in [Policy-based in-box app removal](https://learn.microsoft.com/en-us/windows/configuration/policy-based-inbox-app-removal/policy-based-inbox-app-removal) without Quick Assist, those of Windows 10 in [Keep removed apps from returning during an update](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update) without App Installer, Family Safety, and parts of Windows such as the Store itself and Windows Security. Others of Microsoft, such as WinDbg or Power Automate, need the manager like every Store app. Other drives, USB sticks and shared folders never count: whoever prepared them chose the rights that Windows reads there.

**Which file is looked at.** A path is only a name, and the person chooses names. So the agent takes the name of the running process as Windows keeps it, opens that file once in the exact form (`\\?\`), and asks the open file for its rights, its original name and its full name (`Image` in `agent/src/process/identity.rs`). It then asks Windows whether this file is what runs. If not, or if Windows does not say, the program gets nothing. Windows' own protected processes say nothing; they are left out where only an administrator could have put the file there. Ordinary paths are not enough, because Windows changes some names before it looks. Its function for version information does so even with an exact path, so the agent reads that part of the file itself. A program that was started under another name than the full one of its file is refused, because the rules go by the full one. The process monitor and the program list of Full Internet Block use the same open file. When the file of a running program cannot be opened, or what is in it is locked, the monitor tries again at each look. After 5 tries, about 10 seconds, it closes the program if a person started it and people can change the place it is in. An installed program is never closed for this, nor one on another PC. A game on another drive that keeps its own file locked would be closed; add it by installing it on the drive of Windows.

**Windows' own tools** and languages that run what they are given stay offline for people, wherever the file is and whatever it is called (file name and original name). Windows itself, services and administrators can still use them. The list is `TOOLS`, from Microsoft's recommended block list for App Control and more of the same kind:

| Kind | Examples | What an ordinary home notices |
|---|---|---|
| Commands and scripts | `powershell`, `cmd`, `wscript`, `cscript`, `mshta`, `wmic`, `wsl` | Nothing. Scripts that download something stop |
| Programs that run a library or a package | `rundll32`, `regsvr32`, `dllhost`, `msiexec`, `installutil`, `wwahost` | Little. An installer that loads parts from the internet needs the Windows prompt. Old Store apps made of web pages stop |
| Compilers and debuggers | `msbuild`, `csc`, `vbc`, `dotnet`, `cdb` | Nothing. A program started through `dotnet.exe` stops |
| Fetching and sending | `curl`, `ftp`, `tftp`, `certutil`, `bitsadmin`, `nslookup`, `ssh` | Nothing |
| Languages | `python`, `node`, `java`, `perl`, `ruby`, AutoHotkey | Minecraft: Java Edition cannot join servers. Lessons in programming lose the network |

`ping` and `tracert` do not work while the switch is on. Remote Desktop stays as it is. Office macros run inside Word and Excel, which must go online, so they are not stopped by this.

**How the agent learns a program.** Nothing is listed in advance. Every 2 seconds it looks at the programs that people started, and Windows tells it at once about each connection that these rules refused (`FwpmNetEventSubscribe1`). An installed program is then permitted for good. So the first connection of a program that was never seen before can fail once, and works when the program or the person tries again. One look takes about a second at most and reads at most 4 signatures; what is left comes with the next look, installed programs first. New settings and the check of the rules come before the messages about refused connections. What is learned is kept in `known-programs.json` in the agent's folder, and the rights are read again every 10 minutes and at each start.

Why not otherwise: a list of all programs in advance would be some thousand rules on an ordinary PC and still miss the next one. Conditions on the account or the integrity level alone cannot tell a browser from a self-made program, because both run as the same person. The firewall has no reliable condition for a whole folder.

**It fails closed.** The rules are persistent, so without the agent a new program stays offline and a known one has what it has today, the local network. If the rules cannot be installed, the rules for addresses stay as they are, the dashboard shows a problem (`programs`), and the agent tries again every 2 seconds. Uninstall removes them. When an update is undone, setup removes them and the browser policies below before the old version starts, because one from before 0.5.2 does not know them. If that fails, the reason is in the result of the update, and setup's service tries again at each start of the PC.

**An older setup program** (0.5.1 and before) does not know these rules. Used to uninstall 0.5.2, it leaves them behind, and programs that were not seen before stay offline although there is no filter. Start the setup program of 0.5.2 or later then: it finds rules or browser policies without a filter, asks, and removes them, with all else of the filter in the network settings, certificates and browsers. That needs an administrator, but no code, because no filter is there. Installing again with it also puts everything in order.

**A program in a personal folder** can be allowed by the manager, on the page of the PC; a family can do so for its own PCs. What is saved is the maker in the signature and the original name inside the file, never a path or file name (`online_programs`). The person could put another file in its place, so the agent holds the file while the program runs: nobody can change, rename or delete it then. Only after that it lets Windows check the signature; what was found out before does not count. It also checks that every running program of that path runs that very file, then and again every 2 seconds. If another one appears under the name, the maker's program is closed out on this PC until the settings change, and the manager sees a bypass attempt (`program_swapped`). The permits belong to the agent's session and end with the program or the agent. A tool from the list cannot be allowed, and neither can a file of more than 400 MB, because the check would take too long. A Store app is allowed by its package name and the maker's id. Everyone can make Windows tell large and small letters apart in a folder of their own, and the firewall does not: a second file there would have the permit of the first. So a program below such a folder is closed out in the same way, whether a second one runs or not. What is left: up to 2 seconds until the agent notices, once until the settings change or the agent starts anew.

**What the manager sees:** each refused program once a day (`program_refused`: file name, reason, and maker if Windows trusts the signature), at most 30 a day. The path is not sent, because it holds the person's name.

**With other settings**

| Setting | What counts |
|---|---|
| Watch-only mode | Nothing is refused. Every 2 seconds the agent looks which programs have a connection and records what it would refuse (`would_block_net`). Very short connections are missed |
| Full Internet Block | Both count, so the stricter rule wins |
| Pause | Opens sites, not programs. The switch stays on |
| Work tools | Decides about ports and VPNs, this switch about programs. With both on, SSH programs (`ssh`, `scp`, PuTTY, WinSCP) may go online when they are installed; the other tools may not |
| Block unknown calls | Independent. The Child preset turns both on |

**Browsers.** While the switch is on, policies in `HKLM` for Chrome, Edge, Brave, Vivaldi and Opera forbid remote control of the browser, running it without a window, turning on developer mode for extensions, and helper programs of extensions that were not installed by an administrator. This can stop the link between a browser extension and a password manager that was installed for one person only. A policy that someone else set stays. They go when the switch goes off and at uninstall. Firefox has no such policies.

**What this stops**

- A program that someone wrote or downloaded, started from the desktop, Downloads, Temp, another drive or a USB stick: no TCP, no UDP, no ping, not to the internet, not to other devices in the house, not to programs on this PC
- The same program under the name of an installed one, or put in the place of an allowed one
- A script in PowerShell, Python, Node and the other tools above, as long as it uses its own connection
- An installed browser that a self-made program steers through the browser's own remote control, except Firefox

**What it does not stop**

- **Code inside an allowed program.** A person can change the memory of their own programs, load a library into them, or start some of them with settings that make them run a script. Windows allows that, and only a driver or App Control could forbid it. This is the largest gap. It takes more skill than writing a tunnel, and tools for it exist
- **Programs that run add-ons or scripts of their own**: editors, games with mods, programs built on a browser engine, Office macros
- **A browser window inside another program** (WebView2). The page is loaded by Microsoft's own installed program, so it works for a self-made one too. It reaches only the sites that are open
- **Web pages** that carry other data through a site that is open. Only the list of sites limits that
- **Names.** Windows' DNS service asks for every program, and the filter's DNS server cannot see for which. With "Only sites on my list" or "Only kinds of sites I allow" the filter does not pass on names that are not open, so nothing leaves this way. With "Everything except what I block" a slow tunnel through names of one's own domain stays possible
- **Windows' own services.** Its transfer service (BITS) fetches and sends files for any program, and its file sharing opens shared folders in the house for any program. Both reach only addresses that are open
- **Another account** on this PC, if the person knows its password

Not yet seen on a PC: everything in this section is covered by unit tests only.

### Full Internet Block

`FilterConfig.full_block` replaces the rules above with `full_block_rules()` in `rules.rs`, in one transaction. Everything is blocked at six layers: connections this PC starts, those that others start, and traffic it passes on for a virtual machine or hotspot, each for IPv4 and IPv6. Open connections end too, because Windows checks them again when the rules change. What is left:

| Permitted | For which program | Where |
|---|---|---|
| Everything | Any | This PC itself (127.0.0.0/8, ::1) |
| UDP 53 | Our agent | Any address |
| Any port | Our agent | Addresses it looked up for our server and downloads (the permits of `gate.rs` are then tied to the agent), and TCP inside the local network |
| DHCP (UDP 67, 547) | `svchost.exe` | Any address |
| IGMP, and the ICMPv6 messages that find the router and neighbours | Any | IGMP only in the local network |
| "Packet too large" messages, incoming | Any | Any address |
| TCP 631, 515, 9100 to 9107, 5357, 5358 | Windows' print programs (`spoolsv.exe`, `spoolsvworker.exe`, `PrintIsolationHost.exe`, `dasHost.exe`) | Local network |
| TCP 5357, 5358 | `svchost.exe` | Local network |
| UDP 5353, 3702, 161, 5355 | The print programs and `svchost.exe` | Local network and its multicast addresses |

"Local network" here is 10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7 and fe80::/10. A printer with a public address does not work during the block.

- **It fails closed** like the address gate: the rules are persistent and the setting is saved, so ending the agent or restarting the PC changes nothing. Uninstall removes them, and an older version empties the sublayer at start.
- **A web proxy on another device** is no way out for a browser, on a printer port either: the ports are open to Windows' own programs only. What remains: a device in the house that works with someone on this PC can receive what is printed, and pass it on. Windows' file transfer service (BITS) runs in `svchost.exe`, so a device that offers a proxy on port 5357 or 5358 could be used through it.
- **Not open:** SMB (445). It would open every shared folder in the house, and current Windows 11 reaches a shared printer over other ports anyway. A printer that another PC shares does not work during the block; one with its own network connection does. WSD printers that print over port 80 or 3911 must be added by IPP or as a TCP/IP printer. The makers' own scan and ink programs cannot reach the printer.
- **Not seen:** a bridged virtual machine, see the limits in the section above.
- **DNS:** every name leads to the block page, in every mode, also allowed sites, page parts and Windows Update, except exactly our server's name. Names that no public server knows (one word, or an ending such as `.local`, `.lan`, `.home` or `.internal`, see `is_never_public` in `agent/src/dns/netcfg.rs`) are asked only of servers inside the network and accepted only with addresses inside it. A printer whose name has a public ending, such as `.box`, must be added by its address. Blocked names are not logged during the block, because every program keeps looking for the internet.
- **Page checking:** the proxy refuses every request and ends open connections, because it runs inside the agent, which the firewall lets out.
- **Updates:** setup cannot go online itself then. It takes the agent's word (`server_reached` in `/api/pause-status`) for whether the new version reaches our server.
- **Also stopped:** Windows' own updates, its clock, and the internet check, so Windows shows "No internet".

### Persistence and auto-repair

- Rules are created as **persistent** (survive engine restarts)
- `programs.rs` does the same for its own sublayer
- Every **15 seconds**, the manager compares every filter in our sublayer with those it installed: the number Windows gave it, and what it does (layer, action, weight, addresses, ports, protocols and programs). So one that was deleted, replaced or changed is noticed, and so is one that someone else added
- The permits of `gate.rs` are compared by number. Windows has no function to change a filter, only to delete it and add a new one, and that gets a new number. The rules are also compared by content, because they are kept on the disk
- If anything differs, all of it is put back, filters of others in our sublayer are removed, and the manager sees a bypass attempt (`firewall_changed`). The same check retries when the Windows firewall service starts late
- **Limit:** only our own sublayer is looked at. An administrator can add a sublayer with rules that win over ours, and the check does not see that
- Rules stay in place when the service stops, so Safe Mode is not a way around them. Only uninstall removes them
- The watchdog starts the agent again when it stops or hangs, so rules keep being checked

### Safe wrapper

All WFP API calls (`FwpmEngineOpen0`, `FwpmFilterAdd0`, etc.) are wrapped in safe Rust abstractions using the `windows` crate. Error codes are converted to `Result<_, windows::core::Error>`. The engine handle is closed on `Drop`.

### What still looks at fixed times, and why

| What | How often | Why not a message from Windows |
|---|---|---|
| Firewall rules | 15 seconds | `FwpmFilterSubscribeChanges0` exists, but it would also report every address the agent itself permits, many a minute. Only an administrator can change the rules, and it can only be tested by changing a PC's firewall |
| Running programs, looked at twice: to close some, and for the rules for programs | 2 seconds | Without polling this needs either a signed kernel driver or event tracing, which an administrator can stop without a trace. Reading the list of programs is quick, and each program is examined only once |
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
| `sc` | Setup: create, start, stop and delete services, and set recovery | Updates and going back to the old version depend on it. It was tested in the VM, and a unit test cannot cover it without changing the services of a PC. Whether a service has stopped is asked through the API |
| `icacls` | Setup: permissions of the data folder | Another user may have prepared this folder. With `/L`, `icacls` changes a link itself and not what it leads to. The function the agent's own lock uses (`agent/src/lockdown.rs`) has no such choice |
| `dism` | Setup: Windows features | The API is a separate library that is loaded at run time, for no gain |
| `taskkill` | Setup: the tray, and a service that does not stop by itself | Only used after a normal stop failed, or for the tray |
| `cmd` | Setup: deletes the install folder after setup has closed | A program cannot delete itself |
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
   - **Maker**: part of the company name in the file's signature, for example `Psiphon`. Here the signature is not checked, because the name only ever closes a program: a faked one closes the program of whoever faked it. Where a signature lets a program run (Full Internet Block, below), Windows checks it first, without going online
   - **Contents**: Tor and its helpers, v2ray, Xray, sing-box, Clash (mihomo), OpenVPN and WireGuard are recognised by a text inside the file (`way_around` in `agent/src/process/identity.rs`). Checked on 2026-12-24 with v2ray 5.53.0, Xray 26.12.22, sing-box 1.14.11, mihomo 1.19.35 and nekoray 4.0.1, and with `openvpn.exe` 2.5.10, 2.6.12 and 2.7.10 and WireGuard for Windows 1.1.1. So a copy of these without its signature and original name is still closed. A copy that was packed or built to hide this text is not found, and neither are other VPN programs without their signature, for example those built on OpenVPN 3 or on WireGuard's library
   - What was found in a file is remembered until the file changes. The change is taken from the number in Windows' own journal of the drive, because anyone can give a file the size and time of another. On a drive without such a journal, a file is read again for each start
3. If matched: `TerminateProcess` immediately
4. Log the blocked launch (app name, process name, PID, path, reason)

### Only listed programs (Full Internet Block)

While `full_block` is on and `allowed_programs` is not empty, `agent/src/process/allowed.rs` decides about each program that a person opened. Programs of Windows' service accounts and in session 0 are left alone. Of the others, these may run:

1. Files in `C:\Windows` that Windows or an administrator put there, except those that run commands or scripts (`cmd`, `powershell`, `wscript`, `cscript`, `mshta`, `msbuild`, `regsvr32`, `wmic` and similar; the full list is `WAYS_AROUND`), unless listed. So sign-in, Explorer, Settings, the screen keyboard, input methods and print dialogs go on, and so does everything else in that folder, such as Registry Editor or the old Notepad.
2. Our own programs, Microsoft Defender, the touch keyboard, and store packages that are part of Windows (known by the maker's id at the end of the folder name).
3. A listed program, by file name or original name, that an administrator put under Program Files. Also programs in a folder below it (Adobe Reader's window), and one with the same name and another ending (`soffice.bin`).
4. A listed program anywhere else, if its original name is on the list **and** its signature is valid. A browser renamed to `winword.exe` is closed. So is an unsigned program in a personal folder, even when it is listed: install it for all users.
5. Office's helpers with Microsoft's valid signature, and programs under Program Files with a valid signature of known makers of drivers, printers, virus protection and screen readers. Browsers of those makers are not included.

The owner of the file tells who put it there: TrustedInstaller, SYSTEM or the administrators. A blocked app stays blocked when it is also listed. The event names the closed program, at most once an hour for each file.

Limits: a program runs for up to about 2 seconds before it is closed, it is not prevented from starting. The list keeps people from opening other programs; it does not stop someone skilled from running code inside a Windows program that must stay open, such as `rundll32` or `msiexec`. That code has no internet either, because the firewall blocks every program. Whoever has an administrator password can install a program under a listed name. Input methods and helpers of makers not on our list are closed until the manager adds them. A certificate that was withdrawn still counts, because the PC cannot ask.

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
| v2ray, sing-box, Clash (mihomo) | `v2ray.exe`, `sing-box.exe`, `mihomo.exe`, `verge-mihomo.exe` | Proxy tool |
| Their windows | `v2rayn.exe`, `clash-verge.exe`, `clash for windows.exe`, `nekoray.exe`, `nekobox.exe` | Proxy tool |

`clash.exe` and `xray.exe` are not blocked by name, because a compiler and a cloud tool are called that too. The proxy tools of that name are recognised by their contents. With `allow_work_tools` on, OpenVPN and WireGuard are allowed.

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
4. **Hosts file:** its content is kept in memory; if the file is changed or deleted, the content is written back (`watchdog/src/hosts_guard.rs`, used by both services). A file that cannot be read when the service starts, because another program holds it, is learned as soon as it can be read

   What is there when the service starts is taken as right. Nothing on the PC could say otherwise: many PCs have entries of their own there, for example for work. Only an administrator can change the file, and who changes it while the filter does not run could change a saved copy as well. It also gives little: an address from the hosts file opens only if our DNS server gave out the same one for an allowed site
5. **Proxy settings** are policies written every 10 seconds, so there is nothing per user to watch. A PC that needs a proxy to reach the internet must have it set for the whole PC by an administrator. Uninstalling removes the policies. While page checking is off, a complete proxy policy of another product stays as it is. Turning page checking on replaces it, and turning it off does not bring it back

The watchdog also puts back the hosts file, on its own. It does not watch the registry.

### DNS network adapter management

The agent's `dns::netcfg` module handles Windows adapter DNS:

1. **When an adapter or a DNS setting changes**, Windows tells the agent (`NotifyIpInterfaceChange` and `RegNotifyChangeKeyValue`), and a second later, or every 15 seconds in any case, it checks that every connected adapter uses the filter for IPv4 and IPv6, and corrects any that does not. This covers networks joined later and settings changed by hand. No other component sets DNS.
2. **Before the first change** to an adapter, its original setting is saved to `C:\ProgramData\ContentFilter\dns_backup.json`
3. **When the service stops**, adapters keep pointing at the filter. Without it running there is no DNS, so the PC has no internet rather than an unfiltered one
4. **On uninstall:** every adapter that points at the filter gets its original setting back, or automatic DNS if none was saved. Adapters that are unplugged are restored too. The saved settings are deleted only when every one was put back, so uninstalling can be tried again.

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
  - The category (Adult, Gambling, Malware, etc.), or "Blocked by the manager". During Full Internet Block the header says so, and there is no Request Unblock button
  - A timestamp
  - "For how long?" with five choices, 1 hour chosen, and a **Request Unblock** button, which posts to the agent's own `/api/request-unblock`; the agent passes the request to the server
  - A **Report a problem** form
  - Footer branding: `filter.shalomkarr.com`

### What is recorded

When a browser opens a page (`Sec-Fetch-Dest: document`, or `Accept: text/html` where the browser sends no such header) on a site that the DNS server blocked in the last 5 minutes, the agent records `page_blocked` with `domain`, `page` and `reason`. `page` is the path, at most 200 characters, without `?` and `#`. The same page counts once a minute. Pictures, scripts and frames are not recorded, and neither is a site that only pretends to be blocked. Web Page Checking records the pages it refuses in the same way. In watch-only mode nothing is refused, so there is no such entry.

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
|  Watchdog stopped |  restart |  Agent stopped:   |
|  30 s, or silent  |          |  start at once.   |
|  60 s: restart it |          |  Silent 60 s:     |
|                   |          |  restart it       |
+-------------------+          +-------------------+
```

### Heartbeat

Each service gives a sign of life every 5 seconds through a Windows event, and checks the other one every 5 seconds (`watchdog/src/heartbeat.rs`, `watchdog/src/service_monitor.rs`).

- The events are `Global\ContentFilter_AgentBeat` and `Global\ContentFilter_WatchdogBeat`. An event switches itself off when the other side has seen it, so each sign counts once
- The agent sends from the tokio runtime that does the filtering, and the watchdog from its main loop. This shows that the runtime still works. It does not show that every part of the agent does: one stuck task among healthy ones is not noticed
- **Stopped:** the watchdog starts the agent at its next check. The agent starts the watchdog after 6 checks (30 seconds). Windows also restarts a service that ended unexpectedly, after 5 seconds the first time
- **Hung:** after 12 checks in a row without a sign (60 seconds) the process is ended, and Windows or the other service starts it again. The process number comes from the Windows service manager and is checked again just before the process is ended
- **Starting:** a process is never ended in its first 36 checks (3 minutes). After it was ended, the new one gets the same time, so a program that always hangs is ended once every 3 minutes at most
- **Sleep:** only checks that took place count. A gap of more than 15 seconds between two checks starts the count again, so a PC that slept or was paused does not lose a healthy service
- **Older versions** do not make these events. A service whose event does not exist is started when it stops, but never ended
- **Setup** holds `C:\ProgramData\ContentFilter\setup.lock` open while it updates or uninstalls. Until it closes the file or ends, the services do not start, end or repair each other

### Why two services?

| Property | Agent | Watchdog |
|----------|-------|----------|
| Runtime | tokio (async) | std threads (no runtime) |
| Dependencies | Many (DNS, WFP, SQLite, crypto) | Minimal (Win32 API) |
| Binary size | 11.3 MB | 0.6 MB |
| Attack surface | Larger | Minimal |

The watchdog is intentionally minimal. Even if an attacker finds a way to crash the agent (through a malformed DNS packet, for example), the watchdog has almost no attack surface and will start the agent again.

### File integrity

The watchdog reads `C:\Program Files\ShalomKarr Filter\content-filter-agent.exe` when it starts and keeps that copy in memory. Every 30 seconds it compares the file with the copy (`watchdog/src/file_integrity.rs`).

- If the file was changed or removed, the watchdog puts its copy back
- If the running agent may have been started from the changed file, it is ended and starts again from the right one. This happens at most once in 10 minutes, so something that keeps changing the file cannot keep the filter from running. An agent that was already running before the change is left alone
- Updates and going back to an older version are not affected: setup stops the watchdog before it changes a file, and the watchdog reads the new file when it starts

**Limits:** the copy is what was there when the watchdog started. This is not proof that the file came from us: a file changed while the watchdog was not running is taken as the right one. Only the agent program is checked, not the watchdog, tray or setup program. The signature is checked when a version is installed or updated, not here. The real barrier is that only SYSTEM can change the program folder (see Service hardening). The watchdog keeps no log, so a change is not shown in the dashboard.

**Why the watchdog does not check the file when it starts:** we looked at comparing it with the signed `update.json`, or with a hash saved by setup, and left it out:

- Whoever can change the agent file can also change the watchdog, or delete the saved hash. They are in folders with the same lock. A missing hash would have to be accepted, because PCs that come from 0.4.0 or 0.5.0 have none
- The watchdog would know that the file is wrong, but have no right one to put back. Not starting the agent leaves the PC without internet, and the alert to the manager is sent by the agent, which is the changed program
- During an update, after a power loss, the files can be mixed until setup has finished or undone it. Windows may start the watchdog before that, and a check at that moment would be a false alarm

To close this, setup would have to keep a second, signed copy of the agent, and replace it together with the programs in every update and every return to an older version. It would still not stop someone who also changes the watchdog.

### WFP rule lifecycle

WFP filter rules are created as persistent (not tied to the engine session). During normal operation, even if the agent process crashes, the WFP rules remain active in the kernel. Every 15 seconds the agent compares the installed rules, one by one, with those it installed and puts them back if anything differs. A clean stop leaves them in place; only uninstall removes the rules and the sublayer.

### Registry protection

The agent and the watchdog each revert changes to the hosts file, from the same code. DNS and proxy settings are kept by the agent alone, which the watchdog restarts if it stops.

### Service hardening

- Both services run as `LocalSystem` (highest privilege)
- **Locked to SYSTEM** (`agent/src/lockdown.rs`): the watchdog runs `content-filter-agent.exe --lock` each time it starts. Administrators can then see the services and start them, but not stop, change or delete them. They cannot open the data folder or change the program folder or the services' registry keys
- When the server accepts an uninstall code, the agent gives administrators access again, and the uninstaller runs as before. If the uninstall is abandoned, the lock returns when the watchdog next starts
- An administrator can still take ownership of the files or run a program as SYSTEM. The person being filtered should have a standard Windows account
- **An administrator can end both processes.** They have no right to do so on the processes themselves (`watchdog/src/ended.rs`), but that is only a speed bump: `taskkill` in an administrator's window switches on the debug privilege and passes it. We do not try to prevent it with a critical-process flag or a driver. Instead the internet stays closed while the agent is dead, Windows starts it again, and the manager is told
- The watchdog notes each end of the agent that nobody asked for in `ended.log`, and at its own start notes that it was ended itself. The agent sends the notes as bypass attempts. Three ends of the agent within five minutes show as an alert on the dashboard for a day. A crash counts too, because it looks the same from outside
- **Both services ended at once:** then neither can start the other, and Windows does it. Setup tells it to at install and at each update (`set_recovery` in `installer/src/main.rs`, `sc failure`): a service that ends unexpectedly is started again after 5 seconds the first time, 10 seconds the second time and 30 seconds each time after that. The count goes back to zero after a day without a failure. Measured in the VM ([PROOF.md](../PROOF.md)): the filter ran again after about 11 seconds in one run and 6 seconds in another. Until then the firewall rules keep the internet closed. A normal stop is not an unexpected end, so Windows does not undo it; only SYSTEM can ask for one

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
  "site_ends": [],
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

Versions before 0.5.0 wrote `config.enc`, encrypted with a key made from the serial numbers of the processor, disk and mainboard. Any program can read those, so that added nothing once the file was out of the folder. The agent still reads such a file and writes the new one at once. The previous version knows only the old file, so the agent removes it only when no update can still be undone: at least 150 seconds after a start, and never while an update is unfinished.

### Plaintext fallback

The installer writes `config.json` (plaintext) to the install directory. On first boot, the agent:
1. Reads `config.json` if there is one, because it is the newest activation. It is deleted only after the encrypted file was saved
2. Otherwise reads `config.enc`, then `config.dat` (encrypted config)
3. If none of these can be read, reads `config-copy.dat`, the last settings that could be read, encrypted the same way

This bridges the gap between installer (writes plaintext) and agent (reads encrypted).

### Safe defaults

If no settings file can be read, the agent runs on safe defaults: the default categories, no whitelist, all bypass tools blocked. This prevents a "delete the config to disable filtering" attack.

The defaults are never written over the damaged files, because the device token in them is what links the PC to its account. A damaged `config.dat` is kept as `config-damaged.dat`. While a PC runs on defaults it has no token, so it cannot tell the dashboard; the event stays in its own log.

### Settings that could not be saved

When a new policy cannot be written to disk, the PC still uses it and tells the server so. It tries the save again with every sync, also without internet. Until it works, a restart would bring the older settings back, and the dashboard says that.

### Config hot-reload

Dashboard config changes usually take effect within about 30 seconds without restarting the service (22 to 33 seconds in the Windows 11 VM, see PROOF.md run A):

1. **Sync loop** (`agent/src/sync.rs`): every 30 seconds the agent calls `POST /api/devices/sync`
2. **SharedConfig**: when the returned revision differs, the new policy is saved and broadcast on a `tokio::sync::watch` channel. The filter's version is part of the revision, so after an update the PC takes its settings over again, with those the older filter did not know
3. **DNS filter**: `dns::run()` builds the new blocklist in full, swaps it in, then marks the revision as applied
4. **Confirmation**: the agent calls sync again with the applied revision, and the dashboard shows that the PC has the latest changes

5. **Auto-whitelist** — The API endpoint domain (`filter.shalomkarr.com`) is automatically whitelisted so config sync always works, in every mode

### Sites opened on request

A person asks for a site for 15 minutes, 1 hour, 1 day, 1 week or always. The time is only a wish. `reviewUnblockRequest()` in `workers/src/blocklists.ts` takes what the manager chose, counts it from the approval and stores the end in `open_until`. An empty `open_until` is always, as with every approval from before.

- **In the policy:** the site is in `whitelisted_domains` and, with its end, in `site_ends`. When the time is over the server leaves out both. So the revision changes when an approval begins and when it ends, not in between.
- **On the PC:** the agent looks every 10 seconds which ends have passed (`follow_time` in `agent/src/dns/mod.rs`), closes the site, and takes back its firewall permits as after a change of the settings. It needs no server for this. The ends are in the settings file, so they hold over a restart.
- **The PC's clock does not decide** (`agent/src/clock.rs`). Each sync brings the server's time, and the agent counts on from it with a counter that no setting changes. While a site is open for a time, the agent keeps the time once a minute in `last-time.dat`. After a start without internet it takes the later of that and the PC's clock. So setting the clock back, which needs an administrator, wins at most the time the PC was off and a little over a minute, at each restart (118 seconds in the VM), and a clock that is ahead closes the site early until the server answers. A pause is different: it follows the PC's clock, and ends with a restart.
- **Several approvals for one site:** the one that lasts longest counts, and "Close now" ends all of them. A site that is also on the manager's list stays open.
- **A blocked site** stays in `blacklisted_domains` when it opens for a time, so it is blocked again afterwards. Always takes it out of that list.
- **Filters before 0.5.2** know no ends. They close the site with the first sync after it, about 30 seconds later, and without internet not before they are online again. The dashboard says so.
- **Two answers at the same moment:** only a waiting request can be answered, so the first counts and the other gets 409.
- **Limit:** with web page checking on, a connection that already goes through the agent's proxy stays open until the browser or the site ends it, as after any other change.

### How sites open: three modes

Each PC has one `mode`. The manager picks it in the dashboard, or a preset fills it in.

| Mode | On screen | What opens |
|------|-----------|------------|
| `sites` | "Only sites on my list" | Only the sites on the manager's list |
| `kinds` | "Only kinds of sites I allow" | The manager's list and the categories in `allowed_categories`. A site that is on no list is blocked as `Unknown` |
| `all` | "Everything except what I block" | Every site, except the blocked categories and the manager's blocked sites |

- **Where a name leads:** every CNAME in an answer is checked against the manager's blocked sites and the blocked categories before the firewall permits the address. A site on the manager's list skips the categories, not the manager's own blocked sites. Modes and hours count only for the name that was asked.
- **Hidden site names (ECH):** DNS answers of the types HTTPS and SVCB are always empty, also during a pause. They carry the key with which a browser hides the name of a site from everything on the way. Browsers then connect as before, without it. A program that brings such a key from elsewhere can still hide the name.
- **Public names with an address inside the house:** such answers are passed on, on purpose. Media servers at home and many offices depend on them, and a device in the house can be reached by its address anyway. Only an answer that points at this PC is refused. So a website can point its own name at a device in the house; protecting that device is up to its password.
- **Order of the checks:** the manager's own lists (the closer name wins), mode `sites`, set hours, blocked categories, mode `kinds`. A blocked category wins over an allowed one.
- **Page parts:** in `kinds`, 30 exact names for fonts, scripts and sign-in checks open too (`PAGE_PARTS` in `agent/src/dns/blocklist.rs`), because many pages need them. Networks where anyone can put a site, such as `cloudfront.net`, are not among them, so some pages miss pictures.
- **Set hours** open nothing or only the manager's list, whatever the mode is. See [Set hours](#set-hours).
- **Always open:** our own server, Windows Update, Defender's updates and the clock. Full Internet Block closes all but our own server, whatever the mode is.
- **Locked categories:** a partner who may not turn a category off may not allow it either. The server answers 403.
- **Older settings and versions:** settings without a `mode` keep their meaning: `whitelist_only` true is `sites`, false is `all`. The server still sends `whitelist_only`, true for both strict modes, so an older filter is too strict, never open.

### Watch-only mode

Only an IT partner or a super admin can turn it on. A family account can turn it off.

`FilterConfig.watch_only` (default `false`). The checks still run, but their answer is only recorded:

| Part | In watch-only mode |
|------|--------------------|
| DNS | Answers every site, records `would_block` with the site and category |
| Firewall | Our blocking rules are taken out, and the address gate lets every address through. What the rules would have blocked is not recorded |
| Process monitor | Closes nothing, records `would_block_app` |
| "Only installed programs can go online" | Refuses nothing, records `would_block_net` |
| Web page checking | Lets every page through |

- **Who can turn it on:** the setting comes only from the server, in the policy a PC gets with its own token. The server takes it from the PC's manager or a super admin. The local web server on the PC has no way to set it, and only SYSTEM can write the config file.
- **Turning it off:** the next sync puts the rules back and withdraws every address that was looked up meanwhile. The PC tells the server when its firewall is open (`devices.unprotected`), and the dashboard shows "Not protected" until the PC says it is closed again.
- **Never saved:** the config file does not hold it, so a restarted PC blocks until the first sync. It also ends after 10 minutes without an answer from the server, so blocking our server does not keep a PC open.
- **Confirmed:** the revision of the settings can be the same as the last time the mode was on. So turning it on clears what the PC had confirmed, and it counts as confirmed only when the PC also reports an open firewall. The agent (0.5.1 and later) confirms after its DNS server uses the setting.
- `PUT /api/devices/{id}` takes it as its own `watch_only` field. In `settings` it is ignored, so a page opened earlier cannot turn it back on.
- The server records each change in `audit_log`, and the PC reports `watch_only_on` or `watch_only_off`.
- Versions before 0.5.0 ignore the setting and keep blocking, so the dashboard does not offer it for them.

### Full Internet Block settings

`full_block` (boolean) and `allowed_programs` (file names, at most 200) are ordinary settings, sent and saved like the others. Unlike watch-only mode the PC keeps them over a restart. The server refuses anything that is not a file name ending in `.exe`, and refuses to turn on watch-only mode and Full Internet Block together. Modes and presets change neither setting, and the block wins over them. If both are stored all the same, Full Internet Block counts, on the server and on the PC. The audit log and the PC record `full_block_on` and `full_block_off`. See Layers 2 and 3 for what it does.

### Presets

`dashboard/presets.js` holds the four presets. They are ordinary settings: mode, categories, safe search, allowed sites and set hours. Their hours have no `opens`, so they also work on older filters. Child also turns on `strict_udp` and `only_installed`; both are shown in the form with what they cost, and can be switched off there. The other presets leave these two as they are. A PC whose filter is older than 0.5.2 is not offered `only_installed`, and the server refuses it.

| Preset | Mode | Opens | No internet |
|--------|------|-------|-------------|
| Child | `sites` | 27 learning sites | 8 PM to 7 AM |
| Teen | `kinds` | Education, News, Music, Sports, Shopping, Health, Travel, Food, and 11 search and school sites | 11 PM to 6 AM |
| Adult | `all` | Everything except the 7 safety categories | none |
| Work | `all` | Everything except the 7 safety categories, social media, videos, music and games. 22 work sites stay open, among them LinkedIn, Slack, Teams, Zoom, WhatsApp and YouTube | none |

 The server and the PC do not know which preset was used.

---

## Installer & Activation Flow

### GUI installer (`ShalomKarrFilterSetup.exe`)

Native Win32 GUI built in Rust using the `windows` crate (0.58). Statically linked CRT (no VC++ runtime dependency). Three-screen flow:

1. **Key entry screen** — auto-focused text field for 32-character hex activation key; supports keyboard input and `/KEY=` command-line pre-fill. If Windows features have to be turned off, a box names them first. Cancel changes nothing and leaves the key unused
2. **Progress screen** — validates key format, calls activation API, installs services, writes a first gambling list
3. **Done screen** — says "protected" only after the filter was seen to have this PC's settings and to block. Otherwise it says what is not confirmed yet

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
                                       { activation_key, hostname, device_token }
                                    7. Server returns { device_id, account_id,
                                       device_token } and clears the key (single-use)
                                    8. Installer writes config.json with
                                       those three + api_endpoint
                                    9. Installs + starts agent/watchdog services
                                    10. Agent encrypts config on first boot
```

The activation key works for one PC. Setup makes the device token itself and saves it in the locked data folder before it asks the server. If setup is closed or the answer is lost, starting it again with the same key sends the same token, and the server gives the same answer. With any other token a used key is refused. The saved token is deleted once the services are registered.

### What the installer does

0. **Check the PC** — setup stops if the filter is already installed. On a new PC it locks `C:\ProgramData\ContentFilter` and deletes what was there before, without following links, except its own saved token
1. **Activate device** — POST to `/api/devices/activate`, get device_id, account_id and device_token
2. **Create install directory** — `C:\Program Files\ShalomKarr Filter\`
3. **Write config** — `config.json` with device_id, account_id, device_token, api_endpoint
4. **Download programs** — agent, watchdog and tray from the latest GitHub release, checked against the signed `update.json`, into the install directory
5. **First gambling list** — Writes the about 900 sites of `blocklists/gambling.txt` to `C:\ProgramData\ContentFilter\blocklists\`. It matters only until the agent has downloaded the full lists, or while it cannot. The DNS server the agent asks (1.1.1.3) already blocks adult and malware sites, but not gambling
6. **Register uninstaller** — Writes to `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ShalomKarrFilter` for Add/Remove Programs
7. **Create Start Menu shortcut** — Dashboard `.url` shortcut in Start Menu
8. **Register tray app and browser extension** — Adds `ShalomKarrFilterTray.exe` to `HKLM\...\Run` for auto-start at login, and writes the [browser policies](#policies-that-setup-writes)
9. **Install services** — `sc.exe create` for both services as LocalSystem, auto-start
10. **Start services** — `sc.exe start` for both

Everything that must be written comes before the services. If setup is closed before the services are there, it can be run again with the same key and does all steps again. If it is closed later, Windows starts the filter by itself and nothing is missing, except that Windows features that setup was to turn off may still be on.

### Uninstaller

The same EXE handles uninstall when invoked with `/uninstall` or `--uninstall`:

1. Asks for the uninstall code and has it checked (see Uninstall code below). If Windows says that the agent's service does not exist, any text is accepted: an earlier uninstall had the right code and was cut off after step 4, for example by a power failure. Step 4 also deletes the hash of the recovery code, so there is nothing left to check against
2. Stops the watchdog, then the agent, and ends the tray app
3. Cleans up by itself, so a damaged agent program does not matter: original DNS back, firewall rules and certificate removed
4. Deletes both services, the agent's last: without it no code is asked any more, and a watchdog that is left locks the folders again
5. Puts browser policies back to what they were before setup, unless someone changed them since. Setup saves the earlier values in our uninstall registry key. Step 3 deletes some of the policies, so before it the uninstaller saves what is there in the same key (`PoliciesAtUninstall`). A second try after a power cut uses that copy only for values that step 3 deletes: something else that is missing was deleted by someone, and stays so. A PC that was set up by 0.4.0 or older has no saved values, so there ours are deleted
6. Turns Windows features back on only if the installer turned them off, and names any it could not turn back on
7. Removes the data folder, Start Menu entries, registry entries and programs. The uninstaller itself still runs, so it gets another name (`removed-...`), and the install folder goes once its window closes. If the PC restarts before that, Windows deletes that one file and then the folder, but only if it is empty. So a filter that was installed again meanwhile stays

It can be started from Windows Settings, the Start Menu or the tray menu.

---

## PIN System

### Admin-set device PIN

The admin sets a PIN of 6 to 8 digits for each device via the dashboard. PINs of 4 or 5 digits from before 0.5.1 keep working until they are changed. The PIN hash (PBKDF2-SHA512, 100K iterations) is stored in the device config (synced from backend).

**Why the hash is on the PC.** The PIN has to work without internet, so the PC must be able to check it alone. Whoever has the hash can therefore try PINs without the limit on wrong tries:

| Who tries | 4 digits | 6 digits | 8 digits |
|---|---|---|---|
| At the PC, with the lock after five wrong tries (5 tries every 64 minutes) | 89 days for all | 24 years | 2,400 years |
| With the hash, one processor core (measured: 30 ms a try) | 5 minutes | 8 hours | 35 days |
| With the hash, one fast graphics card (estimate: 10,000 tries a second) | 1 second | 2 minutes | 3 hours |

So the longer PIN helps at the PC. It does not make the hash safe to give away. The hash is in the same places as the device token: the settings file only SYSTEM can read, the answer to a sync, and the server's database. Who can read that file can already stop the filter. A stolen device token alone also gets the hash, but the PIN only works at the PC itself, and gives a pause no longer than the manager allows.

Leaving the hash out of the sync would not help: a token could still ask for it, and versions 0.4.0 and 0.5.0 need it there.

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

1. User opens the status page (`http://127.0.0.1/`, Start Menu or tray) and enters the PIN. Five wrong tries refuse all PINs for 1 minute, doubling each time up to 64. The count is kept over a restart, in `pin-tries.dat`
2. Selects pause duration (up to `max_pause_minutes` set by admin)
3. Agent pauses DNS blocking for that duration. The firewall rules stay active, but every site that is looked up opens, so a pause is open internet apart from the blocked ports and protocols. With Full Internet Block on, the pause brings back the ordinary firewall rules and lets every program open that is not under Blocked apps: internet without a browser would be of no use. When the pause ends, programs that are not listed are closed again. Give no pause permission to someone who should not be able to do this
4. Timer counts down; filtering resumes automatically, or at once with "Turn filter back on", which needs no PIN
5. The pause is logged and uploaded to the backend

---

## Uninstall Protection

### Uninstall code

1. The admin opens the device in the dashboard and chooses **Get uninstall code**
2. The user starts the uninstall from Windows Settings and types the 8-digit code
3. The uninstaller passes the code to the agent (`POST http://127.0.0.1/api/uninstall`), which checks it with the server using the device token
4. Only then are the services stopped, network settings restored, and files, policies and certificate removed

Codes are random, work once, expire after one hour, belong to one device, and are replaced when a new one is issued. Five wrong codes lock uninstall attempts for 30 minutes, and a PC has 30 tries an hour from all addresses together. Checking a code needs an internet connection and a running agent.

Without a code, administrators cannot stop or delete the services either (see [Service hardening](#service-hardening)).

### Recovery code

For a PC without internet, or where the agent does not run. The manager chooses **Show recovery code** on the page of the PC and types it in the uninstaller in place of the uninstall code. The PC has only a PBKDF2 hash, in `HKLM\SYSTEM\CurrentControlSet\Services\ContentFilterAgent\Recovery`, which only SYSTEM can change. Setup starts itself as the service `ContentFilterRecovery`; it checks the code as SYSTEM, and only the right one stops and unlocks the filter. A wrong code costs three seconds. The code is replaced after use, or an hour after it was first shown, at the next sync. The page says so when that is about to happen. The old one stays valid until the PC confirms the new one. It does not work in Safe Mode. A PC that never synced has no code. The code has 100 random bits, so nobody can find it from the hash. The server keeps the code encrypted (see [Codes in the database](#codes-in-the-database)).

---

## Backend API (Cloudflare Workers + D1)

### Stack

- **Runtime:** Cloudflare Workers (TypeScript)
- **Database:** Cloudflare D1 (SQLite at the edge)
- **Auth for managers:** a random session token, kept 24 hours in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie. Page scripts cannot read it. The database keeps only its hash, so signing out, changing or resetting the password, and suspending an account take effect at once. Requests that change something also need the header `X-Filter-Dashboard: 1` and, when the browser sends one, our own `Origin`
- **Auth for PCs:** a secret token of 256 random bits for each device. The database keeps only its hash
- **Secrets of the Worker:** `JWT_SECRET` protects the codes in the database (see [Codes in the database](#codes-in-the-database)), `RESEND_API_KEY` sends mail, `RESEND_READ_KEY` reads the support mail
- **Passwords:** six chained PBKDF2-SHA-256 calls of 100,000 rounds each, 600,000 in all. Each call uses the result of the one before as its salt, because Cloudflare allows 100,000 rounds in one call. The work for an attacker is the same as 600,000 rounds, but it is our own construction, not one standard 600,000-round PBKDF2. Older hashes had one call and are replaced at the next sign-in
- **Page headers:** every answer carries a content security policy that allows no inline script. No other website may read the API (no CORS headers)
- **Email:** Resend API (free tier) for codes and notifications. Mail that anyone can ask for without a password stops at 50 a day for the whole server, so sign-in codes still go out. Family accounts are counted apart (see [Rate limiting](#rate-limiting)). The cost: once 50 sign-ups or password resets were asked for in a day, by anyone, nobody can sign up or reset a password until the count falls again
- **Deployment:** `npx wrangler deploy` from repo root (config in `wrangler.jsonc`) to `filter.shalomkarr.com` and `blockpage.shalomkarr.com`
- **Dashboard assets:** served from `dashboard/` directory via Cloudflare Assets binding at `/admin/*`
- **Public pages:** `/download` (installer download), `/` (the website, `dashboard/home.html`), `/privacy` (what is sent, kept and seen). Change `dashboard/privacy.html` in the same commit as what a PC sends or what the server keeps
- **Public copy of the block page:** `blockpage.shalomkarr.com`, with `?domain=` and `&category=`. That host serves only this page, no API and no dashboard. PCs do not use it: they show their own block page. `filter.shalomkarr.com/?domain=…` redirects there
- **Account page:** `/account` (name, organization, password). People who are not signed in go to the sign-in page

### Dashboard pages

Static HTML in `dashboard/`, without a build step. Each page loads `app.js`, the helpers it needs and its own script, for example `devices.html` and `devices.js`.

- **Policy:** pages have no inline scripts, no `on...` attributes and no `document.write`, so they work under `script-src 'self'`. Links to scripts, styles and pages start with `/admin/`, because the same page can be served from `/account`, `/login` or `/admin/login.html`.
- **Buttons, switches and forms:** the HTML names an action, `data-action="removeApp" data-arg="2"`. The page lists its actions with `registerActions({ removeApp })`, and one listener in `app.js` runs them as `action(arg, element)`. A name that is not in the list does nothing.
- **Session:** the server sets a cookie that scripts cannot read. `app.js` asks `/api/account/profile` who is signed in; nothing about the account is stored in the browser. Every request that changes something sends `X-Filter-Dashboard: 1`. An answer of 401 opens the sign-in page.
- **Signing in:** `login.html` is the only place. It has the sign-in form, the code from the email with "Resend code", and the password reset. `register.html` sends new people there to confirm their email.
- **Lists:** filtered and cut into pages on the server. The header `X-Total-Count` gives the number of matching rows, for the page buttons.
- **Saving settings:** one save at a time, each tied to the PC it was started for. An answer for a PC that is no longer open is thrown away. What the server refuses does not stay on the page.
- **Status of a PC:** built only from what the PC reported: applied revision, pause, and problems (`settings_not_saved`, `lists`, `pages`, `firewall`). A pause that was asked for and one that the PC confirmed look different.
- **Page of a PC:** `devices.html?pc=<id>#<tab>` opens one PC at one tab: `overview`, `blocking`, `sites`, `hours`, `pin`, `activity` or `tools`. Without a known tab it is `overview`, without `pc` it is the list. The tabs are plain links; `followAddress()` in `devices.js` shows what the address names. A new section goes inside the `<div data-tab="...">` of its tab.
- **Tests:** `workers/test/browser.test.mjs` opens the real pages in Chrome against the real Worker and database, holds answers back and reorders them, and checks what was stored. `workers/test/dashboard.test.mjs` runs the page scripts with a small stand-in for the browser, which finds only elements that exist in the page.

### Endpoints

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `POST` | `/api/auth/register` | None | Create an account (pending email verify). `account_type: "family"` makes a family account; anything else, or nothing, an IT partner. A role in the request is not read. Replaces an earlier sign-up for the same address that nobody confirmed and the owner did not decide about |
| `POST` | `/api/auth/login` | None | Login → password check → sends OTP email |
| `POST` | `/api/auth/verify-email` | None | Verify email with the code (6 digits; 8 for a partner approved by address) → a partner becomes `pending` (admin approval), a family `approved` and signed in. Needs the `challenge` from the sign-up or from signing in. 409 without it, or when someone signed up with this address again since. That uses up no guess |
| `POST` | `/api/auth/verify-login-otp` | None | Complete login with the emailed code → session cookie |
| `POST` | `/api/auth/logout` | None | End this session |
| `POST` | `/api/auth/resend-otp` | None | Send a new code. For a login code it needs the challenge from `/api/auth/login` |
| `POST` | `/api/auth/forgot-password` | None | Send password reset code |
| `POST` | `/api/auth/reset-password` | None | Reset password with code |
| `GET` | `/api/account/profile` | Session | Get user profile |
| `PUT` | `/api/account/profile` | Session | Update profile |
| `POST` | `/api/account/change-password` | Session | Change password |
| `GET` | `/api/dashboard/stats` | Session | Dashboard stats (device count, active, blocked lookups in the last 24 hours, pending unblocks) |
| `GET` | `/api/dashboard/overview` | Session | Every PC with what it last said about itself, and how many site requests and problem reports wait |
| `GET` | `/api/dashboard/blocked?edges=t0,t1,…` | Session | Blocked lookups for each PC between the given times (seconds, at most 32 times and 31 days), the ten most blocked sites, and the numbers per category |
| `GET` | `/api/logs` | Session | Activity, newest first. Filters: `device_id`, `event_type` and `category` (several, separated by commas), `q` (part of a site or program), `from`, `before`; also `limit`, `offset`, and `count=0` to leave the total out. Without `from` it is the last 30 days; at most 31 days. `X-Total-Count` stops at 10,001 |
| `GET` | `/api/logs/export` | Session | The newest 5,000 matches with the same filters |
| `GET` | `/api/devices` | Session | List user's devices, without their settings. `limit`, `offset`, and `removed=1` for removed ones. `X-Total-Count` gives the number of all. Only a super admin also gets `manager`, the name of the account that manages the PC, or its email address if it has no name |
| `POST` | `/api/devices` | Session | Create device → returns activation_key. Takes the name, settings, PIN and longest pause together. The same `request_id` again gives the same device |
| `POST` | `/api/devices/activate` | None | Installer activates with key and its own `device_token` → gets device_id, account_id and device_token |
| `GET` | `/api/devices/{id}` | Session | Get device details. `settings_revision` identifies the settings in the answer |
| `PUT` | `/api/devices/{id}` | Session | Update device config (name, settings, pin_permissions, max_pause_minutes). `settings` replaces all settings and needs the `settings_revision` it was made from. If they changed since, the answer is 409 and nothing is saved; the page then reads them again and repeats its change |
| `DELETE` | `/api/devices/{id}` | Session | Remove a device from the list. A linked PC keeps its token, history and uninstall codes. A removed one is deleted for good with `{"forever": true, "name": "<its name>"}` |
| `POST` | `/api/devices/{id}/restore` | Session | Put a removed device back in the list |
| `GET` | `/api/updates` | Session | The PCs that "Update all" would ask |
| `POST` | `/api/updates` | Session | Ask PCs to update now: `{"device_ids": [...]}`, or `{}` for all of the account's PCs |
| `PUT` | `/api/devices/{id}/pin` | Session | Set the PIN, whether it may pause, and the longest pause. 403 for a family |
| `DELETE` | `/api/devices/{id}/pin` | Session | Remove the PIN |
| `GET` | `/api/devices/{id}/logs` | Session | Activity logs of one PC. Filters: event_type, from and before; `X-Total-Count` gives the number of all matches |
| `GET` | `/api/devices/{id}/unblock-requests` | Session | Device-specific unblock requests |
| `POST` | `/api/devices/sync` | Device | Send the applied revision, the pause that is running and any problems; get the current policy, its revision, the server's `time` and any pause command. Also marks the device as seen |
| `POST` | `/api/devices/logs` | Device | Upload activity logs. An entry with an `id` is stored once, however often it is sent. At most 1000 entries at once. 429 over the [limit of the account](#what-a-pc-can-store), and the PC sends them again. 403 when the account is suspended or denied |
| `POST` | `/api/devices/unblock-request` | Device | Ask the admin to allow a domain. `minutes` is 15, 60, 1440, 10080 or 0 for always; missing from filters before 0.5.2. For a site that already waits, the newer time counts. 20 per hour per PC, and 20 changes of the time. Whole endings are refused |
| `POST` | `/api/devices/reports` | Device | Send a problem report. The PC picks the id, so sending twice stores it once. 20 per hour per PC |
| `GET` | `/api/reports` | Session | Problem reports from the account's PCs |
| `PUT` | `/api/reports/{id}` | Session | `{"done": true}` or `false` |
| `POST` | `/api/devices/{id}/pause` | Session | Pause filtering for `minutes` (1 to 1440). 409 for a PC whose filter never reported, 403 for a family |
| `DELETE` | `/api/devices/{id}/pause` | Session | Resume filtering |
| `POST` | `/api/devices/{id}/commands` | Session | Remote console: ask the PC to run one of the fixed commands |
| `GET` | `/api/devices/{id}/commands` | Session | Commands and what the PC answered |
| `POST` | `/api/devices/commands/{id}` | Device | Send a command's answer |
| `POST` | `/api/devices/{id}/uninstall-code` | Session | Issue a one-time uninstall code |
| `POST` | `/api/devices/{id}/recovery-code` | Session | Show the recovery code |
| `POST` | `/api/devices/uninstall` | Device | Redeem an uninstall code |
| `GET` | `/api/mail/received` | Super Admin | Mail to the support address, 50 of the Resend account's mails at a time. `after` takes the `next` of the page before. `{"needs_key": true}` without `RESEND_READ_KEY` |
| `GET` | `/api/mail/received/{id}` | Super Admin | One received mail as text, with the names and sizes of its files |
| `GET` | `/api/mail/sent` | Super Admin | Mail from the support address: recipient, subject, time and delivery state, never the text |
| `GET` | `/api/partners` | Session | List partner accounts (filterable by status) |
| `POST` | `/api/devices/link` | Session (IT partner) | Take charge of the PC with this `device_id`. 409 with `taken` when another partner has it, until `take_over` is `true`. 404 for everything that cannot be linked |
| `PUT` | `/api/devices/{id}/partner` | Super Admin | Put the partner `partner_id` in charge |
| `DELETE` | `/api/devices/{id}/partner` | Session | End a link to a partner |
| `PUT` | `/api/devices/{id}/partner/allow` | Session (family, super admin) | Let the partner `partner_id`, who was sent away from this PC, link it again |
| `GET` | `/api/notices` | Session | What the account has to know, newest first |
| `PUT` | `/api/notices/{id}` | Session | Do not show this notice again |
| `GET` | `/api/families` | Super Admin | Family accounts, newest first. `limit`, `offset`, `X-Total-Count` |
| `PUT` | `/api/partners/{id}/approve` | Super Admin | Approve partner |
| `PUT` | `/api/partners/{id}/deny` | Super Admin | Deny partner |
| `PUT` | `/api/partners/{id}/suspend` | Super Admin | Suspend partner, or an active family |
| `PUT` | `/api/partners/{id}/activate` | Super Admin | Reactivate partner, or a suspended family. 409 for a family that never confirmed its address |
| `GET` | `/api/unblock-requests` | Session | List all unblock requests (filterable by status) |
| `PUT` | `/api/unblock-requests/{id}` | Session | Approve (`minutes` as above) or deny a waiting unblock request, or end an approval (`revoked`). 409 when it was already answered |

**Device auth:** `Authorization: Bearer <device_token>`. The token is issued once at activation and only its SHA-256 is stored. PINs are checked on the PC, so they work offline.

**Checked again when it is written:** `index.ts` reads the whole body, at most 1 MB, before a handler asks who may do this, because the sender decides when the body arrives. Every change to a PC then repeats in its own SQL that the account is active and may manage this PC (`ownNow()` in `middleware.ts`). When that changed in between, nothing is written and the answer is 409.

**Allowed sites:** a site needs at least two parts and may not be a shared ending such as `co.uk` or `com.au` (`isOneSite()` in `policy.ts`). This holds for allowed sites, for sites that page checking leaves alone, and for site requests, also for the owner. Endings stored earlier are left out of the policy. The list of endings is short: rarer ones, and hosts where anyone gets a name such as `github.io`, are not on it. A whole ending can still be blocked.

**Longest texts:** email address 254 characters, names 100, organization 200, reason 2,000, details of an event 4,000 and of an audit entry 2,000, settings of a PC 300,000.

### Rate limiting

Counts are kept in D1.

- **Per address:** 5 wrong tries in 15 minutes lock that address out of the action for 30 minutes. For IPv6 the first 64 bits count, because one line has all the others. At most 300 new addresses an hour are remembered on the whole server; everything they protect also has a limit that does not depend on the address. For signing up, asking for a new code and asking for a password reset, every request counts.
- **Per account, from all addresses together:** 30 tries of a password and 5 codes of each kind an hour, and 10 sign-in codes a day (the owner 30). The count of passwords starts again after a sign-in code or a password reset.
- **A browser that was signed in before** has a count of its own, also 30 an hour, so strangers cannot keep the person out by typing wrong passwords. It is known by the cookie `__Host-known`, a hash made from the salted password hash, valid for 180 days and only until the password changes. The browser that resets the password gets it too. All known browsers of an account share this count.
- **Audit log:** 5 failed sign-ins an hour for each account, and 20 for addresses without an account. The last one says that more are not listed.
- **Family account:** 300 changes a day.
- **What is refused writes nothing** (`withinLimit()` in `ratelimit.ts`), because D1 counts written rows.
- **Per PC, from all addresses together:** 30 tries of an uninstall code an hour.
- **Per code:** 5 wrong guesses, then the code is dead. A new code cancels the older ones, and every code works once.
- **Emails a day, whole server** (`workers/src/auth.ts`):

| | Anyone can cause it: sign-ups, password resets, news about a PC, and sign-in codes of accounts that are not approved | With all sign-in codes |
|---|---|---|
| Families | 20 | 40 |
| Partners and the owner | 50 | No limit for the day |

Anyone can make a family account, so families have their own share. The two shares together stop at 90 a day, also when an unconfirmed sign-up changes from one share to the other. Each email is counted in the statement that allows it, so requests at the same moment cannot pass together. So of the 100 emails a day of Resend's free plan, strangers and families leave at least 10 for the sign-in codes of the owner and approved partners. Two things are not counted and come out of those 10: the emails that tell someone the owner approved or denied them, and the sign-in codes of approved partners themselves, at most 10 a day each. Several partners together can still use them up. The cost of the shares: once families used their 40, for example because of an attack, no family can sign in until the count falls. People who are signed in stay signed in for 24 hours. Raise the numbers together with the mail plan.

A family over its limit that asks for a password reset gets the same answer as an address without an account.

The hourly clean-up removes old counts (see [Retention](#retention)).

### What a PC can store

History is never deleted, so what arrives is limited (`roomFor()` in `workers/src/ratelimit.ts`). Counted are UTF-8 bytes, 450 for each row and its indexes, and site and category twice, because the index holds them too.

| In a day, all PCs of the account together | Family | Partner | Owner |
|---|---|---|---|
| Events and answers to commands | 1 MB, about 2,000 events | 25 MB | No limit |
| Requests, reports and attempts to get around the filter | 0.2 MB | 2 MB | No limit |

Also: 15 MB of events for all family accounts together (not for the second line of the table, or strangers could silence every family), 15 MB an hour for each PC, and 200 changes a day in what a PC says about itself.

- **How long 100 MB take:** one family at its limit all the time stores 1.2 MB a day, and at most about 0.3 MB of audit entries with 300 changes a day. That is 67 days. The events of all families together need 33 days for 500 MB (the largest database of D1's free plan) and 22 months for 10 GB (paid plan).
- **Over the limit** the answer is 429. The PC keeps its events for 30 days and sends them again every minute; the start page and the page of the PC say so. A PC that is over the limit every day loses the oldest ones after 30 days, and from version 0.5.0 on says how many.
- **Attempts to get around the filter** are stored at once, also over the limit, so nobody can hide them behind many blocked sites. This needs version 0.5.0, whose events have an id; those of 0.4.0 wait with the others.
- **Longest fields:** site 253 ASCII characters, program 260, category 64, reason 300.
- **A suspended or denied account:** its PCs get 403 for events, requests and reports. Settings still reach them, so the filter goes on blocking.

**D1's free plan** has [100,000 written rows a day](https://developers.cloudflare.com/d1/platform/pricing/) and stops answering above that, and the free Workers plan has [100,000 requests a day](https://developers.cloudflare.com/workers/platform/limits/). A PC asks 2,880 times a day, so about 34 PCs, or anyone who sends requests, use that up. No code can prevent it: this server needs the paid plan (50 million written rows a month), and a rate limiting rule in front of the Worker is a good addition. To write less, the time a PC was last seen is saved every second minute.

### Signing in

1. `/api/auth/login` checks the password, sends a 6-digit code by email and returns a random `challenge`. The server keeps only its hash.
2. `/api/auth/verify-login-otp` needs the code and that challenge, so a code is worthless without the password. Asking for a new code needs the challenge too.

A forgotten password is replaced with an 8-digit code from an email. Someone who can read a manager's mailbox can therefore still take over the account.

### Codes in the database

`workers/src/codes.ts`. Someone who gets a copy of the database, for example a backup, cannot use the codes in it. The keys are made from the Worker's secret `JWT_SECRET` (HKDF-SHA-256, another key for each use), which is not in the database. The name is from an earlier way of signing in.

| Code | What is stored |
|---|---|
| From emails (sign-up, sign-in, password reset) and for uninstalling | HMAC-SHA-256 of purpose, row id and code. A plain hash of 6 or 8 digits is found at once by trying all. Emptied when used, those from emails also by the hourly clean-up when they have ended |
| Recovery code | Encrypted with AES-256-GCM for this one PC, because the dashboard shows it again |
| Activation key | As it is, because the dashboard shows it until it is used. 128 random bits, works once, deleted when used. **It does not end by itself.** Whoever reads it can set up their own PC in place of the one it is for |
| Tokens of PCs and sessions | SHA-256. They are 256 random bits, so that is enough |
| PIN | The hash that the PC needs. A short PIN can be found from it (see [PIN System](#pin-system)) |

This does not protect against someone who can write to the database, or who has the Cloudflare account: they can make a session for themselves.

- **Rows from the server before 0.5.1** hold the codes as they are, and work. A recovery code is encrypted when it is shown, all others by the hourly clean-up, 30 PCs at a time.
- **When `JWT_SECRET` is changed:** open codes stop working, and people ask for new ones. A recovery code can no longer be read. The dashboard says so when someone asks for it, and the PC gets a new one with its next sync. For a PC without internet there is no way to read its code, unless the old secret comes back. So change it only when it leaked.
- **Without `JWT_SECRET`** nobody can sign in, and no uninstall code can be made. PCs still get their settings.
- **A code cannot be looked up in the database** when the mail does not arrive. Repair the mail first.
- **Going back to the server before:** see [RELEASE.md](../RELEASE.md).

### Support mail

`workers/src/mail.ts` reads mail live from [Resend's API](https://resend.com/docs/api-reference/emails/list-received-emails) when a super admin opens the page. Nothing is stored in D1, so what Resend deletes after 30 days is gone here too.

- **Key:** `RESEND_READ_KEY`. Resend has only "Full access" and "Sending access", and reading needs the first. So `RESEND_API_KEY` can stay a key that only sends. The key never leaves the Worker.
- **Codes:** the server's own mail holds sign-in and reset codes. Only the list of sent mail is requested, never `GET /emails/{id}`, which answers with the text. Every run of 6 to 8 digits is masked in subjects, texts and file names, also in received mail, because an answer can quote a code. So are 6 or 8 digits with spaces, dashes or entities between them, in any script, and single digits with other signs between. Other lengths stay, or phone numbers would disappear. A code in words, in a picture, or next to another number can still be seen. Mail that is not from or to the support address is left out.
- **Strangers' mail:** the server turns HTML into text, removes invisible and direction-changing characters, and cuts texts at 100,000 characters. An answer over 5 MB is refused. The page writes all of it as text.
- **Sender:** "checked" needs a DMARC or DKIM pass from Resend's own check. A DMARC fail is shown as probably forged. Letters outside plain ASCII in an address are pointed out.
- **Limits:** one request to Resend per action, given up after 8 seconds and not repeated; 300 an hour for each account.
- The list finds mail that names the address in To, Cc or Bcc. A blind copy that Resend does not list there is missing.

### User roles and registration flow

| Role | Permissions |
|------|------------|
| `super_admin` | Manage all accounts, approve/deny/suspend partners, read support mail |
| `it_partner` | Manage own devices, view own device logs and unblock requests |
| `user` | A family. The same as a partner, for its own devices only, without approval and with at most 10 PCs (`MOST_FAMILY_PCS`). Removed PCs count, because their filter still runs |

**Registration flow:**
1. The owner's account → `super_admin`, approved at once. It needs the server's `BOOTSTRAP_SECRET` and is refused once there is an owner
2. "For my family" → `user`; all others → `it_partner`. Both start as `pending_verification`
3. User verifies email with the code → a family becomes `approved` and is signed in; a partner becomes `pending`
4. For a partner: super admin approves → status becomes `approved`, notification email sent
5. Approved users can log in (password + OTP) and manage devices

### Database schema (D1)

```sql
accounts            (id TEXT PK, email UNIQUE, name, organization, application_reason,
                     password_hash, role, status, parent_id, reviewed_at, reviewed_by, created_at)
devices             (id TEXT PK, device_id TEXT UNIQUE, name, managed_by FK→accounts,
                     pin_hash, max_pause_minutes DEFAULT 0, pin_permissions DEFAULT '[]',
                     settings DEFAULT '{}', activation_key, last_heartbeat, token_hash, applied_revision,
                     applied_at, agent_version, update_state, reported, removed_at, request_id, created_at,
                     partner_id FK→accounts, partner_change, pin_set_by)
device_commands     (id TEXT PK, device_id FK, command, argument, created_by, created_at, sent_at, output)
device_pauses       (id TEXT PK, device_id FK, started_at, expires_at, cancelled DEFAULT 0, created_by)
activity_log        (id TEXT PK, device_id FK, event_type, details, created_at)
uninstall_challenges (id TEXT PK, device_id FK, challenge_code, response_code,
                     expires_at, used DEFAULT 0, created_at)
blocklist_entries   (not used; no address reads or writes it)
unblock_requests    (id TEXT PK, device_id FK, domain, reason, status DEFAULT 'pending',
                     reviewed_by, reviewed_at, created_at, asked_minutes, open_until)
problem_reports     (id TEXT PK, device_id FK, kind, domain, message, version, created_at, received_at, done_at)
email_otps          (id TEXT PK, account_id FK, code, purpose, expires_at, used DEFAULT 0, created_at, challenge_hash)
password_resets     (id TEXT PK, account_id FK, code, expires_at, used DEFAULT 0, created_at)
rate_limits         (key TEXT PK, attempts, first_attempt, last_attempt, locked_until)
notices             (id TEXT PK, account_id FK, message, created_at, mailed_at, seen_at)
refused_partners    (device_id FK, account_id FK; both together PK)
sessions            (token_hash TEXT PK, account_id FK, expires_at, created_at)
audit_log           (id TEXT PK, account_id FK, action, target_type, target_id, details, ip_address, created_at)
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

**On the PC**

- Records are deleted 30 days after they happened, sent or not. Cleanup runs when the agent starts and every 6 hours
- When unsent events are deleted, an `events_dropped` event says how many. Cleanup at the start can come before the first upload, so a PC that was off for more than 30 days can lose its last events
- Problem reports wait without a time limit, at most 20. One the server refuses is kept 30 days with the server's reason, which the status page shows

**On the server**

History has no end date. The owner decided this, and `/privacy` says so.

- **Until the PC is deleted for good:** activity, pauses, site requests, problem reports and console commands. Deleting the PC deletes them all at once. Commands older than 30 days are also deleted when the next one is added
- **No end:** the audit log. It stays when a PC is deleted, and names the PC, who changed what, the sites allowed or refused on request, and the commands
- **Hourly clean-up** (`cleanupExpiredEntries` in `workers/src/ratelimit.ts`, started by the cron trigger in `wrangler.jsonc`): sessions and uninstall codes that have ended, codes from emails after 2 days because the daily mail limit counts them (the code in the row is emptied as soon as it has ended), and counts of wrong tries after an hour or when the lock ends
- An event gets the time it arrived when its own time cannot be read or is more than a day ahead

**Access on the PC**

- Thread-safe access via `Mutex<rusqlite::Connection>`

### Backend upload

Every minute the agent sends up to 100 waiting entries of each kind to `POST /api/devices/logs`, and marks them as sent once the server has them. Every entry has a random id, so one that is sent again after a lost answer is stored once. They wait on the PC while there is no internet.

---

## Remote console

The dashboard can run a fixed list of commands on a PC: `status`, `network`, `events`, `programs`, `check <site>`, `restart-filter`, `restart-pc`. There is no shell, and no port is opened on the PC.

1. `POST /api/devices/:id/commands` stores the command. Only the PC's manager or a super admin can do this, and it is written to the audit log.
2. The agent collects waiting commands with its normal sync (every 30 seconds, then every 3 seconds for 3 minutes). Each command is handed out once. Those behind a restart are handed out after it. One that is not collected within 10 minutes never runs.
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
5. The new version has to show that it filters (`installer/src/health.rs`): it answers with its version and the same device ID, its DNS server blocks a name that is always blocked, its firewall rules are in place, the second service runs, and it reaches our server, twice, 15 seconds apart. The answer must come from the agent service itself, not from another program on the same port. In watch-only mode and during a pause the blocked name is not asked. The new version also fails if it says that it cannot save its settings or cannot read site lists that are on the PC, and the old version reported no such problem before. It saves its settings once at every start, so that this shows in time. Lists that are missing do not count: they may still be downloading, and the dashboard names that problem.
6. It gets 60 seconds when it does not answer at all, 90 seconds for any other fault, and 5 minutes when it filters but nothing on the internet answers. On a PC without any network, a version that filters stays. Otherwise the old programs come back.
7. The old version has to pass the same check. If it does, the dashboard shows `update_failed`. If not, it shows `update_unconfirmed`: go and look at that PC. The version is not tried again for a day.

New site names cannot be looked up while the service restarts.

**The DNS port during a restart** (`agent/src/dns/port.rs`). While the agent restarts, nobody holds port 53 on 127.0.0.1 and ::1, and any program of any user can take it. That opens no blocked site: the firewall still permits only addresses that the agent handed out. But the agent then had no DNS server, so no name opened, the false answers of that program counted, and an update was undone. Now, when the port is taken, the agent looks up which program has it. If a person opened that program, the agent ends it, takes the port at once, clears Windows' stored answers and reports `dns_port_taken`. A service or another program of Windows' own accounts is left alone, because only an administrator can put one there; the agent then tries again every 5 seconds. While the agent runs, Windows does not let another program share the port.

**The files are checked twice.** The agent checks the signature and every file after the download, and leaves the signed list in the folder. It then opens setup's file so that nobody can change or replace it, checks it once more and starts it. Setup checks the signature, the version and each file again, and writes exactly the bytes it has checked. Without the list it refuses, unless the running version is older than 0.5.1, which does not leave one. The old programs that are kept for going back are not checked: no signed list of them is kept.

**When setup itself is ended during an update.** Microsoft Defender has done that in the VM. Setup starts the new watchdog before it stops the agent. The watchdog does nothing while setup runs, and starts the agent about 10 seconds after setup is gone. The journal is written right before the first program is replaced. If Defender also removed `finish.exe` or its service, nothing can finish that update any more: the agent then ignores the journal, and the next update replaces all programs.

**A removed uninstaller comes back.** Antivirus programs have removed setup's installed copy, which is the uninstaller, with its entries in the Start menu and in Windows Settings. Such a PC must still get a new filter, so an update goes on when that one program is missing or cannot be read. It puts the new one in its place when Windows allows it, and after a success it writes both entries again. The same holds for `finish.exe`, which is only needed after a power loss. The agent, the watchdog and the tray program are never left out, and a file that can be read must match the signed list. If the update is undone, the newer setup program stays beside the old filter; it can uninstall it.

**Power loss during an update** (`installer/src/update.rs`). Before the first file is replaced, setup keeps the old programs, copies the setup program that is running to `finish.exe` in the program folder, and writes `update\journal.json` in the data folder. Everything is written through to the disk first. The Windows service `ContentFilterUpdate` starts `finish.exe` with every start of the PC, and does nothing when there is no journal. It does not depend on the new agent or watchdog. The first update makes this service and later ones leave it alone. An install does not make it: Microsoft Defender once stopped setup right there, before the filter had its own services, and left a PC without any filter. Up to 0.5.0 each update made the service anew, with its program in the data folder, and deleted it afterwards. Microsoft Defender took that for malware once in the VM and removed setup in the middle of an update. If the PC restarts before the update is finished, Windows starts the service, which reads the journal:

| The power failed while | At the next start |
|---|---|
| replacing files (old and new may be mixed) | The old programs come back |
| checking the new version | The same check runs once more, for up to 5 minutes because the network may be slow. If it fails, or the PC goes down again, the old programs come back |
| going back | The old programs are put back again from the start |
| the result was already saved | Only the leftovers are removed |

After 5 starts without a result it gives up, leaves the files as they are and reports the update as `update_unconfirmed`. If the result cannot be written, the journal stays and it is written at the next start. The journal is removed when the update is finished or undone. The agent does not start another update while the journal exists. The service does not run in Safe Mode, so there it waits for the next normal start.

Setup makes the same signature and file checks before it installs anything.

### Making a release

See [RELEASE.md](../RELEASE.md). `.github/workflows/release.yml` builds and signs on a clean GitHub machine. The signing key is in the environment `release`, which only a workflow on `main` can use, and only the signing job sees it.

---

## System Tray App

`ShalomKarrFilterTray.exe` is a small Win32 app. It asks `/api/pause-status` every 5 seconds and shows the state in its icon and menu, also "Full Internet Block is on". During that block "Manage this PC" does not load: the manager uses another device.

- **Status window:** a left click opens `http://127.0.0.1/` in WebView2, which is part of Windows 11. The page gets no way into the program: no host objects, messages, downloads or developer tools, and no other site opens in it. If the filter does not answer, the window says so and tries again. Without WebView2 the page opens in the default browser
- **Pausing:** the page says first that it needs a PIN from the person who manages the PC. The PIN field is the second step
- **Manage this PC:** the dashboard in a second window with its own private profile. The sign-in is gone when the window closes. Someone who uses the same Windows account could still record what the manager types
- **`GET /api/status`:** for that page. Adds categories, set hours, the number of allowed sites and the last contact with the server to the state, never sites, programs, tokens or the PIN hash. `POST /api/check-update` looks at most once in 10 minutes, waits 15 seconds, and does not promise a version that was undone in the last day. Both answer only to `127.0.0.1` and `localhost`, so a website cannot read or start them
- **Left behind by uninstall:** `%LOCALAPPDATA%\ShalomKarr Filter`, with the window's place on the screen and WebView2's own files
- **After an update:** every 5 seconds the tray looks whether its program file was replaced. When the new file is 10 minutes old and no window is open, the tray ends and starts the new program. By then setup has finished its check, so a running new tray cannot be in the way of going back. Each signed-in person's tray does this itself, with that person's rights. Nothing is started as SYSTEM
- **Auto-start:** Registered in `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` by installer

---

## Browser Extension

A small extension (Manifest V3) that shows the filter's status and asks for a blocked site to be opened. The filter does not need it: blocking happens in the agent.

- **Badge:** nothing when the filter is on, `P` when paused, `!` when watch-only or not running. It is one status for the whole PC, read once a minute from `http://127.0.0.1/api/pause-status`
- **Popup:** the status and the current site. It says that a site is blocked or not blocked only when the filter on the PC says so, and "Not known" otherwise
- **Request Unblock:** only for a tab that shows our block page, which the popup knows by the page's title. It sends the domain and the chosen time to `http://127.0.0.1/api/request-unblock`, and the agent passes it to the server. If the browser shows an error instead of the block page, the button stays off
- **Permissions:** `activeTab`, `alarms`, and `http://127.0.0.1/*`

### Does it install by itself?

**Not on an ordinary home PC.** Setup writes the policies below, but the browsers refuse them for an extension that comes from our own server:

| Browser | Rule | What would make it work |
|---|---|---|
| Chrome | Outside the Chrome Web Store only on a PC joined to Active Directory or Entra ID (Azure AD), or enrolled in Chrome Enterprise Core ([Chromium's policy text](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/components/policy/resources/templates/policy_definitions/Extensions/ExtensionInstallForcelist.yaml), [Google](https://support.google.com/chrome/a/answer/7532015)) | Publish in the Chrome Web Store |
| Edge | Outside Edge Add-ons only on a PC joined to an Active Directory domain ([Microsoft](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/extensioninstallforcelist)) | Publish in Edge Add-ons |
| Firefox | Release and beta versions install only extensions signed by Mozilla, also by policy ([Mozilla](https://extensionworkshop.com/documentation/enterprise/enterprise-distribution/)) | Have Mozilla sign the `.xpi` |
| Brave | Says it supports Chromium's policies ([Brave](https://support.brave.app/hc/en-us/articles/360039248271-Group-Policy)). We found nothing about extensions from outside a store | Not known |
| Vivaldi, Opera, Zen | We found no official statement | Not known |

It has not been seen to install by itself in any browser. It does load by hand: `chrome://extensions`, **Developer mode**, **Load unpacked**, the `extension/` folder.

### Packages

| File in `dashboard/` | For |
|---|---|
| `shalomkarr-filter.crx` | Chromium browsers. CRX3, signed with our key |
| `shalomkarr-filter.xpi` | Firefox and Zen. **Not signed by Mozilla** |
| `updates.xml` | Tells Chromium browsers the ID, version and address of the `.crx` |

The Worker serves all three from the site's root. After changing the extension, raise `version` in `manifest.json` and run:

```bash
node extension/build-crx.js <path to the signing key>     # or set EXTENSION_KEY
node --test extension/crx.test.js extension/extension.test.js
```

- The ID, `bjebekkjnajleikflkhffnbfkpmmmjek`, comes from the key. The script stops if the key is missing or gives another ID. **Keep a backup of the key**, outside the repository.
- `--new-key` makes a new key, and so a new ID. Then change `EXTENSION_ID` in `installer/src/main.rs` and add the old one to `EXTENSION_IDS`.
- `crx.test.js` reads the packages with its own code. It checks the format, signature, ID, and that they hold the current files.

### Policies that setup writes

- **Chromium browsers:** `<extension ID>;https://filter.shalomkarr.com/updates.xml` in the first free number under `HKLM\SOFTWARE\Policies\<browser>\ExtensionInstallForcelist`, where `<browser>` is `Google\Chrome`, `Microsoft\Edge`, `BraveSoftware\Brave`, `Vivaldi` or `Opera Software\Opera`
- **Firefox and Zen:** our entry (`shalomkarr-filter@shalomkarr.com`) in the `ExtensionSettings` JSON under `Policies\Mozilla\Firefox` and `Policies\Zen\Zen`
- **Encrypted DNS** is turned off in all of them. The agent puts it back when it changes

Entries of other products stay. Setup and updates replace an entry that has our old ID (before 0.5.0), and uninstall removes both.

### Publishing it (owner)

**Chrome Web Store and Edge Add-ons**

1. Make a developer account: [Chrome](https://developer.chrome.com/docs/webstore/register) (one-time fee), [Edge](https://learn.microsoft.com/en-us/microsoft-edge/extensions-chromium/publish/create-dev-account) (free).
2. Upload a ZIP of the extension without `update_url` in the manifest.
3. A store can give the extension its own ID. Put the ID and the store's update address in the policy that setup writes for that browser.

**Firefox**

1. Make an API key at [addons.mozilla.org](https://addons.mozilla.org/developers/addon/api/key/) and put it in `WEB_EXT_API_KEY` and `WEB_EXT_API_SECRET`.
2. Unzip `dashboard/shalomkarr-filter.xpi` into an empty folder and run `npx web-ext sign --channel unlisted --source-dir <folder>`.
3. Replace `dashboard/shalomkarr-filter.xpi` with the signed file. `build-crx.js` overwrites it, so sign again after every build. Mozilla signs each version number once.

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
- Setup reads which of them are on and names those before it starts. Cancel changes nothing
- It writes down what was on before it changes anything, and reads the state again afterwards. What could not be turned off is named on the last screen. Features that Windows Home does not have are left out
- The uninstaller turns only those back on, and names any it could not
- VirtualBox, VMware and similar programs are not blocked by this. Add them to the PC's blocked apps if needed

---

## Summary

Each line can be checked in the code. Other filters were not measured, so there is no comparison with them.

| Subject | What this filter does | Where |
|---|---|---|
| **Language** | Rust, compiled to native programs. No runtime to install | `agent/`, `watchdog/`, `installer/`, `tray/` |
| **Network filtering** | Windows Filtering Platform, IPv4 and IPv6 | `agent/src/wfp/` |
| **Encrypted DNS** | Known servers blocked by name (Proxy list) and by address (11 providers), DNS over TLS by port, and turned off in browsers by policy | `agent/src/wfp/rules.rs`, `agent/src/registry/` |
| **VPN and proxy ports** | OpenVPN, WireGuard, L2TP, PPTP, IKEv2, SSH, SOCKS, WARP, Tor. `allow_work_tools` opens SSH, L2TP, IKEv2, OpenVPN and WireGuard | `agent/src/wfp/rules.rs` |
| **Repair** | Agent and watchdog restart each other. Firewall rules, DNS settings, browser policies and the hosts file are put back | `watchdog/`, `agent/src/wfp/manager.rs`, `agent/src/registry/` |
| **Agent program** | The watchdog compares it with its copy every 30 seconds and puts a changed or removed program back | `watchdog/src/file_integrity.rs` |
| **Settings file** | In a folder only SYSTEM can open, and encrypted by Windows | `agent/src/secret.rs`, `agent/src/lockdown.rs` |
| **Block page** | On the PC itself, with dark mode and pausing by PIN | `agent/src/blockpage/` |
| **Server** | Cloudflare Workers and D1. The source is in this repository | `workers/` |
| **Size** | Agent 11.3 MB, watchdog 0.6 MB, tray 0.5 MB, setup 5.5 MB (build of 2026-12-23) | |

Memory use has not been measured.
