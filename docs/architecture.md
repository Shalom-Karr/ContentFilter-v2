# ShalomKarr Filter — Architecture

A complete technical reference for every component, protocol, and security layer in the filter.

---

## Overview

ShalomKarr Filter is a multi-layer Windows content filter that blocks unwanted internet access at every level of the network stack, resists tampering, and is managed remotely via a web dashboard.

It was built from scratch in Rust and TypeScript, designed to avoid the weaknesses common in .NET-based content filters (trivially decompilable, LSP-dependent, heavy runtime).

**Components:**

| Component | Language | Role |
|-----------|----------|------|
| `content-filter-agent.exe` | Rust (async, tokio) | Main filtering engine — DNS, WFP, process monitor, block page, logging |
| `content-filter-watchdog.exe` | Rust (std threads) | Guardian — monitors agent, protects registry, verifies binary integrity |
| Cloudflare Worker | TypeScript | Remote API + dashboard at `filter.shalomkarr.com` — device management, config sync, blocklists, admin/account pages |
| `ShalomKarrFilterSetup.exe` | Rust (Win32 GUI) | Installer — activation key entry, downloads binaries, installs services, enrolls device |
| D1 Database | SQLite (Cloudflare) | Persistent storage for accounts, devices, blocklists, activity logs, OTPs, rate limits |

**Security layers:**

- **Email OTP 2FA** — login requires password + 6-digit email verification code
- **Email verification** — new accounts must verify email before access
- **Rate limiting** — 5 attempts per 15-min window, 30-min lockout (per IP+email)
- **Row-level security** — users see only their own devices/logs; admins see all
- **PBKDF2-SHA256** — 100K iterations for password hashing
- **Encrypted config** — AES-256-GCM with hardware-fingerprint-derived key on device
- **Email notifications** — account approval/denial, device enrollment, password reset via Resend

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
 | every 5 minutes   |  | Checks every 2s   |  |                   |
 +-------------------+  +-------------------+  +-------------------+

 +-------------------+          +-------------------+
 |    Agent Service  | <------> |  Watchdog Service  |
 |  Heartbeat every  |  mutual  |  Heartbeat every   |
 |  5 seconds via    |  restart |  5 seconds via     |
 |  named events     |          |  named events      |
 +--------+----------+          +-------------------+
          |
          v (every 15 min)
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

1. **WFP redirects all DNS traffic** (port 53 UDP/TCP) to our local resolver, except queries originating from our own process (which are permitted at a higher weight so the agent can forward to upstream).

2. **Local DNS resolver** binds to `127.0.0.1:53` and handles both UDP and TCP.

3. For each incoming query, the server:
   - Parses the DNS wire format (12-byte header + question section)
   - Extracts the queried domain name from the question section
   - Checks the domain against the blocklist manager
   - **If blocked:** builds a DNS response with an A record pointing to `127.0.0.1` (the block page)
   - **If allowed:** forwards the query to upstream DNS and relays the response back

### DNS protocol parsing

DNS messages follow RFC 1035. Our parser handles:

- **Header** (12 bytes): ID, flags (QR, opcode, AA, TC, RD, RA, RCODE), question count, answer count, authority count, additional count
- **Question section**: domain name in label format (length-prefixed segments, terminated by 0x00), query type (A, AAAA, etc.), query class (IN)
- **Compression pointers**: 0xC0 prefix indicates a pointer to an earlier position in the message (max 10 jumps to prevent infinite loops)

### Blocklist manager

Domains are stored in `HashSet<String>` collections, one per category:

```
Adult       → HashSet { "example-adult.com", "another.com", ... }
Gambling    → HashSet { "example-gambling.com", ... }
Malware     → HashSet { "malware-domain.com", ... }
SocialMedia → HashSet { ... }
Gaming      → HashSet { ... }
Custom      → HashSet { ... }
```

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

Allowed queries are forwarded to Cloudflare Family DNS:
- **Primary:** `1.1.1.3` (blocks malware + adult content at the DNS level too)
- **Fallback:** `1.0.0.3`
- **Timeout:** 5 seconds per upstream
- If primary fails, the fallback is tried. If both fail, SERVFAIL is returned.

---

## Layer 2: WFP Network Blocking

WFP (Windows Filtering Platform) is a kernel-integrated firewall framework built into Windows. It operates at a lower level than application firewalls and cannot be bypassed by user-mode applications.

### Our WFP sublayer

We create a persistent sublayer with a fixed GUID and weight `0x0F00`. All our filter rules live in this sublayer. The sublayer persists across service restarts.

### Default rules

Installed atomically in a WFP transaction on startup:

| Rule | Port/Protocol | Action | Purpose |
|------|---------------|--------|---------|
| Permit own process DNS | 53 UDP/TCP | **PERMIT** (weight 15) | Let our agent forward DNS queries |
| Block all DNS | 53 UDP/TCP | BLOCK | Prevent direct DNS to external resolvers |
| Block DoH (8.8.8.8) | 443 TCP | BLOCK | Google DNS over HTTPS |
| Block DoH (8.8.4.4) | 443 TCP | BLOCK | Google DNS over HTTPS |
| Block DoH (1.1.1.1) | 443 TCP | BLOCK | Cloudflare DNS over HTTPS |
| Block DoH (1.0.0.1) | 443 TCP | BLOCK | Cloudflare DNS over HTTPS |
| Block DoH (9.9.9.9) | 443 TCP | BLOCK | Quad9 DNS over HTTPS |
| Block DoH (208.67.222.222) | 443 TCP | BLOCK | OpenDNS over HTTPS |
| Block DoH (208.67.220.220) | 443 TCP | BLOCK | OpenDNS over HTTPS |
| Block DoT | 853 TCP | BLOCK | DNS over TLS |
| Block OpenVPN | 1194 UDP/TCP | BLOCK | OpenVPN protocol |
| Block WireGuard | 51820 UDP | BLOCK | WireGuard protocol |
| Block L2TP | 1701 UDP | BLOCK | L2TP VPN |
| Block PPTP | 1723 TCP | BLOCK | PPTP VPN |
| Block IKEv2 | 500, 4500 UDP | BLOCK | IPsec/IKEv2 VPN |
| Block SOCKS | 1080 TCP | BLOCK | SOCKS proxy |
| Block Tor | 9050 TCP | BLOCK | Tor SOCKS proxy |

### Persistence and auto-repair

- Rules are created as **persistent** (survive engine restarts)
- Every **5 minutes**, the manager enumerates active rules and compares against the expected set
- Any missing rules are reinstalled immediately
- On service shutdown, persistent rules are **left in place** (tamper resistance)

### Safe wrapper

All WFP API calls (`FwpmEngineOpen0`, `FwpmFilterAdd0`, etc.) are wrapped in safe Rust abstractions using the `windows` crate. Error codes are converted to `Result<_, windows::core::Error>`. The engine handle is closed on `Drop`.

---

## Layer 3: Process Monitoring

Detects and kills applications that could be used to bypass the filter.

### How it works

1. **Polling loop** runs every 2 seconds using `CreateToolhelp32Snapshot` + `Process32First` / `Process32Next`
2. For each running process, check against the blocked app list:
   - **Name match** (case-insensitive): e.g., `tor.exe`
   - **Path match**: e.g., contains `\Tor Browser\`
   - **SHA-256 hash match**: catches renamed executables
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

### File hashing

The `AppHasher` computes SHA-256 of executable files using the `sha2` crate. Hashes are cached in a `HashMap<PathBuf, String>` and invalidated if the file's modification time changes. This catches renamed executables — if someone renames `tor.exe` to `browser.exe`, the hash still matches.

---

## Layer 4: Registry & Hosts Guard

Prevents bypassing the filter by changing system network settings.

### What it protects

| Setting | Registry Location | Attack it prevents |
|---------|-------------------|--------------------|
| DNS servers | `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\*\NameServer` | Pointing DNS to an unfiltered resolver |
| Proxy enable | `HKCU\...\Internet Settings\ProxyEnable` | Enabling a web proxy to bypass DNS |
| Proxy server | `HKCU\...\Internet Settings\ProxyServer` | Setting a proxy address |
| Hosts file | `C:\Windows\System32\drivers\etc\hosts` | Mapping blocked domains to real IPs |

### How it works

1. **On startup**, capture known-good values for all monitored settings
2. **Every 3 seconds**, poll and compare current values against baseline
3. **If changed:** revert immediately by writing the known-good values back
4. **Hosts file:** stored as a SHA-256 hash + content backup in memory; if the hash changes, the file is overwritten with the backup

Both the agent and watchdog run independent registry guards — even if one is killed, the other continues protecting.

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
  - The category (Adult, Gambling, Malware, etc.)
  - A timestamp
  - A **Request Unblock** link pointing to `filter.shalomkarr.com/request-unblock?domain=...`
  - Footer branding: `filter.shalomkarr.com`

### Embedding

The HTML template is embedded in the Rust binary at compile time via `include_str!("page.html")`. No external files are needed at runtime.

### Dark mode

The page uses `@media (prefers-color-scheme: dark)` CSS to automatically switch between light and dark themes based on the user's system preference.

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
| Binary size | ~5-8 MB | ~1-2 MB |
| Attack surface | Larger | Minimal |

The watchdog is intentionally minimal. Even if an attacker finds a way to crash the agent (through a malformed DNS packet, for example), the watchdog has almost no attack surface and will restart the agent.

### File integrity

The watchdog computes SHA-256 of `content-filter-agent.exe` on startup and stores it as a baseline. Every 30 seconds, it re-hashes the file and compares. If the hash changes (binary was replaced or patched), it logs a critical alert.

### WFP rule persistence

WFP filter rules are created as persistent (not tied to the engine session). Even if both services are killed, the WFP rules remain active in the kernel until explicitly removed. The 5-minute auto-repair cycle reinstalls any rules that were removed.

### Registry protection

Both the agent and watchdog independently monitor and revert DNS, proxy, and hosts file changes. An attacker would need to kill both services simultaneously and modify the settings in the gap before either restarts.

### Service hardening

- Both services run as `LocalSystem` (highest privilege)
- Service binaries should have restricted ACLs (deny write for non-SYSTEM)
- Service registry keys should deny delete for non-SYSTEM
- Recovery policy: auto-restart with 0-second delay, 3 retries

---

## Configuration & Encryption

### Config file

Stored at `C:\ProgramData\ContentFilter\config.enc`.

**Contents (before encryption):**

```json
{
  "device_id": "a1b2c3d4...",
  "account_id": "uuid",
  "api_endpoint": "https://api.filter.shalomkarr.com",
  "dns_upstream": ["1.1.1.3", "1.0.0.3"],
  "block_page_ip": "127.0.0.1",
  "update_interval_minutes": 30,
  "log_upload_interval_minutes": 15,
  "categories": {
    "Adult": true,
    "Gambling": true,
    "SocialMedia": false,
    "Gaming": false,
    "Malware": true,
    "Custom": true
  },
  "whitelisted_domains": [],
  "blacklisted_domains": [],
  "blocked_apps": [ ... ],
  "schedules": [ ... ],
  "pin_hash": "sha256...",
  "max_pause_minutes": 60
}
```

### Encryption scheme

1. **Hardware fingerprint** = SHA-256 of (CPU ProcessorId + disk SerialNumber + motherboard SerialNumber), collected via WMI
2. **Key derivation** = PBKDF2(fingerprint, salt, 100,000 iterations) → 256-bit key
3. **Encryption** = AES-256-GCM (authenticated encryption)
4. **File format** = `[16-byte salt][12-byte nonce][ciphertext + 16-byte auth tag]`

This means the config can only be decrypted on the same hardware. Copying the file to another machine won't work.

### Safe defaults

If the config file is missing, corrupt, or cannot be decrypted, the agent falls back to safe defaults: **all categories blocked, no whitelist, all bypass tools blocked**. This prevents a "delete the config to disable filtering" attack.

---

## PIN System

### Admin-set device PIN

The admin sets a 4-6 digit PIN for each device via the dashboard. The PIN hash is stored in the device config (synced from backend).

### What the PIN can do

| Action | PIN required | Admin dashboard required |
|--------|-------------|------------------------|
| View filter status | No | No |
| Temporary pause | Yes (time-limited) | No |
| Request domain unblock | Yes | No (request goes to admin) |
| Change categories | — | Yes |
| Edit blocklists | — | Yes |
| Uninstall | — | Yes (challenge/response) |

### Temporary pause

1. User enters PIN on the device tray app or local web page
2. Selects pause duration (up to `max_pause_minutes` set by admin)
3. Agent pauses DNS blocking for that duration (WFP rules stay active)
4. Timer counts down; filtering resumes automatically
5. The pause is logged and uploaded to the backend

---

## Uninstall Protection

### Challenge/response flow

```
Device                              Admin Dashboard
──────                              ───────────────
1. User tries to uninstall
2. Shows challenge code: 73829401
                                    3. User calls admin, reads code
                                    4. Admin enters 73829401
                                    5. Dashboard computes response
                                    6. Shows response: 55190274
7. User enters 55190274
8. Code verified → uninstall proceeds
```

### Cryptography

- **Challenge** = `HMAC-SHA256(deviceId + floor(unix_time / 3600), serverSecret)` → truncate to 8 decimal digits
- **Response** = `HMAC-SHA256(challengeCode + "uninstall", deviceSecret)` → truncate to 8 decimal digits
- Challenges expire after **1 hour**
- Each challenge can only be used **once**

### Why not just a password?

A static password can be shared, written down, or guessed. The challenge/response system:
- Changes every hour (time-based)
- Requires the admin to actively participate (can't be pre-generated)
- Is single-use (can't be reused or shared)
- Is device-specific (a code from device A won't work on device B)

---

## Backend API (Go)

### Stack

- **Router:** chi (lightweight, idiomatic Go)
- **Database:** PostgreSQL via pgx (connection pooling)
- **Auth:** JWT (HS256, 24h expiry) for admin; HMAC signature for devices
- **Deployment:** Docker multi-stage build (alpine-based, ~15 MB image)

### Endpoints

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `POST` | `/api/auth/register` | None | Create admin account |
| `POST` | `/api/auth/login` | None | Login, get JWT |
| `POST` | `/api/devices/register` | None | Register device (reg key) |
| `POST` | `/api/devices/{id}/validate` | Device | Validate registration |
| `GET` | `/api/devices/{id}/settings` | Device | Pull config |
| `PUT` | `/api/devices/{id}/settings` | Admin | Update config |
| `POST` | `/api/devices/{id}/heartbeat` | Device | Heartbeat + status |
| `POST` | `/api/devices/{id}/logs` | Device | Upload activity logs |
| `GET` | `/api/accounts/{id}/devices` | Admin | List devices |
| `GET` | `/api/blocklists/{category}` | Device | Download blocklist |
| `POST` | `/api/blocklists/{category}` | Admin | Add domains |
| `DELETE` | `/api/blocklists/{cat}/{domain}` | Admin | Remove domain |
| `POST` | `/api/uninstall/challenge` | Device | Submit challenge code |
| `POST` | `/api/uninstall/verify` | Admin | Get response code |

### Device authentication

Devices authenticate via HMAC-SHA256 signatures:

1. Device includes headers: `X-Device-ID`, `X-Timestamp`, `X-Signature`
2. Signature = `HMAC-SHA256(method + path + timestamp + body, symmetricKey)`
3. Server verifies the signature and checks the timestamp is within 5 minutes (prevents replay attacks)

### Rate limiting

In-memory per-IP rate limiter: 100 requests per minute per IP. Automatically cleans up stale entries.

### Database schema

```sql
accounts          (id UUID PK, email UNIQUE, password_hash, totp_secret, created_at)
devices           (id UUID PK, account_id FK, name, fingerprint, symmetric_key, settings JSONB, last_seen, created_at)
device_logs       (id UUID PK, device_id FK, log_type, data JSONB, timestamp)
blocklists        (id UUID PK, category, domain, created_at, UNIQUE(category, domain))
uninstall_challenges (id UUID PK, device_id FK, challenge_code, response_code, expires_at, used BOOLEAN)
```

---

## Activity Logging

### Local storage

SQLite database at `C:\ProgramData\ContentFilter\logs.db` with five tables:

| Table | Columns | What it logs |
|-------|---------|-------------|
| `dns_queries` | timestamp, domain, category, action (blocked/allowed), source_app | Every DNS lookup |
| `blocked_connections` | timestamp, ip, port, protocol, app_path, rule_id | WFP-blocked connections |
| `blocked_apps` | timestamp, process_name, process_path, matched_rule, reason | Killed processes |
| `bypass_attempts` | timestamp, attempt_type, details | Detected tamper attempts |
| `service_events` | timestamp, event_type, message | Service start/stop/errors |

### Retention

- Records older than **30 days** are automatically deleted
- Cleanup runs every **6 hours**
- Thread-safe access via `Mutex<rusqlite::Connection>`

### Backend upload

Every **15 minutes**, the agent compresses recent logs and uploads them to the backend via `POST /api/devices/{id}/logs`. The admin can view activity reports in the dashboard.

---

## Advantages Over .NET-Based Filters

| Feature | Typical .NET Filter | ShalomKarr Filter |
|---------|---------------------|-------------------|
| **Language** | C# (trivially decompilable with ILSpy/dnSpy) | Rust (compiled to native code, hard to reverse-engineer) |
| **Network filtering** | WFP + LSP (LSP is deprecated since Vista, unreliable) | WFP only (modern, kernel-integrated, reliable, IPv4+IPv6) |
| **DNS bypass protection** | Limited | Blocks DoH (21 providers), DoT, browser policies enforced, all external DNS |
| **VPN blocking** | Varies | Blocks OpenVPN, WireGuard, L2TP, PPTP, IKEv2, SSH, SOCKS, WARP, Tor |
| **Self-healing** | Basic watchdog | Dual-service mutual monitoring + WFP auto-repair + registry revert |
| **File integrity** | Rare | SHA-256 binary verification every 30 seconds |
| **Config encryption** | Varies | AES-256-GCM with hardware-bound key (PBKDF2, 600K rounds) |
| **Block page** | Basic | Branded (filter.shalomkarr.com) with dark mode + PIN API |
| **Backend** | Proprietary | Open source Cloudflare Workers API with D1 database |
| **Source code** | Closed source | Open source (MIT license) |
| **Binary size** | ~10 MB installer + .NET runtime | ~7 MB standalone (no runtime needed) |
| **Memory footprint** | ~50-100 MB (.NET GC) | ~2-5 MB (no garbage collector) |
| **Installer** | Commercial packaging | MSI (WiX, free) |
| **Cost** | Subscription | Free (Cloudflare free tier) |
