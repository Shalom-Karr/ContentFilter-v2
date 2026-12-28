# ShalomKarr Filter

![Rust](https://img.shields.io/badge/Agent-Rust-orange?logo=rust)
![TypeScript](https://img.shields.io/badge/API-Cloudflare_Workers-F38020?logo=cloudflare)
![Windows](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows)
![License](https://img.shields.io/badge/License-MIT-green)

Multi-layer Windows content filter with DNS blocking, WFP network filtering (IPv4+IPv6), process monitoring, browser policy enforcement, PIN-based pause system, and a tamper-resistant watchdog. Admin dashboard at **filter.shalomkarr.com/admin**.

> **Beta testing.** The filter is still being tested. It can miss sites or block wrong ones, and it was tested on Windows 11 only. Do not rely on it alone.
>
> **The filtering categories are still a demo.** The category lists come from public sources and miss many sites. Measured on 2026-12-24 for the lists of 0.5.2: Gambling matched 23 of 34 licensed New Jersey sites and 63 of 82 in Ontario, but only half of the illegal ones that Switzerland blocks. Adult matched 76 of 83 known sites, Dating 53 of 88, Social media 42 of 73, Drugs 6 of 43 and Violence 7 of 30. All numbers are in [PROOF.md](PROOF.md). The lists also label some sites wrongly. Do not rely on the categories to protect anyone, and do not judge a person by a category in the log. Sites you block or allow yourself do not depend on these lists.

---

## Videos

People, PCs and numbers in these short films are made up. They were made shortly before 0.5.0 was finished, so the presets, the categories and the page of a PC look a little different now.

**For the person at the PC** (80 s, [file](docs/videos/1-user.mp4))

https://github.com/user-attachments/assets/82b9d2f8-0587-4f5d-a3c0-d81ca1c745c7

**For the IT partner** (90 s, [file](docs/videos/2-it-partner.mp4))

https://github.com/user-attachments/assets/92a83595-b5b6-4a59-a22f-a7dda334b9c9

**For the owner** (69 s, [file](docs/videos/3-admin.mp4))

https://github.com/user-attachments/assets/478d58ba-b7c2-4224-b575-38cc358abcfb

## Features

Not tried on a PC yet: "Work tools", "Block unknown calls", "Only installed programs can go online", a real printer during Full Internet Block, and Windows 10. [PROOF.md](PROOF.md) says what was.

- **DNS Filtering** — Local resolver on 127.0.0.1:53 and [::1]:53, enforced on every connected network, with category-based blocklists (a demo for now, see above); pause-aware (bypasses blocklist during PIN pause)
- **WFP Network Blocking** — IPv4 and IPv6. Programs reach only addresses that the filter's DNS server gave out for an allowed site: this covers TCP, QUIC, and tunnel protocols such as GRE and IPsec's ESP. The usual ports of VPNs, Tor, SSH, encrypted DNS and proxies are blocked everywhere
  - **What stays open unless you switch it off:** other UDP to any address, because calls and games need it, so a VPN on an unusual UDP port works unless its program is recognised; and ping, which can carry a slow tunnel. "Block unknown calls" closes both
  - **What always stays open:** a proxy or VPN server on another device in the house, on a port that is not blocked; and a virtual machine with a bridged network card. Setting up such a machine needs an administrator, so give the person being filtered a standard account
- **Only Installed Programs Go Online** — Off by default, on in the Child preset. Programs that someone saved on the PC without an administrator, and script tools such as PowerShell and curl, get no internet, no home network and no ping. The manager sees which programs were refused and can allow one by its maker's checked signature. Discord, Spotify, OneDrive and many game launchers install into a personal folder, so they stop until allowed
  - **What it does not stop:** code that someone puts inside an allowed program, pages in an allowed browser, and slow tunnels through DNS names while every site opens. The full list is in [docs/architecture.md](docs/architecture.md#only-installed-programs-can-go-online)
- **Browser Policy Enforcement** — Registry policies disable built-in DoH in Chrome, Edge, Firefox, Brave, Vivaldi, Opera, and Zen; put back when they change
- **Process Monitoring** — Closes VPN, Tor and proxy programs, and the apps blocked in the dashboard, within seconds. Recognises them by file name, the original name inside the file, the company that signed them, install folder, or for some what is inside the file, so renaming is not enough
- **Proxy Lock & Hosts Guard** — Windows ignores each user's own proxy settings, managed browsers cannot be given another proxy, and changes to the hosts file are reverted within seconds
- **Block Page + PIN API** — Branded block page, served by the PC itself, with PIN verification, temporary pause, and unblock request endpoints on 127.0.0.1:80
- **TLS Block Page** — Self-signed CA with per-domain certificate generation; HTTPS-only blocked sites show a block page on 127.0.0.1:443 instead of "connection refused"
- **PIN System** — Admin-set device PIN for temporary pause: every site opens, only the firewall's blocked ports and protocols stay blocked; configurable max duration and permissions
- **Tamper-Resistant Watchdog** — A second service. Each of the two starts the other again when it stops, and replaces it after a minute without a sign of life. The watchdog also puts back a changed agent program
- **Protected Config** — in a folder only SYSTEM can open, and encrypted by Windows (DPAPI)
- **Config Hot-Reload** — Config changes from dashboard usually take effect within 30 seconds without service restart; watch-channel broadcasts to all subsystems
- **Three Modes** — Each PC opens only the sites on your list, only the kinds of sites you allow (a site on no list is blocked), or everything except what you block
- **Watch-Only Mode** — Off by default. One switch per PC in the dashboard, for the manager only. Blocks nothing and lists what would have been blocked; the dashboard, status page and tray say the PC is not protected. Ends by itself after 10 minutes without our server
- **Full Internet Block** — One switch per PC. The firewall blocks every program and protocol on this PC, over IPv4 and IPv6, but not a virtual machine with a bridged network card; only the filter itself reaches its server and updates. Printing over WiFi and the local network goes on. People can open only the programs on the manager's list, such as Word and Excel; others close about 2 seconds after they are opened. With an empty list no program is closed
- **Report a Problem** — On the block page, status page and tray. Kept on the PC until the internet is back. Email and street addresses, phone numbers and names used on the PC are removed before sending; other names the person types are not recognised
- **Open a Site for a Time** — Whoever uses the PC asks for a site for 15 minutes, 1 hour, 1 day, 1 week or always. The manager approves that or another time, and the site closes by itself, also offline (next version, not tried on a PC yet)
- **Presets** — Child opens only a list of learning sites, blocks unknown calls and lets only installed programs go online. Teen opens eight kinds of sites and blocks unknown ones. Adult opens everything except unsafe kinds. Work also blocks social media, videos, music and games. Every setting is shown before it is saved and can be changed
- **Safe Search** — On by default for Google, Bing, DuckDuckGo, Brave Search, Yandex and YouTube (moderate), enforced through DNS
- **Set Hours** — Days and times when nothing opens, or only the sites on your list. So "only these five sites" works all day or, for example, from 4 to 6 PM. Windows Update, Defender's updates and the clock keep working. Uses the manager's time zone, not the PC's
- **Blocked Apps** — Programs named in the dashboard are closed whenever they are opened, without a restart
- **Config Sync + Log Upload** — Pulls the latest settings every 30 seconds and uploads activity logs every minute; keeps logs until the internet is back
- **Web Page Checking** — Optional and off by default. Opens HTTPS pages in managed browsers so single pages and file types (video, audio, pictures, programs) can be blocked. Banking, government and other private sites are not read, and page content is not saved
- **Signed Updates** — Checks every 6 hours by itself, or at once for one, several or all PCs from the dashboard; installs only releases signed with our key, and puts the old version back if the new one does not block, or does not reach our server
- **Status Page on the PC** — `http://127.0.0.1/`, also in the Start Menu and tray: filter status, device ID, whether web pages are checked, and pausing with the PIN
- **Desktop Window and Tray Icon** — Click the icon to see whether the filter is on, ask for a site to be opened, report a problem, or pause with the PIN. The icon shows on, paused, partly working and not protected. "Manage this PC" opens the dashboard and forgets the sign-in when it closes
- **Browser Extension** — Shows whether the filter on this PC is on or paused, and asks for a blocked site to be opened. **It does not install by itself on a home PC yet:** Chrome, Edge and Firefox refuse it until it is in their stores or signed by Mozilla. The filter works without it. See [Browser Extension](docs/architecture.md#browser-extension)
- **Admin Dashboard** — Web UI at filter.shalomkarr.com/admin with device management, PIN config, activity logs, unblock request review. It shows what each PC itself reported: settings applied, paused, or a problem. A removed PC keeps its history and can still be uninstalled with a code
- **Overview and Activity** — The start page shows first what needs attention, then what was blocked and what each PC does now. Activity can be searched, filtered and downloaded, and a blocked site opened from its entry
- **Families and IT Partners** — A family signs up alone, confirms its email address and manages up to 10 PCs of its own. IT partners, who look after PCs for others, are approved by the owner first, or by their address at a chosen domain. A partner takes charge of a PC by its device ID; its family sees who it is and can end it. Everyone sees only their own PCs; the owner sees all
- **Categories** — 36 kinds of sites in five groups, from shopping, news, education and religion to videos and music. The seven basic ones are on by default. The lists are a demo
- **Locked Categories** — The basic categories stay on for partners and families; only the owner can turn them off, or allow an account to
- **Remote Console** — Run a fixed set of commands on a PC from the dashboard: check the filter, test the internet, see events and open programs, check a site, restart the filter or the PC
- **Uninstall Protection** — One-time codes issued from the dashboard (8 digits, 1-hour expiry); PIN allows temporary pause but cannot uninstall. A recovery code per PC works without internet and when the filter does not start
- **Proper Uninstaller** — Starts from Windows Settings, the Start Menu or the tray; needs a dashboard code; restores DNS and removes everything it added
- **Static CRT** — No VC++ runtime dependency; nothing else to install. Tested on Windows 11; Windows 10 has not been tested yet
- **Activity Logging** — SQLite logs with upload tracking. From the next version on, the address of a blocked page someone opened is recorded too, without what follows `?`. The PC keeps them 30 days; the server keeps them until the PC is deleted for good. The audit log of what managers did stays. See the [privacy page](https://filter.shalomkarr.com/privacy)

## Architecture

```
                           Internet
                              |
              +---------------+---------------+
              |                               |
        Upstream DNS                    Allowed Traffic
       (1.1.1.3, spares)                     |
              ^                               |
              |                               v
  +-----------+-----------+       +-----------+-----------+
  |    DNS Filter         |       |    WFP Engine         |
  |  (127.0.0.1:53)      |       |  Block: VPN, Tor,     |
  |  Blocklist lookup     |       |  DoH, DoT, SOCKS,    |
  |  Category matching    |       |  proxy ports          |
  +-----+----------+-----+       |  Permit: own process  |
        |          |              +-----------------------+
     Allowed    Blocked                     |
        |          |              +---------+---------+
        v          v              |  Process Monitor  |
   Forward to   Return            |  Kill: tor, vpn,  |
   upstream     127.0.0.1         |  proxy, dns tools |
                   |              +-------------------+
                   v                        |
           +-------+-------+     +---------+---------+
           |  Block Page   |     | Registry Guard    |
           | 127.0.0.1:80  |     | Revert DNS/proxy  |
           | filter.       |     | Protect hosts file|
           | shalomkarr.com|     +-------------------+
           +---------------+
                                          |
  +------------------+          +---------+---------+
  |    Watchdog      |<-------->|   Filter Agent    |
  | (heartbeat, puts |  mutual  | (orchestrates all |
  | files back)      |  watch   |  subsystems)      |
  +------------------+          +---------+---------+
                                          |
                                          v
                                +---------+---------+
                                | Backend API       |
                                | (CF Workers + D1) |
                                | Config sync       |
                                | Log upload        |
                                | Admin dashboard   |
                                +-------------------+
```

## Tech Stack

| Component | Language | Purpose |
|-----------|----------|---------|
| **content-filter-agent** | Rust (tokio) | DNS resolver, WFP manager, process monitor, registry guard, block page + PIN API, config sync, log upload |
| **content-filter-watchdog** | Rust (std) | Restarts a stopped or hung agent, puts back a changed agent program and hosts file |
| **workers** | TypeScript (Cloudflare Workers + D1) | REST API, device management, PIN/pause, IT partner approval, uninstall codes |
| **dashboard** | HTML/CSS/JS | Admin UI — device config, partner management, activity logs, unblock requests |
| **block page** | HTML/CSS/JS | Embedded in agent binary; served on 127.0.0.1:80 |
| **tray** | Rust (Win32, WebView2) | Tray icon and desktop window: status, requests, dashboard, uninstall |
| **installer** | Rust (Win32) | Setup, update and uninstall program |
| **release** | Rust | Signs releases and category lists; checks the signatures |
| **extension** | JavaScript (MV3) | Browser extension for Chromium browsers and Firefox — filter status, unblock requests |
| **blocklists** | Plain text | One domain per line; category-based files |

## Project Structure

```
ContentFilter-v2/
├── Cargo.toml                          # Workspace root
├── README.md
├── RELEASE.md                          # How to release a new version
├── blocklists/
│   ├── adult.txt                       # Our own additions to the published adult list
│   └── gambling.txt                    # Same for gambling; setup also installs it until the full list arrives
├── agent/
│   ├── Cargo.toml                      # Agent binary crate
│   └── src/
│       ├── main.rs                     # Windows service entry point
│       ├── lib.rs                      # Module declarations
│       ├── config/
│       │   └── mod.rs                  # FilterConfig, hardware fingerprint
│       ├── secret.rs                   # Files encrypted by Windows for SYSTEM
│       ├── shared_config.rs            # watch::channel-based config broadcaster
│       ├── dns/
│       │   ├── mod.rs                  # DNS subsystem entry point
│       │   ├── server.rs               # UDP/TCP DNS listener + forwarder
│       │   ├── blocklist.rs            # Category-based blocklist manager + blocked domain cache
│       │   ├── matcher.rs              # Domain tree walking matcher
│       │   └── netcfg.rs               # Network adapter DNS redirect/restore
│       ├── wfp/
│       │   ├── mod.rs                  # WFP subsystem entry point
│       │   ├── engine.rs               # Safe WFP API wrapper (windows crate)
│       │   ├── rules.rs                # Default blocking rules
│       │   └── manager.rs              # Rule lifecycle + auto-repair
│       ├── process/
│       │   ├── mod.rs                  # Process monitor entry point
│       │   ├── monitor.rs              # Process polling + kill logic
│       │   └── identity.rs             # Original name, maker, and Tor by its contents
│       ├── report.rs                   # Problem reports: checks the form, removes personal details
│       ├── registry/
│       │   ├── mod.rs                  # Registry guard entry point
│       │   └── guard.rs                # Browser DNS policies, hosts file protection
│       ├── blockpage/
│       │   ├── mod.rs                  # Block page server entry point
│       │   ├── server.rs               # HTTP server on 127.0.0.1:80
│       │   ├── ca_store.rs             # Our certificate in the PC's list of trusted roots
│       │   ├── tls.rs                  # TLS block page on :443 with per-domain certs
│       │   └── page.html               # Branded block page (embedded)
│       ├── heartbeat/
│       │   └── mod.rs                  # Signs of life to the watchdog, and the watch on it
│       └── logging/
│           └── mod.rs                  # SQLite activity logging
├── watchdog/
│   ├── Cargo.toml                      # Watchdog binary crate (minimal deps)
│   └── src/
│       ├── main.rs                     # Windows service entry + main loop
│       ├── lib.rs                      # Shared with the agent and setup
│       ├── service_monitor.rs          # Starts the other service, ends it when it hangs
│       ├── files.rs                    # Setup lock, safe file replacement
│       ├── hosts_guard.rs              # Hosts file guard
│       ├── file_integrity.rs           # Puts back a changed agent program
│       └── heartbeat.rs                # Signs of life, and when silence means a hang
├── release/                            # Release signature check, shared by agent and setup; signing tool
├── tray/
│   ├── Cargo.toml                      # System tray binary crate
│   └── src/
│       ├── main.rs                     # Tray icon and its menu
│       ├── window.rs                   # The two windows (WebView2)
│       ├── icon.rs                     # Draws the icon for each state
│       └── offline.html                # Shown when the filter does not answer
├── extension/
│   ├── manifest.json                   # Chrome/Edge MV3 manifest
│   ├── background.js                   # Badge, updated once a minute
│   ├── popup.html                      # Extension popup UI
│   ├── popup.js                        # Popup logic (status, unblock)
│   ├── build-crx.js                    # Makes the .crx, .xpi and updates.xml
│   └── *.test.js                       # Package and popup tests
├── dashboard/                              # Admin web UI
│   ├── login.html                      # Sign in, code from the email, password reset
│   ├── register.html                   # Sign-up for families and IT partners
│   ├── awaiting.html                   # Pending approval page
│   ├── index.html                      # Dashboard overview
│   ├── devices.html                    # List of PCs, and the page of one PC in tabs
│   ├── partners.html                   # Accounts: partner approval, families (admin only)
│   ├── logs.html                       # Filterable activity logs
│   ├── unblock-requests.html           # Unblock request review
│   ├── reports.html                    # Problem reports from the PCs
│   ├── mail.html                       # Mail to and from the support address (admin only)
│   ├── account.html                    # Name, organization and password, at /account
│   ├── home.html, home.js               # Public website, with home-*.png and its two fonts (license in home-fonts.txt)
│   ├── download.html, privacy.html, index-block.html # Public pages
│   ├── <page>.js                       # Each page's own script
│   ├── presets.js                      # Child, Teen, Adult and Work, and the form that shows them
│   ├── app.js                          # Shared JS (API client, session, button actions)
│   ├── events.js                       # Plain names for what a PC reports
│   └── style.css                       # Dark mode theme, responsive layout
├── wrangler.jsonc                          # Cloudflare config: Worker, dashboard files, D1 binding
├── workers/                                # Cloudflare Workers API (production)
│   ├── schema.sql                      # First D1 database schema
│   ├── migrations/                     # Later changes to it, applied in order
│   ├── test/                           # API tests against a local D1 database, dashboard tests
│   └── src/
│       ├── index.ts                    # Main router
│       ├── auth.ts                     # Sign-in, accounts, password hashes
│       ├── devices.ts                  # Device CRUD, sync, activity logs
│       ├── policy.ts                   # Turns dashboard settings into what a PC applies
│       ├── commands.ts                 # Remote console
│       ├── updates.ts                  # Ask many PCs to update
│       ├── reports.ts                  # Problem reports
│       ├── mail.ts                     # Support mail, read live from Resend
│       ├── partners.ts                 # IT partner approval, family accounts
│       ├── pin.ts                      # PIN, pause and resume
│       ├── uninstall.ts                # One-time uninstall codes, recovery codes
│       ├── codes.ts                    # How codes are kept in the database
│       ├── blocklists.ts               # Unblock requests
│       ├── audit.ts, email.ts, ratelimit.ts
│       ├── middleware.ts               # Sign-in and device checks, role guards
│       └── db.ts, types.ts
├── tests/vm/                               # Scripts for the Windows VM tests in PROOF.md
└── docs/
    ├── architecture.md                 # Full technical deep dive
    ├── per-person-rules.md             # Proposal, not built: rules per Windows account
    ├── releases.md                     # One record per release: commit, hashes, tests
    ├── roles-and-access.md             # Role hierarchy, approval flow, PIN system
    └── videos/                         # Three short films: user, IT partner, owner
```

## Quick Start

### Install

Download `ShalomKarrFilterSetup.exe` from the [latest release](https://github.com/Shalom-Karr/ContentFilter-v2/releases), open it and choose **Yes** when Windows asks to allow changes. On a standard account Windows asks for an administrator password. The installer:
- Prompts for an activation key (get one from the admin dashboard)
- Installs agent + watchdog to `C:\Program Files\ShalomKarr Filter\`
- Adds a first blocklist; the agent downloads the full lists right after
- Registers both Windows services (auto-start)
- Registers in Add/Remove Programs for clean uninstall
- Adds the status page and the uninstaller to the Start Menu
- Names WSL, Virtual Machine Platform, Windows Sandbox and Hyper-V if they are on, and asks before turning them off
- `/KEY=<key>` fills in the activation key

### Build from Source

**Prerequisites:** [Rust](https://rustup.rs/) (stable, MSVC toolchain), Windows 10/11

```bash
cargo build --release --workspace
```

Release binaries are in `target/release/`: `content-filter-agent.exe`, `content-filter-watchdog.exe`, `ShalomKarrFilterTray.exe` and `ShalomKarrFilterSetup.exe`. See [Making a release](docs/architecture.md#making-a-release).

### Backend (Cloudflare Workers)

The API and admin dashboard run on Cloudflare Workers + D1 at **filter.shalomkarr.com**.

```bash
cd workers
npm install
npx wrangler d1 create shalomkarr-filter                               # New installation only
npx wrangler d1 execute shalomkarr-filter --remote --file=schema.sql   # New installation only
npx wrangler d1 migrations apply shalomkarr-filter --remote            # Before every deploy
npx wrangler deploy                                                    # API and dashboard together
```

On a new installation, set a long random secret that protects the codes in the database, and keep it (see [Codes in the database](docs/architecture.md#codes-in-the-database)):

```bash
openssl rand -hex 32
npx wrangler secret put JWT_SECRET
```

Make the owner's account once. Set a long random secret, then use it:

```bash
npx wrangler secret put BOOTSTRAP_SECRET
curl https://<your server>/api/auth/register -H 'Content-Type: application/json' -H 'X-Filter-Dashboard: 1' \
  -d '{"name":"...","email":"...","password":"...","bootstrap_secret":"..."}'
npx wrangler secret delete BOOTSTRAP_SECRET
```

## Block Page

When a site is blocked, the user sees a branded page from the PC itself, showing:

- The blocked domain name
- The category it was blocked under
- A timestamp
- A **Request Unblock** button that sends the request to the admin dashboard

The page supports both light and dark mode and is embedded directly in the agent binary, so it works without internet. A public copy, without the buttons, is at [blockpage.shalomkarr.com](https://blockpage.shalomkarr.com).

## Deep Dive

See **[docs/architecture.md](docs/architecture.md)** for a full technical walkthrough of every component, protocol, and security layer.

## License

MIT
