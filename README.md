# ShalomKarr Filter

![Rust](https://img.shields.io/badge/Agent-Rust-orange?logo=rust)
![Go](https://img.shields.io/badge/Backend-Go-00ADD8?logo=go)
![Windows](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows)
![License](https://img.shields.io/badge/License-MIT-green)

Multi-layer Windows content filter with DNS blocking, WFP network filtering, process monitoring, and a tamper-resistant watchdog.

---

## Features

- **DNS Filtering** — Local resolver on 127.0.0.1:53 with category-based blocklists (adult, gambling, malware, social media, gaming, custom)
- **WFP Network Blocking** — Blocks VPN, Tor, DoH, DoT, SOCKS, and proxy traffic at the Windows Filtering Platform level
- **Process Monitoring** — Detects and kills bypass tools (VPN clients, Tor, proxy apps, DNS tools) by name, path, or SHA-256 hash
- **Registry & Hosts Guard** — Reverts unauthorized changes to DNS settings, proxy config, and the hosts file within seconds
- **Block Page** — Branded block page at `filter.shalomkarr.com` with domain, category, and unblock request button
- **Tamper-Resistant Watchdog** — Separate binary that monitors the agent; mutual heartbeat restarts either if killed
- **Encrypted Config** — AES-256-GCM encryption with hardware-fingerprint-derived key
- **Remote Management** — Go backend API with admin dashboard, device registration, blocklist sync, and activity logging
- **Uninstall Protection** — Challenge/response codes; PIN allows temporary pause but cannot uninstall
- **Activity Logging** — SQLite logs of all DNS queries, blocked apps, and bypass attempts; 30-day retention with backend upload

## Architecture

```
                           Internet
                              |
              +---------------+---------------+
              |                               |
        Upstream DNS                    Allowed Traffic
       (1.1.1.3 / 1.0.0.3)                   |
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
  | (heartbeat/      |  mutual  | (orchestrates all |
  |  integrity check)|  watch   |  subsystems)      |
  +------------------+          +---------+---------+
                                          |
                                          v
                                +---------+---------+
                                |   Backend API     |
                                |   (Go + Postgres) |
                                |   Config sync     |
                                |   Log upload      |
                                |   Admin dashboard |
                                +-------------------+
```

## Tech Stack

| Component | Language | Purpose |
|-----------|----------|---------|
| **content-filter-agent** | Rust (tokio) | DNS resolver, WFP manager, process monitor, registry guard, block page, logging |
| **content-filter-watchdog** | Rust (std) | Service monitor, file integrity, heartbeat, registry guard |
| **backend** | Go (chi + pgx) | REST API, device management, blocklist sync, uninstall challenge/response |
| **block page** | HTML/CSS/JS | Embedded in agent binary; served on 127.0.0.1:80 |
| **blocklists** | Plain text | One domain per line; category-based files |

## Project Structure

```
ContentFilter-v2/
├── Cargo.toml                          # Workspace root
├── README.md
├── blocklists/
│   ├── adult.txt                       # Sample adult content blocklist
│   ├── gambling.txt                    # Sample gambling blocklist
│   └── malware.txt                     # Sample malware blocklist
├── agent/
│   ├── Cargo.toml                      # Agent binary crate
│   └── src/
│       ├── main.rs                     # Windows service entry point
│       ├── lib.rs                      # Module declarations
│       ├── config/
│       │   └── mod.rs                  # FilterConfig, encryption, hardware fingerprint
│       ├── dns/
│       │   ├── mod.rs                  # DNS subsystem entry point
│       │   ├── server.rs               # UDP/TCP DNS listener + forwarder
│       │   ├── blocklist.rs            # Category-based blocklist manager
│       │   └── matcher.rs              # Domain tree walking matcher
│       ├── wfp/
│       │   ├── mod.rs                  # WFP subsystem entry point
│       │   ├── engine.rs               # Safe WFP API wrapper (windows crate)
│       │   ├── rules.rs                # Default blocking rules
│       │   └── manager.rs              # Rule lifecycle + auto-repair
│       ├── process/
│       │   ├── mod.rs                  # Process monitor entry point
│       │   ├── monitor.rs              # Process polling + kill logic
│       │   └── hasher.rs               # SHA-256 file hashing with cache
│       ├── registry/
│       │   ├── mod.rs                  # Registry guard entry point
│       │   └── guard.rs                # DNS/proxy/hosts file protection
│       ├── blockpage/
│       │   ├── mod.rs                  # Block page server entry point
│       │   ├── server.rs               # HTTP server on 127.0.0.1:80
│       │   └── page.html               # Branded block page (embedded)
│       ├── heartbeat/
│       │   └── mod.rs                  # Named-event heartbeat with watchdog
│       └── logging/
│           └── mod.rs                  # SQLite activity logging
├── watchdog/
│   ├── Cargo.toml                      # Watchdog binary crate (minimal deps)
│   └── src/
│       ├── main.rs                     # Windows service entry + main loop
│       ├── service_monitor.rs          # SCM queries, agent restart
│       ├── registry_guard.rs           # DNS/proxy/hosts file guard
│       ├── file_integrity.rs           # SHA-256 binary verification
│       └── heartbeat.rs               # Named-event heartbeat with agent
├── backend/
│   ├── go.mod
│   ├── Dockerfile
│   ├── cmd/server/
│   │   └── main.go                     # API server entry point
│   └── internal/
│       ├── api/
│       │   ├── auth.go                 # JWT admin auth + HMAC device auth
│       │   ├── devices.go              # Device registration + settings
│       │   ├── blocklists.go           # Blocklist CRUD
│       │   ├── uninstall.go            # Challenge/response codes
│       │   └── schema.sql              # PostgreSQL DDL
│       ├── middleware/
│       │   └── middleware.go           # Logging, rate limiting, auth
│       └── models/
│           └── models.go               # Data structs
└── docs/
    └── architecture.md                 # Full technical deep dive
```

## Quick Start

### Prerequisites

- [Rust](https://rustup.rs/) (stable, MSVC toolchain)
- [Go 1.23+](https://go.dev/dl/)
- PostgreSQL (for the backend)
- Windows 10/11 (the agent and watchdog are Windows-only)

### Build

```bash
# Build the agent and watchdog
cargo build --release

# Build the backend
cd backend
go mod tidy
go build -o server.exe ./cmd/server
```

The release binaries will be at:
- `target/release/content-filter-agent.exe`
- `target/release/content-filter-watchdog.exe`
- `backend/server.exe`

### Install as Windows Services

Run as Administrator:

```powershell
# Install agent service
sc.exe create ContentFilterAgent binPath= "C:\Program Files\ContentFilter\content-filter-agent.exe" start= auto obj= LocalSystem
sc.exe description ContentFilterAgent "ShalomKarr Content Filter Agent"

# Install watchdog service
sc.exe create ContentFilterWatchdog binPath= "C:\Program Files\ContentFilter\content-filter-watchdog.exe" start= auto obj= LocalSystem
sc.exe description ContentFilterWatchdog "ShalomKarr Content Filter Watchdog"

# Start both
sc.exe start ContentFilterAgent
sc.exe start ContentFilterWatchdog
```

### Configure

1. Place blocklist files in `C:\ProgramData\ContentFilter\blocklists\`
2. The agent generates an encrypted config at `C:\ProgramData\ContentFilter\config.enc` on first run
3. Connect to the backend API to manage settings remotely

### Backend Deployment

```bash
# Set environment variables
export DATABASE_URL="postgres://user:pass@localhost:5432/contentfilter"
export JWT_SECRET="your-secret-key"
export SERVER_SECRET="your-server-secret"
export PORT="8080"

# Run the schema
psql $DATABASE_URL < backend/internal/api/schema.sql

# Start the server
./server

# Or use Docker
cd backend
docker build -t contentfilter-backend .
docker run -p 8080:8080 -e DATABASE_URL=... -e JWT_SECRET=... contentfilter-backend
```

## Block Page

When a site is blocked, the user sees a branded page at **filter.shalomkarr.com** showing:

- The blocked domain name
- The category it was blocked under
- A timestamp
- A **Request Unblock** button that sends the request to the admin dashboard

The page supports both light and dark mode and is embedded directly in the agent binary.

## Deep Dive

See **[docs/architecture.md](docs/architecture.md)** for a full technical walkthrough of every component, protocol, and security layer.

## License

MIT
