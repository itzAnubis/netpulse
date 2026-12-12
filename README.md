# NetPulse IP

[![CI](https://github.com/itzAnubis/netpulse/actions/workflows/ci.yml/badge.svg)](https://github.com/itzAnubis/netpulse/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/)

**Offline-first LAN inventory and security console for Windows.**

NetPulse IP is a single-process dashboard (FastAPI + SQLite) with a Vue 3 front end that discovers
every device on your LAN, keeps a searchable inventory, measures latency, stores per-device admin
credentials encrypted with Windows DPAPI, and enforces access rules through Windows Firewall.
No cloud, no agents on the targets, no telemetry, no runtime downloads — it runs on an ordinary
office PC and keeps working with the internet unplugged.

![NetPulse IP dashboard](docs/screenshots/01-overview.png)

## Why

Most "network scanners" are either cloud dashboards that ship your inventory to someone else's
server, or one-off scripts that forget everything after a reboot. NetPulse was built for a Windows
lab/office LAN where the machine that runs it has no business talking to the internet:

- **One process, one file.** `uvicorn` plus `devices_cache.db`. Copy the folder, run it, done.
- **Windows-native.** DPAPI for secrets, Windows Firewall for enforcement, WinRM/WMI for remote
  actions, `GetIpAddrTable` for real netmasks — no external services or Python bindings required.
- **Offline by design.** The IEEE OUI vendor table ships in `data/` (gzipped CSV), discovery is
  passive mDNS/SSDP/rDNS/SNMP, and nothing is fetched at runtime.
- **Safe defaults.** Quarantine ships in dry-run, background scanning is off until enabled, and a
  fresh install scans only the network it is attached to.

## Features

**Inventory & discovery**
- Concurrent ICMP sweep + ARP table correlation, NetBIOS (`nbtstat`) and reverse-DNS name resolution
- Passive identity discovery over mDNS, SSDP and SNMP, merged into presentation names and device types
- Multi-subnet scanning with per-subnet free-address tracking, IP-conflict detection, scan diff history
- Offline IEEE OUI vendor lookup, tags, owner/asset metadata, notes
- Full-text search (`Ctrl+K`), sortable tables, bulk confirm/tag/delete, CSV import

**Monitoring & alerting**
- Latency samples (min/median/max/jitter/hops) with a **proximity radar** that groups devices by RTT
- Server-Sent Events stream for live UI updates; opt-in background scheduler with heartbeat tracking
- Event log and deduplicated alerts with acknowledge/snooze, per-category severity

**Security**
- Local-only accounts: PBKDF2-HMAC-SHA256 (260k iterations), HttpOnly `SameSite=Strict` session
  cookies, `admin`/`viewer` roles, per-IP throttling and per-account lockout
- Per-device and per-group remote credentials encrypted at rest with **Windows DPAPI**
  (current-user scope); secrets never leave the API except through an admin-only reveal endpoint
- Every mutating action requires an admin session; audit trail in the `events` table

**Access control** — Windows Firewall rules managed from the dashboard
- Block inbound traffic per IP/port, with **drift classification** (applied / missing / orphaned / disabled)
  and one-click reconcile
- Rogue-device quarantine with a hard-coded host/gateway allowlist and **dry-run enabled by default**

**Lab orchestration**
- PC groups with shared or per-PC credentials, bulk Wake-on-LAN (magic packets sent to every real
  broadcast address of the host, not a hardcoded /24)
- Remote browser launch (Chrome / Edge / IE) over WinRM with WMI fallback, asynchronous
  Wake & Launch with boot-delay and wake-timeout per group
- Generates ready-to-run `.bat` setup scripts: target hardening, WinRM/PSRemoting, wake-on-LAN NIC
  flags, and a dedicated management user

**Reporting & maintenance**
- Word / Excel / CSV export (CSV cells are formula-injection sanitized; passwords redacted unless an
  admin explicitly exports them), CSV import, `VACUUM INTO` backups, restore, event/device pruning

## Screenshots

| | |
|---|---|
| ![Latency proximity radar](docs/screenshots/03-latency-map.png) | ![PC groups and remote launch](docs/screenshots/02-pc-groups.png) |
| Latency proximity radar with per-device metrics and nearest-neighbor clustering | PC groups with Wake-on-LAN, remote browser launch and shared credentials |
| ![Port audit](docs/screenshots/04-port-scanner.png) | ![Alerts center](docs/screenshots/05-alerts.png) |
| TCP port audit against discovered hosts, plus live local listeners | Alert center with acknowledge/snooze |
| ![Device credentials drawer](docs/screenshots/06-device-detail.png) | ![Arabic RTL interface](docs/screenshots/07-overview-ar.png) |
| Per-device credentials (DPAPI-encrypted at rest) | Bilingual UI — Arabic (RTL) is the default locale |

## Quick start

Requirements: **Windows 10/11**, **Python 3.11+** (tested on 3.14) and **Node 20+** (Node is only
needed to build the UI once; the built assets are served by the backend).

```powershell
git clone https://github.com/itzAnubis/netpulse.git
cd netpulse
python -m pip install -r requirements.txt

# build the front end once
npm --prefix frontend install
npm --prefix frontend run build

# start the dashboard + API
python -m uvicorn api:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000` and create the first admin account (password ≥ 10 characters).
Set your subnets in **Settings**, then hit **Quick Scan / Rescan**.

Notes:

- The dashboard is read-only until you start it **as Administrator** — that is what allows it to
  write Windows Firewall rules. Scanning, inventory and reporting work without elevation.
- `scripts/start_netpulse.bat` runs the backend plus the Vite dev server; `scripts/run_server.vbs`
  and `scripts/run_server_admin.vbs` start the backend silently (elevated in the second case).

### Try it without touching your real inventory

```powershell
python scripts/seed_demo_data.py demo.db
set NETPULSE_DB=demo.db
python -m uvicorn api:app --host 127.0.0.1 --port 8010
```

The seed script creates a fake 28-device lab (fictional MACs on real vendor OUIs, latency samples,
alerts, groups) in a throwaway database. Delete `demo.db` when you are done.

## Configuration

Runtime state lives in `devices_cache.db` (SQLite, WAL). Settings are stored in the `settings` table
and edited from **Settings** in the UI:

| Key | Default | Meaning |
|---|---|---|
| `default_cidrs` | *(empty)* | Comma-separated scan targets. Empty = autodetect this host's LAN(s) |
| `auto_scan_minutes` | `0` | Background inventory scan interval; `0` disables |
| `auto_latency_minutes` | `0` | Background latency sweep interval |
| `quarantine_dry_run` | `on` | When `on`, quarantine only flags and alerts — never blocks |
| `quarantine_vendor_allowlist` | *(empty)* | Vendors that are never quarantined |
| `wol_port` / `wol_ports` | `9` / *(empty)* | Wake-on-LAN target ports |
| `ui_language` | `ar` | Default UI locale (`ar` RTL or `en` LTR) |

Environment variables: `NETPULSE_DB` (SQLite path, useful for demos and portable installs) and
`NETPULSE_PYTHON` (interpreter used by the portable launchers).

## Architecture

```mermaid
flowchart LR
    subgraph Browser
        UI[Vue 3 SPA<br/>RTL + LTR]
    end
    subgraph "Python process (uvicorn + FastAPI)"
        API[REST API + SSE]
        SCAN[scanner<br/>ping / ARP / nbtstat / rDNS]
        DISC[discovery<br/>mDNS / SSDP / SNMP]
        MON[monitor<br/>scheduler + heartbeat]
        FW[access control<br/>quarantine]
        REM[remote actions<br/>WinRM / WMI / WoL]
        AUTH[auth + sessions]
    end
    DB[(SQLite<br/>devices_cache.db)]
    DPAPI[[Windows DPAPI]]
    NET((LAN))
    PS[[PowerShell]]

    UI <--> API
    API --> SCAN
    API --> DISC
    API --> MON
    API --> FW
    API --> REM
    API --> AUTH
    SCAN --> NET
    DISC --> NET
    MON --> SCAN
    FW --> PS
    REM --> PS
    AUTH --> DB
    API --> DB
    AUTH --> DPAPI
    REM --> DPAPI
```

| Path | Contents |
|---|---|
| `backend/` | FastAPI app, SQLite layer, DPAPI crypto, scanner, discovery, monitor, alerts, firewall, remote orchestration, exporters |
| `frontend/` | Vue 3 + Vite + Tailwind CSS UI (Arabic RTL default, English LTR) |
| `scripts/` | Portable launchers, setup-script helpers, demo data seeder |
| `data/` | Bundled IEEE OUI database (offline) |
| `tests/` | Pytest suite for backend modules and API |

## Testing

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

129 tests cover the SQLite layer, scanner diffing, baseline drift, proximity clustering, DPAPI
round-tripping, auth/lockout, firewall command construction, WoL packet building and the HTTP API
(including the 401/403 authorization matrix). CI runs the suite on `windows-latest`.

## Security model

- **Trust boundary:** a trusted LAN. This is an operations console, not a hardened internet-facing
  service — do not publish it beyond your network. For TLS on the LAN, start uvicorn with
  `--ssl-keyfile/--ssl-certfile`; session cookies switch to `Secure` automatically when the request
  arrives over HTTPS.
- **Secrets at rest:** remote credentials are encrypted with DPAPI in the current user's scope. A
  database backup restored under a different Windows account cannot decrypt them (re-enter them).
- **Secrets in motion:** credentials are passed to PowerShell via environment variables and
  `-EncodedCommand`, never interpolated into command strings; firewall rules are built only from
  `ipaddress`-validated IPs and integer ports.
- **Least privilege:** `admin` can mutate; `viewer` is read-only. The first admin is created on first run.
- **Safe by default:** quarantine dry-run, background scans off, gateway/local-host allowlist.

## Limitations / roadmap

- Windows-only by design (DPAPI, WinRM, `Get-NetTCPConnection`, firewall). No Linux/macOS backend.
- IPv4 only; no IPv6 inventory.
- `pandas` is used as the query layer — a planned cleanup removes it from the runtime dependencies.
- HTTPS is supported through uvicorn flags; built-in certificate management and an MSI installer are
  not there yet.

## License

MIT — see [LICENSE](LICENSE).

Use it only on networks you own or are authorized to administer. Scanning, blocking and remote
commands are real actions with real consequences.
