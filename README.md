# Network Inventory & Remote Access

Offline Windows Streamlit dashboard for LAN inventory, credentials, local
service monitoring, and Windows Firewall based client blocking.

## Features

- Concurrent ping/ARP discovery across multiple subnets.
- Device inventory with vendor lookup, credentials, notes, tags, and IP history.
- **Device Inspector**: per-device IP history, audit events, and one-click
  Ping / Wake-on-LAN / port audit; copy or generate strong passwords.
- **Bulk actions**: wake, ping, and tag multiple devices at once.
- **Overview dashboard**: KPI cards, per-subnet utilization, vendor makeup,
  needs-attention checks, recent discoveries/clients/events, a "changes at last
  scan" panel (new/online/offline/IP-change/renamed), and an admin
  firewall/account panel.
- Free-IP tracking and IP-conflict detection, plus a per-subnet **IP map**
  heatmap (device / free / gateway / untracked cells).
- **Device Inspector**: per-device IP history, status strip over recent scans
  (uptime %), audit events, one-click Ping / Wake-on-LAN / port audit, and
  password reveal/generate.
- **Bulk actions**: wake, ping, and tag multiple filtered devices at once.
- **Local Services & Clients**: see which TCP ports this PC listens on and
  which LAN devices are connected to them, including MAC/vendor/process.
- **Access Control**: block a connected client from a local port (or all local
  ports) with Windows Firewall, re-enable it later, see desired-vs-actual
  **drift state** per policy, fix drift with one click, optionally
  auto-reconcile on elevated session start, and one-click block templates for
  unconfirmed devices.
- **Latency Proximity Map**: measures RTT/jitter/hop profiles per device from
  this PC, groups devices with similar profiles (usually = same switch or
  access point), and draws a **node-link graph**: devices → switch/AP hubs →
  subnet router, with dashed closest-latency (k-NN) links between devices.
  Real APs/switches are detected automatically from the vendor string
  (Ubiquiti, Cisco, Aruba, …), hostname, or an `ap`/`router`/`switch` tag —
  every one of them becomes its own hub node, and devices attach to the
  nearest one by latency distance. Switches that never answer a ping are
  still drawn (marked `*`) and listed in a "known switches / access points"
  table, so nothing is hidden.
  Grouping is average-linkage agglomerative clustering: "Auto" splits at the
  largest latency gap, "Fixed number of groups" forces an exact count.
  Layout is a radial sunburst (readable, never stacks nodes) with an optional
  force-directed view. Pan/zoom interactive; group tables and per-device
  k-nearest neighbours below.
- Word/Excel/CSV reports; passwords are redacted unless explicitly included.
  CSV device import (same format as the export) with MAC validation.
- One-click **database backup/restore** (VACUUM INTO copies under `backups/`)
  and audit event log filtering/pruning.
- Fully offline: no OIDC, no cloud APIs, no runtime downloads.
- Local username/password login with admin and viewer roles.

## Requirements

- Windows (the scanner uses `ping`, `arp`, `nbtstat`, PowerShell, and Windows Firewall).
- Python 3.13+ with the packages in `requirements.txt`.

```powershell
python -m pip install -r requirements.txt
```

For an air-gapped machine, download the wheels on a connected machine and copy
them over:

```powershell
pip download -r requirements.txt -d vendor/wheels
pip install --no-index --find-links vendor/wheels -r requirements.txt
```

## Run

```powershell
python -m streamlit run app.py
```

The app reads `.streamlit/config.toml` and listens on `0.0.0.0:8501`, so other
devices on the LAN can open it. `run_server.vbs` launches the same command
hidden, but hardcodes this repo path and Python location.

### Interface language

The dashboard opens in **Arabic** (right-to-left) and can be switched to
English with the 🌐 button in the sidebar, or on the login / first-run screen.
The choice is remembered in the local `settings` table (`ui_language`) and the
switch works entirely offline. Report files and the audit log stay in English.

### First run

Open the dashboard and create the local administrator account. There is no
default password. Additional users are managed in
**Reports & Maintenance → Local Users**.

- `admin`: scans, credential edits, firewall policies, user management.
- `viewer`: read-only inventory; passwords are hidden and redacted from exports.

### Access control

Blocking uses Windows Firewall and requires the dashboard process to run as
Administrator. Use `run_server_admin.vbs` (UAC prompt) or start it from an
elevated terminal:

```powershell
# Start an elevated terminal, then:
python -m streamlit run app.py
```

Without elevation the Access Control tab is read-only and shows a warning.
Policies are stored in SQLite and can be re-applied after a restart.

Limitations:

- Rules only affect traffic to/from this PC.
- Rules target the remote IP, not the MAC. **Reconcile all enabled policies**
  refreshes the stored IP from device inventory for policies with a MAC, but a
  DHCP reservation is still the more reliable option.
- Existing TCP connections may continue until the app or connection closes.

## Offline behavior

- `oui.py` has no network code; vendor data comes from `data/oui.csv.gz` and
  the local `oui_cache` table.
- `.streamlit/config.toml` disables Streamlit usage statistics.
- No external fonts, images, or JavaScript assets are used.
- The only network traffic is the LAN scanning/tools you explicitly run.

## Tests

```powershell
python -m pytest -q
```

`tests/test_app_e2e.py` drives the full app with Streamlit's `AppTest`
(first-run setup, login/lockout, dashboard as admin and viewer, scan gating)
against an isolated temporary database. No network, PowerShell, or firewall
calls are made by the tests.

## Notes

- `devices_cache.db` is gitignored and contains the live inventory plus remote
  credentials in plaintext. Do not commit or delete it.
- The dashboard is served over HTTP. On an untrusted LAN, use an SSH tunnel or
  put it behind a local HTTPS reverse proxy.
- Only scan networks you are authorized to scan.
