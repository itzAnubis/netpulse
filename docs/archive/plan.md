# NetPulse (D:\projects\network) — Feature & Hardening Plan

> Status snapshot taken on 2026-11-15 against the current repo state
> (FastAPI + Vue rewrite, commit `006d234`). `python -m pytest -q` → 98 passing,
> but every test targets `db` / `scanner` / `proximity` / `access_control`;
> **none** cover `api.py`.

---

## 1. Honest state of the repo

The Streamlit UI was fully replaced by FastAPI + Vue (commit `eb10508`), but the
migration dropped more than the UI. These are not "new features" — they are gaps
that make the app read as a demo.

| Gap | Evidence | Impact |
|---|---|---|
| **Zero authentication** | `api.py` registers no auth dependency; `CORS allow_origins=["*"]` with `allow_credentials=True` | Anyone on the LAN can list devices, read notes, **overwrite stored RDP passwords**, trigger scans / port audits, send WOL, change settings, and read the DB path. `config.py` still carries `AUTH_*` constants but `auth.py` is gone. |
| **Firewall blocking is orphaned** | `access_control.py` (155 lines, 2 test files) and 8 `access_policies` DB functions are imported by nobody; no `/api/policies` route, no Vue view | The app's most "real" capability (block a client) is dead code. |
| **Reports / exports orphaned** | `exporter.py` unused; no `/api/export/*`; no routes for `restore_database`, `prune_events`, `prune_offline_devices`, `delete_devices`, `append_device_tags`, `import_devices_from_df` | Word/Excel/CSV, backup restore, bulk tag, CSV import — all gone from the UI. |
| **`notify_new_devices` does nothing** | Setting is read/written in `/api/settings` only; no consumer anywhere in the codebase | A toggle that lies to the operator. |
| **Docs describe a deleted app** | `README.md` + `AGENTS.md` still document Streamlit, `i18n.py`, `auth.py`, `app.py` | Onboarding a second dev starts on wrong assumptions. |
| **No tests for the actual app** | 98 tests, all on `db`/`scanner`/`proximity`/`access_control`; zero on `api.py` | The rewrite has no safety net. |

**Ordering rule:** make the app honest and safe *first*, then add features that
produce real signal. Every new feature otherwise sits on an unauthenticated API.

---

## 2. Current capabilities (for reference)

Backend modules:
`api.py` (647 lines, all routes), `db.py` (1229 lines), `scanner.py` (ping/ARP/
nbtstat/ports/WOL), `sessions.py` (PowerShell `Get-NetTCPConnection`),
`proximity.py` (latency profiles, clustering, topology), `access_control.py`
(Windows Firewall, unused), `exporter.py` (docx/xlsx, unused), `oui.py` (offline
vendor lookup), `config.py`, `utils.py`.

Frontend: Vue 3 + vite in `frontend/` — views `IpDevices`, `LatencyMap`,
`PortScanner`, `SubnetHealth`, `Settings`, `UserManual`; RTL Arabic/English via
`useI18n.js`; built assets in `frontend/dist` are served by `api.py` when present.

Existing DB tables:
`devices`, `device_ips`, `free_ips`, `oui_cache`, `oui_meta`, `users`,
`login_attempts`, `service_clients`, `access_policies`, `events`, `settings`,
`device_status_history`, `latency_samples`.

---

## 3. Tier 0 — Make it real before adding anything (≈2–3 days)

### 0.1 Auth, properly (`auth.py` restored, ~200 lines)

- PBKDF2-HMAC-SHA256 in the existing `users` table; `admin` / `viewer` roles;
  lockout after 5 failures using `login_attempts` + `config.AUTH_*` constants.
- `POST /api/auth/login` → HttpOnly `SameSite=Strict` session cookie (random
  token in a `sessions` table, 12h max / 30min idle).
- Two FastAPI dependencies: `require_user` and `require_admin`. Apply
  `require_admin` to every mutating route (`scan`, `credentials`, `settings`,
  `wol`, `backup`, `restore`, `prune`, `delete`, policies).
- Constant-time token comparison, per-IP throttling on login, and
  `GET /api/auth/me`, `POST /api/auth/logout`.
- Frontend: login view + router guard + `401` interceptor in
  `frontend/src/api/client.js` that bounces to login. Viewer role hides
  edit/tag/credential/scan controls rather than greying them out.
- Keep `devices_cache.db` credentials readable only through admin endpoints;
  `/api/devices` must continue to strip `remote_password`.

### 0.2 Encrypt credentials at rest (~80 lines, no new dependencies)

- `db.py` stores `remote_password` in plaintext today. Wrap with Windows DPAPI
  (`ctypes` → `CryptProtectData` / `CryptUnprotectData`) keyed to the service
  account, with a version prefix (`dpapi:v1:<base64>`).
- Transparent migration on `init_db()` over existing rows.
- Admin-only reveal stays, but a stolen `devices_cache.db` no longer leaks every
  RDP password.

### 0.3 Restore the missing surfaces

- **Access control:** `/api/policies` CRUD, `/api/policies/reconcile`,
  `/api/firewall/rules` (drift), wiring the existing `access_control`
  functions, plus an **Access Control** Vue view with drift state.
- **Reports:** `/api/export/devices.{docx,xlsx,csv}` with admin-gated
  `include_credentials`; `/api/import/devices`;
  `/api/database/restore`; `/api/maintenance/prune` (events, offline devices,
  latency samples).
- **Fix the lying toggle:** on scan, if `diff["new_devices"]` and
  `notify_new_devices == "on"`, emit a toast + `winsound` beep + a persistent
  "Unconfirmed devices" banner.

### 0.4 Housekeeping

- Rewrite `README.md` and `AGENTS.md` for the FastAPI + Vue architecture.
- Add `tests/test_api.py` using `fastapi.testclient` with `monkeypatch`ed
  `db.DB_FILE` and scanner stubs:
  - unauthenticated request → 401
  - viewer blocked on writes → 403
  - credential responses never contain `remote_password`
  - scan diff is logged as events
- Keep `run_server.vbs` (already points at `uvicorn api:app --port 8000`);
  optionally add `run_server_admin.vbs` parity note.

---

## 4. Tier 1 — Make it alive (background truth, ≈3–5 days)

### 1.1 A single scheduler thread (`monitor.py`)

- `threading.Thread` started in `@app.on_event("startup")`.
- Intervals from settings: inventory scan (default 15 min), latency sweep
  (5 min), ARP-conflict check (1 min), listener/client sample (30 s).
- Shares a lock with the manual routes so a UI scan and a scheduled scan cannot
  interleave writes.
- Writes a `monitor_heartbeat` row; `/api/health/live` exposes last-run
  timestamps + duration. Header shows "Scanned 2 min ago · next in 13 min" with
  a stale badge if the monitor dies.
- Strictly opt-in (`auto_scan_minutes = 0` disables) and it must never fire
  port scans or firewall calls.

### 1.2 Event-driven alerting (`alerts.py`)

- Rules over the existing `events` table + `detect_ip_conflicts()`: new MAC,
  MAC on a new subnet, IP conflict, device offline > N min, unknown vendor,
  `3389` newly open.
- Severity + dedupe window + acknowledge, stored in an `alerts` table;
  `/api/alerts` + bell icon with unread count.
- Desktop toast via `winsound` / Windows toast only — no SMTP, no outbound
  webhooks (project is offline by design).
- Acknowledge / snooze per device so a flapping printer does not spam forever.

### 1.3 Service baseline & drift (`scanner.py` + `db.py`)

- Persist every port audit as a snapshot; derive a per-device baseline (ports
  open in ≥80% of audits).
- Flag `newly_open` / `now_closed`.
- Hard alert on Telnet/23, FTP/21, SMB/445 exposed on a non-server, or RDP
  appearing on a workstation. This turns the Port Scanner from a momentary tool
  into a monitored control.

### 1.4 Uptime & churn analytics (`/api/analytics`)

- Fleet heartbeat timeline from `device_status_history` (already recorded, but
  currently only shown per-device).
- New-vs-returning device chart, IP churn per MAC, "flapping" detector
  (≥3 offline transitions/day), subnet growth, mean time to first confirmation.
- Pure SQL + one Vue chart component; no new dependencies.

---

## 5. Tier 2 — Make it genuinely useful (the differentiators, ≈1–2 weeks)

### 2.1 Passive discovery beyond ARP (biggest realism jump)

Today "topology" is inferred from ping latency. `discovery.py`, all stdlib:

- **mDNS** listener on `224.0.0.251:5353` → real hostnames,
  `_ipp._tcp` / `_airplay` / `_googlecast` types, and what the device actually
  is (printer vs TV vs NAS).
- **SSDP / UPnP** M-SEARCH → `SERVER` / `ST` headers, model names.
- **Reverse DNS** per IP and **NetBIOS** name (partially present in
  `scanner.py`).

Feed a `device_identity` table: `presentation_name`, `device_type`,
`services[]`, `source`. Vendor lookup stops being the only signal and
"Generic Device" shrinks dramatically.

Optional SNMP v2c `sysName` / `sysDescr` when the admin supplies a community
string — read-only, opt-in, no dependency.

### 2.2 Rogue-device quarantine (the killer feature)

Policy engine over `confirmed`, vendor allowlist, and `tags`:

- New unconfirmed MAC → auto-apply a `block-all` firewall policy scoped to that
  IP, tag `quarantined`, raise a critical alert.
- Operator **Approve** → remove rule, `confirm_device()`, tag `trusted`;
  **Keep blocked** → persists.
- **Dry-run mode defaults on** so a first run cannot lock out a legitimate
  device, plus a hard allowlist for the dashboard host and the gateway.
- This turns the app from a viewer into something an admin leaves running.

### 2.3 Asset lifecycle beyond "MAC + vendor"

- Fields/UI: owner, location/room, asset tag, warranty/expiry date, criticality.
- Offline/loan tracking, credential-rotation reminder
  (`password_changed_at`), print-friendly device label sheet (QR to the detail
  URL / `.rdp`).
- Retention: surface `prune_offline_devices` with a preview count before
  deletion.

### 2.4 Operator UX

- `Ctrl/Cmd+K` global search across name/IP/MAC/vendor/tag with jump-to-device.
- Device detail drawer replacing the modal, tabs fed by the existing
  `/api/devices/{mac}` payload (status strip, events, latency, ports,
  credentials).
- SSE (`/api/stream/events`) or 5s polling so the dashboard is live instead of
  refresh-driven; virtualized device table for >1k rows.
- Dark/light + density toggle; inline edit path instead of only a form.

### 2.5 Ops hardening

- SQLite `timeout=10`, `PRAGMA busy_timeout`, one connection per request via
  dependency, WAL checkpoint on shutdown.
- Structured JSON logs; `/api/health/ready` checking DB writability.
- Install as a Windows service (`nssm` / `sc create`) instead of a `.vbs`, with
  a config file for host/port/TLS.
- Optional local HTTPS (self-signed cert + uvicorn `--ssl-*`) — passwords
  currently cross the LAN in cleartext over HTTP.

---

## 6. Suggested order (momentum)

| # | Work | Effort | Why now |
|---|---|---|---|
| 1 | Tier 0.1 + 0.2 — auth + DPAPI | ~2 days | Removes the "this is a toy" objection; everything else depends on it |
| 2 | Tier 0.3 — policies + exports + working notify | ~1 day | Restores lost function; mostly wiring existing modules |
| 3 | Tier 1.1 + 1.2 — scheduler + alerts | ~2 days | Makes the dashboard feel alive |
| 4 | Tier 2.1 — mDNS/SSDP identity | ~2 days | Best "it knows what my devices are" demo |
| 5 | Tier 2.2 — quarantine | ~2 days | The differentiator; only after auth and dry-run exist |

### Quick wins to do regardless of the roadmap

1. Make `notify_new_devices` actually fire.
2. Add API tests (`tests/test_api.py`) and a `fastapi.testclient` fixture.
3. Rewrite `README.md` / `AGENTS.md` so they stop describing a deleted app.
4. Add `/api/health/ready` and a heartbeat so failures are visible.

---

## 7. Explicit non-goals (keep the offline contract)

- No OIDC, Google login, cloud APIs, telemetry, or runtime downloads.
- No outbound email/webhook alerting; local toasts only.
- No external fonts/JS/CDN assets in the frontend.
- OUI data stays `data/oui.csv.gz` → `oui_cache`; `oui.py` stays network-free.
- Passwords remain admin-only; exports redact by default.
