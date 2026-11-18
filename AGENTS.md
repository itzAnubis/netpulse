# AGENTS.md

## What this is
Windows-only **FastAPI + Vue 3** dashboard for LAN inventory, DPAPI-encrypted credentials, local service monitoring, passive mDNS/SSDP discovery, alerting, and Windows Firewall access control / quarantine.
- `api.py` = FastAPI app, auth/user/device/policy/export/alerts/analytics/discovery/SSE routes, lifespan startup/shutdown.
- `auth.py` = Offline PBKDF2-HMAC-SHA256 auth, `sessions` table, HttpOnly `SameSite=Strict` cookie, `require_user` / `require_admin`.
- `crypto.py` = Windows DPAPI (`dpapi:v1:...`) encryption for `devices.remote_password` at rest.
- `db.py` = SQLite layer (`devices_cache.db`, WAL + `busy_timeout=10000`, inline migrations in `init_db()`).
- `scanner.py` = Ping/ARP/nbtstat/port audit/WOL; `sessions.py` = PowerShell `Get-NetTCPConnection`.
- `proximity.py` = Latency sweep + distance matrix + clustering + topology graph.
- `discovery.py` = Stdlib-only mDNS, SSDP/UPnP, rDNS, optional SNMP v2c `sysName`.
- `monitor.py` = Single background scheduler thread (`scan_lock` shared with `/api/scan`, `monitor_heartbeat`).
- `alerts.py` = Deduplicated alerting with ack/snooze; `quarantine.py` = Opt-in rogue-device quarantine (dry-run default on).
- `access_control.py` = Windows Firewall `NetInv` rules + `classify_policy_drift()`; `exporter.py` = Word/Excel reports.
- `oui.py` = Offline MAC vendor lookup (`data/oui.csv.gz` → `oui_cache`); `config.py` / `utils.py`.
- `frontend/` = Vue 3 + Vite + Tailwind CSS (`frontend/dist/` served by `api.py`).

## Run / verify
- Backend + built UI: `python -m uvicorn api:app --host 0.0.0.0 --port 8000`
- Frontend build: `npm --prefix frontend run build`
- Tests: `python -m pytest -q` (includes `tests/test_api.py` via `fastapi.testclient`).

## Offline & Security Contract
- No OIDC, cloud APIs, telemetry, or runtime downloads.
- `remote_password` is encrypted with DPAPI in SQLite, stripped from `/api/devices` and `/api/devices/{mac}`, and only revealed to `admin` via `/api/devices/{mac}/reveal-password` or `include_credentials=true` exports.
- All mutating API routes require `auth.require_admin`; read routes require `auth.require_user`.
- `quarantine_dry_run` defaults to `"on"` and `auto_scan_minutes` defaults to `"0"`.
