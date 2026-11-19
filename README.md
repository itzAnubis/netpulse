# NetPulse IP — Offline Windows LAN Inventory & Security Dashboard

Windows-only **FastAPI + Vue 3** dashboard for LAN inventory, DPAPI-encrypted remote credentials, passive discovery (mDNS/SSDP/rDNS/SNMP), background monitoring, event-driven alerting, port baseline drift, and Windows Firewall access control / rogue-device quarantine.

## Project Layout

- `backend/` — FastAPI app, SQLite layer, DPAPI crypto, scanner, discovery, monitor, alerts, firewall, remote orchestration.
- `frontend/` — Vue 3 + Vite + Tailwind CSS UI (`frontend/dist/` served by the backend).
- `scripts/` — Windows launchers (`start_netpulse.bat`, `run_server.vbs`, `run_server_admin.vbs`).
- `docs/` — Operator guides (e.g., `docs/LAB_PC_SETUP_GUIDE.md`) and archived planning notes.
- `data/` — Bundled offline IEEE OUI dataset (`oui.csv.gz`).
- `tests/` — Pytest backend & API test suite.
- `api.py` — Thin root shim so `python -m uvicorn api:app` works directly.

## Architecture

- **Backend (`backend/api.py`)**: FastAPI REST + SSE (`/api/stream/events`), serving built Vue assets from `frontend/dist/`.
- **Authentication (`auth.py`)**: Offline-only PBKDF2-HMAC-SHA256 in SQLite `users`, HttpOnly `SameSite=Strict` session cookies in `sessions`, `admin`/`viewer` roles, per-IP throttling, and account lockout (`login_attempts`). First run prompts to create the initial admin account.
- **Credential Encryption (`crypto.py`)**: Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`, current-user scope, `dpapi:v1:...` prefix) encrypts `devices.remote_password` at rest.
- **Database (`db.py`)**: SQLite (`devices_cache.db`, WAL mode + `busy_timeout=10000`).
- **Scanner & Topology (`scanner.py`, `proximity.py`, `discovery.py`)**: Concurrent ping/ARP/nbtstat, TCP port audit with >=80% baseline drift detection, latency proximity clustering, and stdlib-only mDNS/SSDP/rDNS/SNMP identity discovery.
- **Background Monitor & Alerts (`monitor.py`, `alerts.py`)**: Opt-in scheduler thread (`auto_scan_minutes = 0` disables), heartbeat tracking (`/api/health/live`), and deduplicated alerts with acknowledge/snooze.
- **Firewall & Quarantine (`access_control.py`, `quarantine.py`)**: Windows Firewall `NetInv` rules with drift classification and opt-in rogue-device quarantine (dry-run enabled by default).
- **PC Groups & Lab Orchestration (`remote_actions.py`)**: Organize Windows PCs into groups with DPAPI-encrypted shared credentials, bulk Wake-on-LAN, remote Sleep, WinRM/WMI browser launches, and downloadable target setup / add-user `.bat` scripts.
- **Reports (`exporter.py`)**: Word (`.docx`), Excel (`.xlsx`), and CSV exports (formula-sanitized, passwords redacted unless admin requests `include_credentials=true`), plus DPAPI-encrypting CSV import, `VACUUM INTO` backups, and restore.
- **Frontend (`frontend/`)**: Vue 3 + Vite + Tailwind CSS (lazy-loaded views, responsive sidebar, bulk device actions, sortable columns) with Arabic (RTL default) / English (LTR) support and `Ctrl+K` global search.

## Running

```powershell
# Build frontend (if needed)
npm --prefix frontend install
npm --prefix frontend run build

# Start backend + UI
python -m uvicorn api:app --host 0.0.0.0 --port 8000
```

Portable launchers in `scripts/` (set optional `NETPULSE_PYTHON` env var to override `python` on `PATH`):
- `scripts/start_netpulse.bat` — dev mode (backend + Vite dev server)
- `scripts/run_server.vbs` — silent background server
- `scripts/run_server_admin.vbs` — elevated server for live Windows Firewall control

### Optional HTTPS / Windows Service
For TLS on the LAN, pass `--ssl-keyfile` and `--ssl-certfile` to `uvicorn`:
```powershell
python -m uvicorn api:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem
```

## Testing

```powershell
python -m pytest -q
```
