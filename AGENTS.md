# AGENTS.md

## What this is
Windows-only **FastAPI + Vue 3** dashboard for LAN inventory, DPAPI-encrypted credentials, local service monitoring, passive mDNS/SSDP discovery, alerting, and Windows Firewall access control / quarantine.
- `api.py` = Root entrypoint shim delegating to `backend/api.py` (keeps `uvicorn api:app` working).
- `backend/` = Python backend modules (`api.py`, `auth.py`, `crypto.py`, `db.py`, `scanner.py`, `sessions.py`, `proximity.py`, `discovery.py`, `monitor.py`, `alerts.py`, `quarantine.py`, `access_control.py`, `exporter.py`, `remote_actions.py`, `oui.py`, `config.py`, `utils.py`).
- `frontend/` = Vue 3 + Vite + Tailwind CSS (`frontend/dist/` served by `backend/api.py`).
- `scripts/` = Portable Windows launchers (`start_netpulse.bat`, `run_server.vbs`, `run_server_admin.vbs`).
- `docs/` = Guides (`LAB_PC_SETUP_GUIDE.md`) and `docs/archive/`.
- `data/` = Offline MAC vendor dataset (`data/oui.csv.gz` → `oui_cache`).

## Run / verify
- Backend + built UI: `python -m uvicorn api:app --host 0.0.0.0 --port 8000`
- Frontend build: `npm --prefix frontend run build`
- Tests: `python -m pytest -q` (includes `tests/test_api.py` via `fastapi.testclient`).

## Offline & Security Contract
- No OIDC, cloud APIs, telemetry, or runtime downloads.
- `remote_password` is encrypted with DPAPI in SQLite, stripped from `/api/devices` and `/api/devices/{mac}`, and only revealed to `admin` via `/api/devices/{mac}/reveal-password` or `include_credentials=true` exports.
- All mutating API routes require `auth.require_admin`; read routes require `auth.require_user`.
- `quarantine_dry_run` defaults to `"on"` and `auto_scan_minutes` defaults to `"0"`.
