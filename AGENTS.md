# AGENTS.md

## What this is
Windows-only **FastAPI + Vue 3** dashboard for LAN inventory, DPAPI-encrypted credentials, local service monitoring, passive mDNS/SSDP/rDNS/SNMP discovery, alerting, and Windows Firewall access control / quarantine.
- `api.py` = Root entrypoint shim that adds `backend/` to `sys.path` and re-exports `backend.api:app` (keeps `uvicorn api:app` working).
- `backend/` = FastAPI app, SQLite layer, DPAPI crypto, scanner, discovery, monitor, alerts, firewall, remote orchestration, exporters.
- `frontend/` = Vue 3 + Vite + Tailwind CSS; the backend serves the built assets from `frontend/dist/`.
- `scripts/` = Portable Windows launchers (`start_netpulse.bat`, `run_server.vbs`, `run_server_admin.vbs`, `arm_wol_target.ps1`).
- `docs/` = Operator guides (`LAB_PC_SETUP_GUIDE.md`) and `docs/archive/`.
- `data/` = Bundled offline IEEE OUI dataset (`oui.csv.gz` → `oui_cache`); never downloaded at runtime.
- `tests/` = Pytest suite for backend modules and API.

## Run / verify
- Install dev deps: `python -m pip install -r requirements-dev.txt` (it includes `requirements.txt`).
- Frontend: `npm --prefix frontend install` then `npm --prefix frontend run build` (required after frontend changes; `dist/` is gitignored).
- Backend + built UI: `python -m uvicorn api:app --host 0.0.0.0 --port 8000`
- Frontend dev server: `npm --prefix frontend run dev` (Vite proxies `/api` to `http://127.0.0.1:8000`).
- Tests: `python -m pytest -q`; focused: `python -m pytest tests/test_api.py -q` or `-k <name>`.
- CI runs on GitHub Actions (`.github/workflows/ci.yml`): `pytest` on `windows-latest` and a Vite build. There is no lint or typecheck step, and no frontend test framework (`npm test` / `npm run lint` do not exist).
- The backend serves the UI only if `frontend/dist/` exists. A stale `dist/` silently serves the old UI, so rebuild after every frontend change.

## Import-path gotcha
Backend modules use **flat** imports (`import auth`, `import db`, `from config import DB_FILE`), not package-relative imports. `pytest.ini` sets `pythonpath = backend`, so tests must also use flat imports (`import api`, `import db`) and should never use `backend.*`.

## Testing quirks
- API tests use a `client` fixture that monkeypatches `config.DB_FILE`/`db.DB_FILE`/`BASE_DIR` to a `tmp_path` DB, disables OUI loading, and clears IP throttling; always build tests on that fixture instead of touching `devices_cache.db`.
- DPAPI crypto is Windows-only, so the suite assumes Windows.
- External commands (scan, ping, WOL, browser launch) are mocked with `monkeypatch`; don't let tests perform real network/remote actions.

## Frontend conventions
- Vue 3 `<script setup>` + Tailwind CSS v4. Design tokens live in `frontend/src/style.css` under `@theme` (`font-headline-md`, `text-body-md`, `space-md`, color tokens). Use tokens rather than arbitrary `text-[13px]` / hex colors.
- Arabic is the default locale and the UI is RTL. User-facing strings are bilingual: either `lang === 'ar' ? '…' : '…'` or an entry in the `AR` map in `frontend/src/composables/useI18n.js`. Add both languages, and use logical utilities (`ps-`, `pe-`, `ms-`, `me-`, `start-`, `end-`), never `left`/`right`.
- Reuse the shared primitives rather than new ad-hoc modals: `BaseDialog.vue` (native `<dialog>` with focus trap/restore), `InlineError.vue`, `ToastItem.vue`, and `useConfirm.js`.

## Verifying the UI safely
Run a throwaway server against a temp DB (never the real `devices_cache.db`), then complete first-run setup in the browser at `http://127.0.0.1:8010/login` (admin password ≥ 10 chars):

```powershell
$env:NETPULSE_DB = "$env:TEMP\netpulse-audit.db"
python -m uvicorn api:app --host 127.0.0.1 --port 8010
```

Need realistic screens: `python scripts/seed_demo_data.py demo.db` builds a fake 28-device lab in
`demo.db` (gitignored), then point `NETPULSE_DB` at it.

## What NOT to do
- Do not commit `devices_cache.db*`, `backups/`, or `frontend/dist/`; they are gitignored runtime/build artifacts.
- Do not hand-edit `frontend/dist/`; rebuild it.
- Do not point tests or browser checks at the real database; use the `client` fixture or a temp DB.
- Do not let tests run real scans, pings, WOL, browser launches, or firewall changes; mock them.

## Data / runtime state
- SQLite lives at the repo root: `devices_cache.db` (WAL mode, gitignored). Never commit DB/WAL files or `backups/`. Override the path with `NETPULSE_DB` for demos/portable installs.
- Settings defaults live in `backend/db.py`: `auto_scan_minutes = "0"` (background scan disabled) and `quarantine_dry_run = "on"` (quarantine cannot act until explicitly enabled).
- Scan targets come from the `default_cidrs` setting; when empty, `scanner.default_scan_cidrs()` autodetects this host's LAN(s). Never ship public address space as a default.

## Offline & Security Contract
- No OIDC, cloud APIs, telemetry, runtime downloads, or internet dependence.
- Auth is local-only: PBKDF2-HMAC-SHA256 in SQLite, HttpOnly `SameSite=Strict` session cookies, `admin`/`viewer` roles, per-IP throttling, and account lockout.
- `remote_password` is encrypted with Windows DPAPI in SQLite, stripped from `/api/devices` and `/api/devices/{mac}`, and only revealed to `admin` via `/api/devices/{mac}/reveal-password` or `include_credentials=true` exports.
- All mutating API routes require `auth.require_admin`; read routes require `auth.require_user`. Follow this split for any new route.
