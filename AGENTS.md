# AGENTS.md

## What this is
Windows-only Streamlit dashboard for LAN inventory, credentials, local service monitoring, and firewall-based client blocking.
`app.py` is the entire UI; `scanner.py` = discovery/diagnostics; `db.py` = SQLite layer;
`oui.py` = MAC vendor lookup; `exporter.py` = Word/Excel reports; `auth.py` = offline login;
`i18n.py` = Arabic/English UI translation + RTL styling;
`sessions.py` = local listeners/clients; `access_control.py` = Windows Firewall policies;
`proximity.py` = latency-profile collection + distance matrix + grouping
(agglomerative_clusters, auto group count) + topology graph
(build_topology_graph, is_infrastructure vendor/hostname/tag detection,
radial_layout sunburst, spring_layout Fruchterman–Reingold) for the Proximity Map.

## Run / verify
- `python -m streamlit run app.py` (reads `.streamlit/config.toml`: 0.0.0.0:8501, headless).
- First run shows a local admin setup form; there is no default account. Manage users in **Reports & Maintenance → Local Users**.
- `run_server.vbs` launches the same server hidden; it hardcodes `d:\projects\network` and `D:\python\Python314\python.exe`, so it breaks if the repo moves. It does not elevate. `run_server_admin.vbs` launches it elevated for firewall control.
- Tests: `python -m pytest -q`. No lint/typecheck/CI. Label-based e2e assertions pin `st.session_state["lang"] = "en"` in `_open_app()`; `tests/test_i18n.py` covers the Arabic default and the toggle.
- Dependencies are pinned in `requirements.txt` / `requirements-dev.txt`; all are already installed for the `python` on PATH.

## Auth / offline
- Auth is local only: PBKDF2-HMAC-SHA256 hashes in the `users` table, `auth.require_login()` before any UI/data, admin/viewer roles, lockout after repeated failures.
- Do not add OIDC, Google login, cloud calls, or runtime downloads. `oui.py` has no network code; vendor data comes from `data/oui.csv.gz` → `oui_cache`.
- Streamlit telemetry is disabled in `.streamlit/config.toml`; keep it that way.
- The dashboard is served over HTTP on the LAN. Passwords are sent in cleartext unless the user adds a local TLS/reverse-proxy setup.

## Windows / scanner quirks
- `scanner.py` shells out to `ping -n 1 -w ...`, `arp -a`, `nbtstat -A`; WOL uses a UDP broadcast. Won't work off Windows.
- Discovery = throttled ping sweep, then a read of the local ARP cache. Active devices are ARP entries inside the scanned subnets; everything else is recorded as a free IP. Devices that block ICMP are invisible, and "free" means "absent from ARP".
- Subnets over 4096 addresses are rejected; a bare IP is treated as `/32`.
- `sessions.py` uses PowerShell `Get-NetTCPConnection`; it needs Windows but no extra Python package. Remote clients are matched to MACs via the local ARP cache.

## Streamlit flow
- Every rerun re-executes all of `app.py`; `init_db()` and `auth.require_login()` run before the sidebar/tabs. Tabs share module-level state; `execute_scan()` reads the sidebar's `valid_nets` global.
- The first tab is a read-only Overview dashboard fed by `db.get_inventory_summary()`, `get_subnet_utilization()`, `get_policy_summary()`, `get_recent_discoveries()`, `get_service_activity()`, `get_login_attempts()`. It must not trigger scans or firewall calls. The Services fragment stores its snapshot in `st.session_state["live_snapshot"]` for the dashboard to reuse instead of calling PowerShell twice.
- Scans fire only on "Run Scan Now" or an autorefresh tick, gated by `st.session_state["last_auto_tick"]`. Do not add scan triggers to ordinary widget edits/searches.
- The Services tab uses `@st.fragment(run_every=5)` for live listeners/clients; don't move DB writes or firewall calls to module top level.
- The `st.data_editor` save loops over the currently filtered rows only, so saving with a filter active skips filtered-out devices.
- Viewer frames drop `remote_password`; mask passwords from `filtered_df`, not the trimmed `display_df`, or viewers hit a KeyError.

## Data layer
- `devices_cache.db` (repo root) is the live inventory and stores remote credentials in plaintext. It is gitignored; do not delete, regenerate, or commit it.
- Schema creation and migrations live inline in `db.init_db()` (`CREATE TABLE IF NOT EXISTS` + `PRAGMA table_info`/`ALTER TABLE`). Add columns there; there is no migration tool.
- Tables: `devices`, `device_ips`, `free_ips`, `oui_cache`, `oui_meta`, `users`, `login_attempts`, `service_clients`, `access_policies`, `events`, `settings`, `device_status_history`, `latency_samples`.
- `devices` also carries `tags` (comma-separated) and `confirmed` (0/1) columns; both are added by the inline migration list. `tags` is editable in the Devices grid and used by bulk tag actions; `confirmed=0` + empty `custom_name` = "unrecognized device" (KPI + confirm flow + policy templates).
- Settings live in the `settings` key/value table, seeded from `db.DEFAULT_SETTINGS` on init (`ping_count`, `prune_days`, `wol_port`, `notify_new_devices`, `auto_reconcile`, `ui_language`). Read with `get_setting`/`get_setting_int`, write with `set_setting` from the Dashboard Settings expander in Maintenance.
- `db.get_device_detail(mac)` returns the device row, `device_ips` history, and recent events for one MAC (case/format tolerant via `normalize_mac`).
- Every scan runs `db.compute_scan_diff()` BEFORE `upsert_devices()`, logs each change as an event, stores the summary in `st.session_state["last_scan_diff"]`, and appends a per-device snapshot via `record_device_status_history()` (90-day retention). `get_status_history()` feeds the inspector's uptime strip.
- `save_latency_samples()`/`get_latest_latency_snapshot()` back the Proximity Map; sweep results are stored so the map survives restarts.
- Backups: `backup_database()` uses `VACUUM INTO` into `backups/devices_cache_*.db` (never touches the live file); `restore_database()` renames the live db + `-wal`/`-shm` aside with a timestamped `.bak` suffix before copying the backup over — it is only safe when no other connection holds the file, so it is admin-only with a confirmation checkbox.
- `restore_database()` runs `PRAGMA wal_checkpoint(TRUNCATE)` on an explicitly closed connection first (sqlite3 context managers commit but do NOT close — a left-open connection locks the file on Windows).
- Canonical MAC form is lowercase dash-separated (`utils.normalize_mac`); `db.py` and `scanner.py` both use it.
- Timestamps are naive local `"%Y-%m-%d %H:%M:%S"` strings; `prune_offline_devices()` compares them lexically, so keep the format.
- OUI lookup order: local `OFFLINE_OUI` dict → `oui_cache` → "Generic Device". `load_oui_csv()` reloads when `oui_meta.source_fingerprint` does not match `data/oui.csv.gz`.
- Exports redact passwords unless `include_credentials=True`; only admins can enable it. CSV export must do the same.

## Access control
- `access_control.py` builds and runs `New-NetFirewallRule` / `Remove-NetFirewallRule` under the `NetInv` group. It must run elevated; without Windows admin, controls are read-only.
- Policies are desired state in `access_policies`; actual rules are applied/removed explicitly or via "Reconcile". Don't apply rules at import time.
- Drift: `classify_policy_drift(policies, managed_rules)` is pure and unit-tested; the tab caches the PowerShell rule listing in `st.session_state["managed_rules"]` (refresh button). "Fix drift" applies missing / removes orphaned rules only.
- Auto-reconcile (Settings toggle, default off) runs once per session via the `st.session_state["auto_reconcile_done"]` flag, inside the Access tab render — never at import time.
- Blocking is IP-based (MAC is stored for identity) and only affects traffic to/from this PC. Existing TCP sessions may survive a block.
- Safety: refuse loopback/unspecified/multicast, and the Services tab refuses to block the dashboard's own port (`server.port`).
- Audit changes with `db.log_event()`.

## Localization (Arabic/English)
- `i18n.py` owns everything language-related: `AR` (English source text → Arabic), `tr(text, **kwargs)` with `{placeholder}` formatting, `get_language`/`set_language`, `language_button()`, `apply_direction()` (RTL CSS).
- The UI opens in **Arabic** by default. Resolution order: `st.session_state["lang"]` → `settings.ui_language` → `"ar"`. The button persists the choice with `db.set_setting("ui_language", ...)`, so it survives restarts.
- Translations are keyed by the exact English UI string, so an untranslated or brand-new string falls back to English instead of breaking. Add new keys to `i18n.AR`; the placeholder set in the Arabic value must match the English key (there is a test for it).
- Outside a Streamlit script run (`get_script_run_ctx()` is `None`) `tr()` is inert and returns English, so pure-Python tests, `auth` messages, and CLI callers keep English text.
- `i18n.init_language()` runs after `db.init_db()` and before `auth.require_login()`; `apply_direction()` injects the RTL stylesheet. `st.set_page_config` stays first and its page title is intentionally English.
- Do **not** use `format_func=tr` for selectboxes whose value drives logic: Streamlit stores the raw option, but the widget state would then be a translated label, and `AppTest` plus a mid-session language switch both break. Use `i18n.choice_labels([...])` and map the label back to the stable value instead.
- Everything visible goes through `tr(...)`, including f-strings (`tr("Host {ip} is ONLINE", ip=ip)`), column_config labels, dataframe column renames, and data values that are display-only (status, role, direction, exposure, state).
- Left in English on purpose: audit/`log_event` messages, device JSON/RDP payloads, raw PowerShell error text, and the Word/Excel/CSV report contents.

## Gotchas
- The previous duplicate `COMMON_ADMIN_PORTS` and `generate_excel_report` definitions were removed; keep one definition.
- `use_container_width=True` still works but Streamlit 1.67 warns it will be removed; prefer `width="stretch"` in new code.
