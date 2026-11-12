"""End-to-end tests: run the real Streamlit app through streamlit.testing.v1.AppTest.

Each test gets an isolated SQLite database, hardware/PowerShell boundaries are
stubbed, and the app is exercised the way a browser session would be: login,
first-run setup, dashboard KPIs, role restrictions, and scan gating.
"""

import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import access_control
import auth
import db
import scanner
import sessions

APP_FILE = str(Path(__file__).resolve().parents[1] / "app.py")
PASSWORD = "a-long-local-password"


# ----------------- HELPERS -----------------


def _fake_snapshot(device_index=None):
    return {
        "timestamp": "2026-11-11 12:00:00",
        "listeners": [
            {
                "local_port": 8501,
                "local_address": "0.0.0.0",
                "exposure": "All interfaces",
                "process_name": "streamlit",
                "pid": 123,
            }
        ],
        "clients": [
            {
                "local_port": 8501,
                "remote_address": "10.20.0.50",
                "remote_port": 5555,
                "state": "Established",
                "process_name": "streamlit",
                "pid": 123,
                "mac_address": "aa-00-00-00-00-01",
                "vendor": "Test Vendor",
                "device_name": "pc-a",
            }
        ],
    }


@pytest.fixture
def e2e_env(tmp_path, monkeypatch):
    """Isolated DB plus stubbed Windows-only boundaries (no PowerShell/network)."""
    test_db = tmp_path / "e2e.db"
    monkeypatch.setattr(db, "DB_FILE", test_db)
    monkeypatch.setattr(auth, "DB_FILE", test_db)
    monkeypatch.setattr(db, "load_oui_csv", lambda: 0)
    monkeypatch.setattr(db, "lookup_vendor", lambda mac: "")
    monkeypatch.setattr(sessions, "get_snapshot", _fake_snapshot)
    monkeypatch.setattr(access_control, "is_windows_admin", lambda: False)
    monkeypatch.setattr(access_control, "list_managed_rules", lambda: [])
    db.init_db()
    return test_db


def _ts(delta=timedelta(0)):
    return (datetime.now() + delta).strftime("%Y-%m-%d %H:%M:%S")


def _create_user(role="admin", username="e2e-admin"):
    ok, message = auth.create_user(username, PASSWORD, role)
    assert ok, message
    return username


def _seed_inventory(test_db):
    """Two devices (one current, one stale offline), free IPs, a policy, a client, an event."""
    with sqlite3.connect(test_db) as conn:
        conn.execute(
            "INSERT INTO devices (mac_address, hostname, vendor, custom_name, remote_user, "
            "remote_password, notes, status, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                "aa-00-00-00-00-01",
                "pc-a",
                "Dell Inc.",
                "Reception PC",
                "admin",
                "pw-123",
                "",
                "Online",
                _ts(timedelta(hours=-2)),
                _ts(),
            ),
        )
        conn.execute(
            "INSERT INTO devices (mac_address, hostname, vendor, custom_name, remote_user, "
            "remote_password, notes, status, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                "aa-00-00-00-00-02",
                "",
                "",
                "",
                "",
                "",
                "",
                "Offline",
                _ts(timedelta(days=-40)),
                _ts(timedelta(days=-40)),
            ),
        )
        conn.execute(
            "INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES (?,?,?)",
            ("aa-00-00-00-00-01", "10.20.0.10", _ts()),
        )
        conn.execute(
            "INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES (?,?,?)",
            ("aa-00-00-00-00-02", "10.20.0.11", _ts(timedelta(days=-40))),
        )
        for ip in ("10.20.0.20", "10.20.0.21", "10.20.0.22"):
            conn.execute(
                "INSERT INTO free_ips (ip_address, subnet, last_checked) VALUES (?,?,?)",
                (ip, "10.20.0.0/24", _ts(timedelta(minutes=-5))),
            )
        conn.execute(
            "INSERT INTO access_policies (mac_address, ip_address, port, direction, enabled, "
            "rule_name, note, created_at, updated_at, last_error) "
            "VALUES ('', '10.20.0.50', 8080, 'inbound', 1, 'NetInv-1', '', ?, ?, '')",
            (_ts(), _ts()),
        )
        conn.execute(
            "INSERT INTO service_clients (local_port, remote_ip, mac_address, process_name, "
            "first_seen, last_seen) VALUES (8501, '10.20.0.50', 'aa-00-00-00-00-01', "
            "'streamlit', ?, ?)",
            (_ts(timedelta(minutes=-10)), _ts()),
        )
        conn.execute(
            "INSERT INTO events (ts, level, category, message, mac_address, ip_address, port) "
            "VALUES (?, 'info', 'access', 'Seeded audit event', '', '', NULL)",
            (_ts(),),
        )


def _open_app(role="admin", username="e2e-admin", logged_in=True):
    at = AppTest.from_file(APP_FILE, default_timeout=60)
    if logged_in:
        at.session_state["auth_user"] = {"username": username, "role": role}
        at.session_state["auth_last_activity"] = time.time()
        at.session_state["auth_login_at"] = time.time()
    at.run()
    return at


def _metric_map(at):
    return {metric.label: metric.value for metric in at.metric}


def _df_with_columns(at, *columns):
    for element in at.dataframe:
        frame = element.value
        if all(column in frame.columns for column in columns):
            return frame
    raise AssertionError(f"No dataframe with columns {columns} was rendered")


def _button(at, label):
    for element in at.button:
        if element.label == label:
            return element
    raise AssertionError(f"Button {label!r} not rendered")


def _text_input(at, label):
    for element in at.text_input:
        if element.label == label:
            return element
    raise AssertionError(f"Text input {label!r} not rendered")


def _assert_no_exceptions(at):
    assert not at.exception, [exception.value for exception in at.exception]


# ----------------- LOGIN / FIRST-RUN (E2E) -----------------


def test_first_run_setup_creates_admin_and_opens_dashboard(e2e_env):
    assert not auth.has_users()

    at = _open_app(logged_in=False)
    _assert_no_exceptions(at)
    assert [title.value for title in at.title] == ["🔐 First-Run Setup"]

    _text_input(at, "Admin username").set_value("admin")
    _text_input(at, "Admin password").set_value(PASSWORD)
    _text_input(at, "Confirm password").set_value(PASSWORD)
    _button(at, "Create administrator").click()
    at.run()

    _assert_no_exceptions(at)
    assert [title.value for title in at.title] == [
        "🌐 Network Device Inventory & Remote Access Assistant"
    ]
    assert at.session_state["auth_user"] == {"username": "admin", "role": "admin"}
    assert [user["username"] for user in auth.list_users()] == ["admin"]
    assert "📊 Network Overview" in [header.value for header in at.subheader]


def test_first_run_setup_rejects_mismatched_passwords(e2e_env):
    at = _open_app(logged_in=False)

    _text_input(at, "Admin password").set_value(PASSWORD)
    _text_input(at, "Confirm password").set_value("a-different-password")
    _button(at, "Create administrator").click()
    at.run()

    _assert_no_exceptions(at)
    assert "Passwords do not match." in [error.value for error in at.error]
    assert not auth.has_users()


def test_login_with_valid_credentials_shows_dashboard(e2e_env):
    _create_user("admin")

    at = _open_app(logged_in=False)
    assert [title.value for title in at.title] == ["🔐 Network Inventory Login"]

    _text_input(at, "Username").set_value("e2e-admin")
    _text_input(at, "Password").set_value(PASSWORD)
    _button(at, "Sign in").click()
    at.run()

    _assert_no_exceptions(at)
    assert at.session_state["auth_user"] == {"username": "e2e-admin", "role": "admin"}
    assert "📊 Network Overview" in [header.value for header in at.subheader]
    assert "📦 Tracked Devices" in _metric_labels(at)


def test_login_with_wrong_password_stays_on_login(e2e_env):
    _create_user("admin")

    at = _open_app(logged_in=False)
    _text_input(at, "Username").set_value("e2e-admin")
    _text_input(at, "Password").set_value("definitely-wrong")
    _button(at, "Sign in").click()
    at.run()

    _assert_no_exceptions(at)
    assert "Invalid username or password." in [error.value for error in at.error]
    assert [title.value for title in at.title] == ["🔐 Network Inventory Login"]
    assert "auth_user" not in at.session_state


def test_repeated_failures_lock_the_account(e2e_env):
    _create_user("viewer", username="e2e-viewer")

    at = _open_app(logged_in=False)
    for _ in range(5):
        _text_input(at, "Username").set_value("e2e-viewer")
        _text_input(at, "Password").set_value("definitely-wrong")
        _button(at, "Sign in").click()
        at.run()

    _text_input(at, "Username").set_value("e2e-viewer")
    _text_input(at, "Password").set_value(PASSWORD)
    _button(at, "Sign in").click()
    at.run()

    _assert_no_exceptions(at)
    errors = [error.value for error in at.error]
    assert any("Too many failed attempts" in message for message in errors)
    assert [title.value for title in at.title] == ["🔐 Network Inventory Login"]


def _metric_labels(at):
    return [metric.label for metric in at.metric]


# ----------------- DASHBOARD AS ADMIN (E2E) -----------------


def test_admin_dashboard_renders_all_sections_with_data(e2e_env):
    _create_user("admin")
    _seed_inventory(e2e_env)

    at = _open_app("admin")
    _assert_no_exceptions(at)

    headers = [header.value for header in at.subheader]
    assert "📊 Network Overview" in headers
    assert any(
        "Firewall & Accounts (admin)" in block.value for block in at.markdown
    )

    metrics = _metric_map(at)
    assert metrics["📦 Tracked Devices"] == "2"
    assert metrics["🟢 Online Now"] == "1"
    assert metrics["🔴 Offline"] == "1"
    assert metrics["🆓 Available Free IPs"] == "3"
    assert metrics["⚠️ IP Conflicts"] == "0"
    assert metrics["⛔ Enabled Policies"] == "1"
    assert metrics["🔑 Devices With Credentials"] == "1"
    assert metrics["🆕 New in 24h"] == "1"
    # Admin policy strip.
    assert metrics["Policies"] == "1"
    assert metrics["Applied"] == "1"
    assert metrics["Failed"] == "0"
    assert metrics["Disabled"] == "0"

    status_line = " ".join(markdown.value for markdown in at.markdown)
    assert "e2e-admin" in status_line
    assert "read-only" in status_line

    subnet_table = _df_with_columns(
        at, "Subnet", "Used", "Free", "Total", "% Used", "Last Scanned"
    )
    assert len(subnet_table) == 1
    subnet_row = subnet_table.iloc[0]
    assert subnet_row["Subnet"] == "10.20.0.0/24"
    assert int(subnet_row["Used"]) == 2
    assert int(subnet_row["Free"]) == 3
    assert int(subnet_row["Total"]) == 5
    assert float(subnet_row["% Used"]) == 40.0

    attention = _df_with_columns(at, "Status", "Check", "Count", "Where to fix")
    attention_by_check = {
        row["Check"]: row for _, row in attention.iterrows()
    }
    stale = attention_by_check["Devices offline longer than 30 days"]
    assert int(stale["Count"]) == 1
    assert stale["Status"] == "⚠️"
    missing_creds = attention_by_check["Devices without stored remote credentials"]
    assert int(missing_creds["Count"]) == 1
    missing_vendor = attention_by_check["Devices without vendor information"]
    assert int(missing_vendor["Count"]) == 1
    missing_hostname = attention_by_check[
        "Devices without a hostname or custom name"
    ]
    assert int(missing_hostname["Count"]) == 1
    elevation = attention_by_check[
        "Dashboard not elevated (firewall changes disabled)"
    ]
    assert int(elevation["Count"]) == 1
    assert elevation["Status"] == "⚠️"
    fresh_scan = attention_by_check["Inventory older than 24 hours"]
    assert int(fresh_scan["Count"]) == 0
    assert fresh_scan["Status"] == "✅"

    discoveries = _df_with_columns(at, "MAC", "IP", "First Seen")
    assert list(discoveries["MAC"]) == ["aa-00-00-00-00-01"]
    assert discoveries.iloc[0]["IP"] == "10.20.0.10"
    assert discoveries.iloc[0]["Custom Name"] == "Reception PC"

    service_ports = _df_with_columns(at, "Local Port", "Process", "Clients")
    assert list(service_ports["Local Port"]) == [8501]

    audit = _df_with_columns(at, "Time", "Level", "Category", "Message")
    assert "Seeded audit event" in list(audit["Message"])

    users = _df_with_columns(at, "Username", "Role", "Disabled", "Created", "Last Login")
    assert list(users["Username"]) == ["e2e-admin"]
    assert users.iloc[0]["Role"] == "admin"

    device_table = _df_with_columns(
        at, "mac_address", "remote_password", "display_password"
    )
    stored = device_table[device_table["mac_address"] == "aa-00-00-00-00-01"].iloc[0]
    assert stored["display_password"] == "••••••••"


def test_admin_can_unmask_passwords_in_device_inventory(e2e_env):
    _create_user("admin")
    _seed_inventory(e2e_env)

    at = _open_app("admin")
    _assert_no_exceptions(at)

    mask_checkbox = next(
        box for box in at.checkbox if box.label == "🔒 Mask Passwords"
    )
    assert not mask_checkbox.proto.disabled
    mask_checkbox.set_value(False)
    at.run()
    _assert_no_exceptions(at)

    device_table = _df_with_columns(at, "mac_address", "display_password")
    stored = device_table[device_table["mac_address"] == "aa-00-00-00-00-01"].iloc[0]
    assert stored["display_password"] == "pw-123"


def test_admin_dashboard_shows_ip_conflicts(e2e_env):
    _create_user("admin")
    with sqlite3.connect(e2e_env) as conn:
        for mac in ("aa-00-00-00-00-0a", "aa-00-00-00-00-0b"):
            conn.execute(
                "INSERT INTO devices (mac_address, hostname, vendor, custom_name, remote_user, "
                "remote_password, notes, status, first_seen, last_seen) "
                "VALUES (?, 'host', 'Dell Inc.', '', '', '', '', 'Online', ?, ?)",
                (mac, _ts(timedelta(hours=-1)), _ts()),
            )
            conn.execute(
                "INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES (?,?,?)",
                (mac, "10.20.0.99", _ts()),
            )

    at = _open_app("admin")
    _assert_no_exceptions(at)

    assert _metric_map(at)["⚠️ IP Conflicts"] == "1"
    assert any(
        "claimed by multiple distinct MAC addresses" in error.value
        for error in at.error
    )
    conflicts = _df_with_columns(at, "ip_address", "conflicting_macs")
    assert conflicts.iloc[0]["ip_address"] == "10.20.0.99"

    attention = _df_with_columns(at, "Status", "Check", "Count", "Where to fix")
    row = attention[attention["Check"].str.contains("IP conflicts")].iloc[0]
    assert int(row["Count"]) == 1
    assert row["Status"] == "⚠️"


def test_dashboard_flags_failed_firewall_policy(e2e_env):
    _create_user("admin")
    with sqlite3.connect(e2e_env) as conn:
        conn.execute(
            "INSERT INTO access_policies (mac_address, ip_address, port, direction, enabled, "
            "rule_name, note, created_at, updated_at, last_error) "
            "VALUES ('', '10.20.0.60', 445, 'inbound', 1, 'NetInv-2', '', ?, ?, 'access denied')",
            (_ts(), _ts()),
        )

    at = _open_app("admin")
    _assert_no_exceptions(at)

    metrics = _metric_map(at)
    assert metrics["Failed"] == "1"
    assert metrics["Applied"] == "0"
    attention = _df_with_columns(at, "Status", "Check", "Count", "Where to fix")
    row = attention[attention["Check"].str.contains("Firewall policies")].iloc[0]
    assert int(row["Count"]) == 1


def test_dashboard_empty_state_for_new_install(e2e_env):
    _create_user("admin")

    at = _open_app("admin")
    _assert_no_exceptions(at)

    metrics = _metric_map(at)
    assert metrics["📦 Tracked Devices"] == "0"
    assert metrics["🟢 Online Now"] == "0"
    assert metrics["🔴 Offline"] == "0"
    assert metrics["🆓 Available Free IPs"] == "0"
    assert metrics["⚠️ IP Conflicts"] == "0"
    assert metrics["🆕 New in 24h"] == "0"

    assert any(
        "populate the dashboard" in info.value for info in at.info
    )
    captions = [caption.value for caption in at.caption]
    assert any("No subnet data yet" in value for value in captions)
    assert any("No devices discovered yet" in value for value in captions)

    attention = _df_with_columns(at, "Status", "Check", "Count", "Where to fix")
    non_elevation = attention[
        attention["Check"] != "Dashboard not elevated (firewall changes disabled)"
    ]
    assert set(non_elevation["Status"]) == {"✅"}
    assert all(int(count) == 0 for count in non_elevation["Count"])


def test_dashboard_warns_when_scan_is_stale(e2e_env):
    _create_user("admin")
    with sqlite3.connect(e2e_env) as conn:
        conn.execute(
            "INSERT INTO free_ips (ip_address, subnet, last_checked) VALUES (?,?,?)",
            ("10.20.0.20", "10.20.0.0/24", _ts(timedelta(days=-3))),
        )

    at = _open_app("admin")
    _assert_no_exceptions(at)

    warnings = [warning.value for warning in at.warning]
    assert any("old" in message and "Run a scan" in message for message in warnings)
    attention = _df_with_columns(at, "Status", "Check", "Count", "Where to fix")
    stale_row = attention[
        attention["Check"] == "Inventory older than 24 hours"
    ].iloc[0]
    assert int(stale_row["Count"]) == 1


# ----------------- DASHBOARD AS VIEWER (E2E) -----------------


def test_viewer_dashboard_hides_admin_section(e2e_env):
    _create_user("viewer", username="e2e-viewer")
    _seed_inventory(e2e_env)

    at = _open_app("viewer", username="e2e-viewer")
    _assert_no_exceptions(at)

    headers = [header.value for header in at.subheader]
    assert "📊 Network Overview" in headers
    assert not any(
        "Firewall & Accounts (admin)" in block.value for block in at.markdown
    )

    captions = [caption.value for caption in at.caption]
    assert any("visible to administrator accounts" in value for value in captions)

    # Core KPIs remain available to viewers.
    metrics = _metric_map(at)
    assert metrics["📦 Tracked Devices"] == "2"
    assert "Policies" not in metrics

    assert not any(
        "Last Login" in list(element.value.columns) for element in at.dataframe
    )

    # The viewer fix: passwords are never sent to a viewer's browser.
    device_table = _df_with_columns(at, "mac_address", "display_password")
    assert "remote_password" not in device_table.columns
    masked = device_table[device_table["mac_address"] == "aa-00-00-00-00-01"].iloc[0]
    assert masked["display_password"] == "••••••••"
    mask_checkbox = next(
        box for box in at.checkbox if box.label == "🔒 Mask Passwords"
    )
    assert mask_checkbox.proto.disabled


def test_viewer_cannot_run_a_scan(e2e_env, monkeypatch):
    _create_user("viewer", username="e2e-viewer")
    calls = []

    async def fake_scan(cidrs):
        calls.append(list(cidrs))
        return [], [], []

    monkeypatch.setattr(scanner, "scan_multiple_subnets", fake_scan)

    at = _open_app("viewer", username="e2e-viewer")
    _assert_no_exceptions(at)

    scan_button = _button(at, "🚀 Run Scan Now")
    assert scan_button.proto.disabled
    assert calls == []


# ----------------- LIVE DATA + SCAN GATING (E2E) -----------------


def test_live_snapshot_is_shared_with_dashboard(e2e_env):
    _create_user("admin")

    at = _open_app("admin")
    _assert_no_exceptions(at)
    captions = [caption.value for caption in at.caption]
    assert any("appear here after the Services tab refreshes" in value for value in captions)

    # The Services fragment stores a snapshot; the next rerun surfaces it.
    at.run()
    _assert_no_exceptions(at)
    captions = [caption.value for caption in at.caption]
    assert any("Live services at 2026-11-11 12:00:00" in value for value in captions)
    assert any("1 listener(s)" in value for value in captions)
    assert any("1 client(s)" in value for value in captions)


def test_scan_only_runs_on_explicit_button(e2e_env, monkeypatch):
    _create_user("admin")
    calls = []

    async def fake_scan(cidrs):
        calls.append(list(cidrs))
        return [], [], []

    monkeypatch.setattr(scanner, "scan_multiple_subnets", fake_scan)

    at = _open_app("admin")
    _assert_no_exceptions(at)
    assert calls == []

    # Editing a normal widget must not trigger a scan.
    at.text_area[0].set_value("10.20.0.0/24")
    at.run()
    _assert_no_exceptions(at)
    assert calls == []

    _button(at, "🚀 Run Scan Now").click()
    at.run()
    _assert_no_exceptions(at)
    assert calls == [["10.20.0.0/24"]]

    # Another interaction after the scan must not repeat it.
    at.run()
    _assert_no_exceptions(at)
    assert calls == [["10.20.0.0/24"]]
