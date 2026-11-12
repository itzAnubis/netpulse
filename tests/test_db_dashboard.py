"""Unit tests for the read-only dashboard aggregates in db.py."""

import sqlite3
from datetime import datetime, timedelta

import pytest

import db

NOW = datetime(2026, 11, 11, 12, 0, 0)


def _ts(delta: timedelta = timedelta(0)) -> str:
    return (NOW + delta).strftime("%Y-%m-%d %H:%M:%S")


@pytest.fixture
def dashboard_db(tmp_path, monkeypatch):
    test_db = tmp_path / "dashboard.db"
    monkeypatch.setattr(db, "DB_FILE", test_db)
    monkeypatch.setattr(db, "load_oui_csv", lambda: 0)
    monkeypatch.setattr(db, "lookup_vendor", lambda mac: "")
    db.init_db()
    return test_db


def _connect(test_db):
    return sqlite3.connect(test_db)


def _device(
    conn,
    mac,
    *,
    hostname="host",
    vendor="Dell Inc.",
    status="Online",
    first_seen=None,
    last_seen=None,
    remote_user="",
    remote_password="",
    custom_name="",
    notes="",
):
    conn.execute(
        """
        INSERT INTO devices
            (mac_address, hostname, vendor, custom_name, remote_user,
             remote_password, notes, status, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            mac,
            hostname,
            vendor,
            custom_name,
            remote_user,
            remote_password,
            notes,
            status,
            first_seen or _ts(),
            last_seen or _ts(),
        ),
    )


def _device_ip(conn, mac, ip, last_seen=None):
    conn.execute(
        "INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES (?, ?, ?)",
        (mac, ip, last_seen or _ts()),
    )


def _free_ip(conn, ip, subnet, last_checked=None):
    conn.execute(
        "INSERT INTO free_ips (ip_address, subnet, last_checked) VALUES (?, ?, ?)",
        (ip, subnet, last_checked or _ts()),
    )


# ----------------- EMPTY STATE -----------------


def test_empty_database_returns_zeroed_summary(dashboard_db):
    assert db.get_inventory_summary(now=NOW) == {
        "total_devices": 0,
        "online": 0,
        "offline": 0,
        "with_credentials": 0,
        "missing_credentials": 0,
        "missing_vendor": 0,
        "missing_hostname": 0,
        "new_24h": 0,
        "new_7d": 0,
        "vendor_count": 0,
        "stale_offline_30d": 0,
        "last_scan": "",
    }


def test_empty_database_returns_empty_tables(dashboard_db):
    utilization = db.get_subnet_utilization()
    assert list(utilization.columns) == [
        "subnet",
        "used",
        "free",
        "total",
        "pct_used",
        "last_checked",
    ]
    assert utilization.empty

    assert db.get_recent_discoveries(now=NOW).empty
    assert db.get_service_activity().empty
    assert db.get_login_attempts().empty
    assert db.get_policy_summary() == {
        "total": 0,
        "enabled": 0,
        "applied": 0,
        "failed": 0,
        "disabled": 0,
    }


# ----------------- INVENTORY SUMMARY -----------------


def test_inventory_summary_counts_states_and_windows(dashboard_db):
    with _connect(dashboard_db) as conn:
        # Online, credentialed, recent.
        _device(
            conn,
            "aa-00-00-00-00-01",
            hostname="pc-a",
            vendor="Dell Inc.",
            first_seen=_ts(timedelta(hours=-2)),
            remote_user="admin",
        )
        _device_ip(conn, "aa-00-00-00-00-01", "1.55.2.10", _ts(timedelta(hours=-2)))
        # Online, missing vendor and hostname, discovered 3 days ago.
        _device(
            conn,
            "aa-00-00-00-00-02",
            hostname="",
            vendor="",
            first_seen=_ts(timedelta(days=-3)),
        )
        _device_ip(conn, "aa-00-00-00-00-02", "1.55.2.11", _ts(timedelta(days=-3)))
        # Offline for 40 days, password only, vendor/hostname sentinels.
        _device(
            conn,
            "aa-00-00-00-00-03",
            hostname="Unknown / Non-Windows",
            vendor="Unknown",
            status="Offline",
            first_seen=_ts(timedelta(days=-10)),
            last_seen=_ts(timedelta(days=-40)),
            remote_password="secret",
        )
        # Long-known online device.
        _device(
            conn,
            "aa-00-00-00-00-04",
            hostname="pc-d",
            vendor="HP Inc.",
            first_seen=_ts(timedelta(days=-8)),
            last_seen=_ts(timedelta(hours=-1)),
        )
        _device_ip(conn, "aa-00-00-00-00-04", "1.55.2.12", _ts(timedelta(hours=-1)))

    summary = db.get_inventory_summary(now=NOW)

    assert summary["total_devices"] == 4
    assert summary["online"] == 3
    assert summary["offline"] == 1
    assert summary["with_credentials"] == 2
    assert summary["missing_credentials"] == 2
    assert summary["missing_vendor"] == 2
    assert summary["missing_hostname"] == 2
    assert summary["new_24h"] == 1
    assert summary["new_7d"] == 2
    assert summary["stale_offline_30d"] == 1
    assert summary["vendor_count"] == 2
    assert summary["last_scan"] == _ts(timedelta(hours=-1))


def test_inventory_summary_uses_latest_scan_from_free_ips(dashboard_db):
    with _connect(dashboard_db) as conn:
        _free_ip(conn, "192.168.1.50", "192.168.1.0/24", _ts(timedelta(hours=-3)))

    summary = db.get_inventory_summary(now=NOW)
    assert summary["last_scan"] == _ts(timedelta(hours=-3))
    assert summary["total_devices"] == 0


# ----------------- SUBNET UTILIZATION -----------------


def test_subnet_utilization_splits_legacy_rows_and_counts(dashboard_db):
    with _connect(dashboard_db) as conn:
        _device(conn, "aa-00-00-00-00-01", first_seen=_ts())
        _device(conn, "aa-00-00-00-00-02", first_seen=_ts())
        _device(conn, "aa-00-00-00-00-03", first_seen=_ts())
        _device_ip(conn, "aa-00-00-00-00-01", "1.55.2.50", _ts())
        _device_ip(conn, "aa-00-00-00-00-02", "192.168.1.60", _ts())
        # Historical address outside every scanned subnet must be ignored.
        _device_ip(conn, "aa-00-00-00-00-03", "10.9.9.9", _ts())
        # A device still listed as free must not count as used.
        _device_ip(conn, "aa-00-00-00-00-03", "1.55.2.10", _ts())

        _free_ip(conn, "1.55.2.10", "1.55.2.0/24", _ts(timedelta(hours=-2)))
        _free_ip(conn, "1.55.2.11", "1.55.2.0/24", _ts(timedelta(hours=-1)))
        # Legacy combined label; only 1.55.2.12 belongs to the first subnet.
        _free_ip(
            conn,
            "1.55.2.12",
            "1.55.2.0/24, 192.168.1.0/24",
            _ts(timedelta(minutes=-30)),
        )
        # Duplicate of an already-known free IP with a newer timestamp.
        _free_ip(
            conn,
            "1.55.2.10",
            "1.55.2.0/24, 192.168.1.0/24",
            _ts(timedelta(minutes=-15)),
        )
        # Reverse legacy label; only 192.168.1.20 belongs to the second subnet.
        _free_ip(
            conn,
            "192.168.1.20",
            "192.168.1.0/24, 1.55.2.0/24",
            _ts(timedelta(hours=-2)),
        )
        _free_ip(conn, "192.168.1.21", "192.168.1.0/24", _ts(timedelta(hours=-4)))
        # Unparseable subnet token is surfaced with free-only counts.
        _free_ip(conn, "1.55.2.99", "not-a-subnet", _ts(timedelta(hours=-5)))
        # Empty IP rows are ignored entirely.
        _free_ip(conn, "", "10.0.0.0/24", _ts(timedelta(hours=-6)))

    utilization = db.get_subnet_utilization()

    assert list(utilization["subnet"]) == [
        "1.55.2.0/24",
        "192.168.1.0/24",
        "not-a-subnet",
    ]
    rows = {row["subnet"]: row for _, row in utilization.iterrows()}

    first = rows["1.55.2.0/24"]
    assert first["free"] == 3
    assert first["used"] == 1  # 1.55.2.50 only; 1.55.2.10 is still free
    assert first["total"] == 4
    assert first["pct_used"] == 25.0
    assert first["last_checked"] == _ts(timedelta(minutes=-15))

    second = rows["192.168.1.0/24"]
    assert second["free"] == 2  # 1.55.2.12 is filtered out by membership
    assert second["used"] == 1
    assert second["total"] == 3
    assert second["pct_used"] == 33.3
    assert second["last_checked"] == _ts(timedelta(hours=-2))

    malformed = rows["not-a-subnet"]
    assert malformed["free"] == 1
    assert malformed["used"] == 0
    assert malformed["total"] == 1
    assert malformed["pct_used"] == 0.0

    assert "10.0.0.0/24" not in rows


def test_subnet_utilization_counts_single_host_entries(dashboard_db):
    with _connect(dashboard_db) as conn:
        _device(conn, "aa-00-00-00-00-01", first_seen=_ts())
        _device_ip(conn, "aa-00-00-00-00-01", "192.168.1.10", _ts())
        _free_ip(conn, "192.168.1.10", "192.168.1.10", _ts())

    utilization = db.get_subnet_utilization()
    assert list(utilization["subnet"]) == ["192.168.1.10"]
    assert int(utilization.iloc[0]["free"]) == 1
    assert int(utilization.iloc[0]["used"]) == 0
    assert float(utilization.iloc[0]["pct_used"]) == 0.0


def test_clean_subnet_tokens_and_network_helpers():
    assert db._clean_subnet_tokens("1.55.2.0/24, 192.168.1.0/24") == [
        "1.55.2.0/24",
        "192.168.1.0/24",
    ]
    assert db._clean_subnet_tokens(" , ") == []
    assert db._clean_subnet_tokens(None) == []
    assert str(db._subnet_network("192.168.1.10")) == "192.168.1.10/32"
    assert str(db._subnet_network("1.55.2.0/24")) == "1.55.2.0/24"
    assert db._subnet_network("not-a-subnet") is None


# ----------------- RECENT DISCOVERIES -----------------


def test_recent_discoveries_window_and_latest_ip(dashboard_db):
    with _connect(dashboard_db) as conn:
        _device(
            conn,
            "aa-00-00-00-00-01",
            first_seen=_ts(timedelta(days=-1)),
            hostname="new-box",
            vendor="HP Inc.",
            custom_name="Lab PC",
        )
        _device_ip(conn, "aa-00-00-00-00-01", "10.0.0.1", _ts(timedelta(days=-2)))
        _device_ip(conn, "aa-00-00-00-00-01", "10.0.0.2", _ts(timedelta(hours=-1)))
        _device(
            conn,
            "aa-00-00-00-00-02",
            first_seen=_ts(timedelta(days=-10)),
        )
        _device_ip(conn, "aa-00-00-00-00-02", "10.0.0.3", _ts())

    recent = db.get_recent_discoveries(days=7, now=NOW)
    assert list(recent["mac_address"]) == ["aa-00-00-00-00-01"]
    assert recent.iloc[0]["ip_address"] == "10.0.0.2"
    assert recent.iloc[0]["custom_name"] == "Lab PC"

    wider = db.get_recent_discoveries(days=30, now=NOW)
    assert list(wider["mac_address"]) == [
        "aa-00-00-00-00-01",
        "aa-00-00-00-00-02",
    ]

    assert db.get_recent_discoveries(days=0, now=NOW).empty


# ----------------- POLICY SUMMARY -----------------


def test_policy_summary_reports_applied_failed_and_disabled(dashboard_db):
    with _connect(dashboard_db) as conn:
        for enabled, rule_name, last_error in [
            (1, "NetInv-1", ""),
            (1, "", ""),
            (1, "NetInv-3", "boom"),
            (0, "", ""),
        ]:
            conn.execute(
                """
                INSERT INTO access_policies
                    (mac_address, ip_address, port, direction, enabled,
                     rule_name, note, created_at, updated_at, last_error)
                VALUES ('', '192.168.1.50', 8080, 'inbound', ?, ?, '', ?, ?, ?)
                """,
                (enabled, rule_name, _ts(), _ts(), last_error),
            )

    assert db.get_policy_summary() == {
        "total": 4,
        "enabled": 3,
        "applied": 1,
        "failed": 1,
        "disabled": 1,
    }


# ----------------- SERVICE ACTIVITY / LOGIN ATTEMPTS -----------------


def test_service_activity_groups_and_limits(dashboard_db):
    with _connect(dashboard_db) as conn:
        for port, process, remote_ip, last_seen in [
            (8501, "streamlit", "1.55.2.10", _ts(timedelta(minutes=-5))),
            (8501, "streamlit", "1.55.2.11", _ts(timedelta(minutes=-4))),
            (8501, "streamlit", "1.55.2.12", _ts(timedelta(minutes=-3))),
            (8501, "python", "1.55.2.13", _ts(timedelta(minutes=-2))),
            (445, "System", "1.55.2.14", _ts(timedelta(minutes=-9))),
            (445, "System", "1.55.2.15", _ts(timedelta(minutes=-8))),
            (445, "System", "1.55.2.16", _ts(timedelta(minutes=-7))),
            (445, "System", "1.55.2.17", _ts(timedelta(minutes=-6))),
            (445, "System", "1.55.2.18", _ts(timedelta(minutes=-1))),
        ]:
            conn.execute(
                """
                INSERT INTO service_clients
                    (local_port, remote_ip, mac_address, process_name, first_seen, last_seen)
                VALUES (?, ?, '', ?, ?, ?)
                """,
                (port, remote_ip, process, _ts(timedelta(hours=-1)), last_seen),
            )

    activity = db.get_service_activity(limit=2)
    assert len(activity) == 2
    assert list(activity["local_port"]) == [445, 8501]
    assert list(activity["process_name"]) == ["System", "streamlit"]
    assert list(activity["client_count"]) == [5, 3]
    assert activity.iloc[0]["last_seen"] == _ts(timedelta(minutes=-1))

    everything = db.get_service_activity(limit=10)
    assert len(everything) == 3
    assert list(everything["client_count"]) == [5, 3, 1]


def test_get_login_attempts_orders_by_failures(dashboard_db):
    with _connect(dashboard_db) as conn:
        conn.execute(
            "INSERT INTO login_attempts (username, failures, locked_until, last_failure) "
            "VALUES ('viewer', 2, NULL, ?)",
            (_ts(timedelta(minutes=-5)),),
        )
        conn.execute(
            "INSERT INTO login_attempts (username, failures, locked_until, last_failure) "
            "VALUES ('admin', 5, ?, ?)",
            (_ts(timedelta(minutes=10)), _ts(timedelta(minutes=-1))),
        )

    attempts = db.get_login_attempts()
    assert list(attempts["username"]) == ["admin", "viewer"]
    assert list(attempts["failures"]) == [5, 2]
    assert attempts.iloc[0]["locked_until"] == _ts(timedelta(minutes=10))
