"""Unit tests for scan diffing, status history, and device confirmation in db.py."""

import sqlite3

import pytest

import db


@pytest.fixture
def diff_db(tmp_path, monkeypatch):
    test_db = tmp_path / "diff.db"
    monkeypatch.setattr(db, "DB_FILE", test_db)
    monkeypatch.setattr(db, "load_oui_csv", lambda: 0)
    monkeypatch.setattr(db, "lookup_vendor", lambda mac: "")
    db.init_db()
    return test_db


def _insert_device(test_db, mac, *, hostname="host", status="Online", custom_name=""):
    with sqlite3.connect(test_db) as conn:
        conn.execute(
            """
            INSERT INTO devices
                (mac_address, hostname, vendor, custom_name, remote_user,
                 remote_password, notes, status, first_seen, last_seen)
            VALUES (?, ?, ?, ?, '', '', '', ?, ?, ?)
            """,
            (mac, hostname, "Dell Inc.", custom_name, status,
             "2026-11-12 10:00:00", "2026-11-12 10:00:00"),
        )
        conn.commit()


def _set_ip(test_db, mac, ip, last_seen="2026-11-12 10:00:00"):
    with sqlite3.connect(test_db) as conn:
        conn.execute(
            "INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES (?, ?, ?)",
            (mac, ip, last_seen),
        )
        conn.commit()


def _record(mac, ip, hostname="host"):
    return {"mac_address": mac, "ip_address": ip, "hostname": hostname, "vendor": "Dell"}


# ----------------- compute_scan_diff -----------------


def test_scan_diff_flags_new_devices(diff_db):
    diff = db.compute_scan_diff([_record("aa-bb-cc-dd-ee-01", "192.168.1.5")], {"192.168.1.5"})
    assert diff["new_devices"] == [("aa-bb-cc-dd-ee-01", "192.168.1.5")]
    assert diff["went_offline"] == []


def test_scan_diff_flags_ip_change_and_rename(diff_db):
    _insert_device(diff_db, "aa-bb-cc-dd-ee-02", hostname="oldname")
    _set_ip(diff_db, "aa-bb-cc-dd-ee-02", "192.168.1.6")
    diff = db.compute_scan_diff(
        [_record("aa-bb-cc-dd-ee-02", "192.168.1.7", hostname="newname")],
        {"192.168.1.6", "192.168.1.7"},
    )
    assert diff["ip_changed"] == [("aa-bb-cc-dd-ee-02", "192.168.1.6", "192.168.1.7")]
    assert diff["hostname_changed"] == [("aa-bb-cc-dd-ee-02", "oldname", "newname")]
    assert diff["new_devices"] == []


def test_scan_diff_flags_came_online_and_went_offline(diff_db):
    _insert_device(diff_db, "aa-bb-cc-dd-ee-03", status="Offline")
    _set_ip(diff_db, "aa-bb-cc-dd-ee-03", "192.168.1.8")
    _insert_device(diff_db, "aa-bb-cc-dd-ee-04", status="Online")
    _set_ip(diff_db, "aa-bb-cc-dd-ee-04", "192.168.1.9")

    diff = db.compute_scan_diff(
        [_record("aa-bb-cc-dd-ee-03", "192.168.1.8")],
        {"192.168.1.8", "192.168.1.9"},
    )
    assert diff["came_online"] == [("aa-bb-cc-dd-ee-03", "192.168.1.8")]
    assert diff["went_offline"] == [("aa-bb-cc-dd-ee-04", "192.168.1.9")]


def test_scan_diff_ignores_offline_devices_outside_scanned_subnets(diff_db):
    # Device online but its IP was never part of this scan's subnets.
    _insert_device(diff_db, "aa-bb-cc-dd-ee-05", status="Online")
    _set_ip(diff_db, "aa-bb-cc-dd-ee-05", "10.0.0.1")
    diff = db.compute_scan_diff([], {"192.168.1.0/24 hosts would be here"})
    assert diff["went_offline"] == []


def test_scan_diff_tolerates_unknown_hostname_values(diff_db):
    _insert_device(diff_db, "aa-bb-cc-dd-ee-06", hostname="kept")
    diff = db.compute_scan_diff(
        [_record("aa-bb-cc-dd-ee-06", "192.168.1.10", hostname="Unknown / Non-Windows")],
        {"192.168.1.10"},
    )
    assert diff["hostname_changed"] == []


# ----------------- status history -----------------


def test_status_history_records_snapshot_and_prunes(diff_db):
    _insert_device(diff_db, "aa-bb-cc-dd-ee-10", status="Online")
    _set_ip(diff_db, "aa-bb-cc-dd-ee-10", "192.168.1.20")
    # A stale row from long ago that must be pruned by the retention window.
    with sqlite3.connect(diff_db) as conn:
        conn.execute(
            "INSERT INTO device_status_history (mac_address, ts, status, ip_address) "
            "VALUES (?, ?, ?, ?)",
            ("aa-bb-cc-dd-ee-10", "2026-01-01 00:00:00", "Online", "192.168.1.20"),
        )
        conn.commit()

    db.record_device_status_history()

    hist = db.get_status_history("aa-bb-cc-dd-ee-10")
    assert len(hist) == 1  # stale row pruned, only the fresh snapshot remains
    assert hist.iloc[0]["status"] == "Online"
    assert hist.iloc[0]["ip_address"] == "192.168.1.20"


def test_status_history_limit(diff_db):
    _insert_device(diff_db, "aa-bb-cc-dd-ee-11", status="Online")
    with sqlite3.connect(diff_db) as conn:
        for i in range(5):
            conn.execute(
                "INSERT OR REPLACE INTO device_status_history (mac_address, ts, status, ip_address) "
                "VALUES (?, ?, ?, ?)",
                ("aa-bb-cc-dd-ee-11", f"2026-11-12 10:0{i}:00", "Online", "192.168.1.40"),
            )
        conn.commit()
    hist = db.get_status_history("aa-bb-cc-dd-ee-11", limit=3)
    assert len(hist) == 3
    # newest first
    assert list(hist["ts"]) == ["2026-11-12 10:04:00", "2026-11-12 10:03:00", "2026-11-12 10:02:00"]


# ----------------- confirmation -----------------


def test_confirm_device_marks_confirmed(diff_db):
    _insert_device(diff_db, "aa-bb-cc-dd-ee-12")
    db.confirm_device("AA:BB:CC:DD:EE:12")
    with sqlite3.connect(diff_db) as conn:
        value = conn.execute(
            "SELECT confirmed FROM devices WHERE mac_address = ?", ("aa-bb-cc-dd-ee-12",)
        ).fetchone()[0]
    assert value == 1


def test_get_unconfirmed_devices_excludes_named_and_confirmed(diff_db):
    _insert_device(diff_db, "aa-bb-cc-dd-ee-13")  # unnamed, unconfirmed → listed
    _insert_device(diff_db, "aa-bb-cc-dd-ee-14", custom_name="Renamed")  # named → hidden
    _insert_device(diff_db, "aa-bb-cc-dd-ee-15")  # confirmed below → hidden
    db.confirm_device("aa-bb-cc-dd-ee-15")
    _set_ip(diff_db, "aa-bb-cc-dd-ee-13", "192.168.1.30")

    df = db.get_unconfirmed_devices()
    macs = set(df["mac_address"])
    assert "aa-bb-cc-dd-ee-13" in macs
    assert "aa-bb-cc-dd-ee-14" not in macs
    assert "aa-bb-cc-dd-ee-15" not in macs
    row = df[df["mac_address"] == "aa-bb-cc-dd-ee-13"].iloc[0]
    assert row["current_ip"] == "192.168.1.30"
