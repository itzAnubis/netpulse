"""Unit tests for settings storage, device details, and tag handling in db.py."""

import sqlite3

import pytest

import db


@pytest.fixture
def settings_db(tmp_path, monkeypatch):
    test_db = tmp_path / "settings.db"
    monkeypatch.setattr(db, "DB_FILE", test_db)
    monkeypatch.setattr(db, "load_oui_csv", lambda: 0)
    monkeypatch.setattr(db, "lookup_vendor", lambda mac: "")
    db.init_db()
    return test_db


def _insert_device(test_db, mac, **overrides):
    fields = {
        "hostname": "host",
        "vendor": "Dell Inc.",
        "custom_name": "",
        "remote_user": "",
        "remote_password": "",
        "notes": "",
        "tags": "",
        "status": "Online",
        "first_seen": "2026-11-12 10:00:00",
        "last_seen": "2026-11-12 10:00:00",
    }
    fields.update(overrides)
    with sqlite3.connect(test_db) as conn:
        conn.execute(
            """
            INSERT INTO devices
                (mac_address, hostname, vendor, custom_name, remote_user,
                 remote_password, notes, tags, status, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                mac, fields["hostname"], fields["vendor"], fields["custom_name"],
                fields["remote_user"], fields["remote_password"], fields["notes"],
                fields["tags"], fields["status"], fields["first_seen"], fields["last_seen"],
            ),
        )
        conn.commit()


# ----------------- SETTINGS -----------------


def test_settings_seeded_with_defaults(settings_db):
    assert db.get_setting("ping_count") == "4"
    assert db.get_setting("wol_port") == "9"
    assert db.get_setting("prune_days") == "30"


def test_get_setting_unknown_key_falls_back(settings_db):
    assert db.get_setting("never_saved", "fallback") == "fallback"
    assert db.get_setting("never_saved") == ""


def test_set_setting_roundtrip(settings_db):
    db.set_setting("ping_count", 6)
    assert db.get_setting("ping_count") == "6"
    db.set_setting("ping_count", "3")
    assert db.get_setting("ping_count") == "3"


def test_get_setting_int_handles_bad_values(settings_db, monkeypatch):
    db.set_setting("ping_count", "not-a-number")
    assert db.get_setting_int("ping_count", 4) == 4
    db.set_setting("ping_count", 7)
    assert db.get_setting_int("ping_count", 4) == 7


# ----------------- DEVICE DETAILS -----------------


def test_get_device_detail_returns_none_for_unknown_mac(settings_db):
    assert db.get_device_detail("aa-bb-cc-dd-ee-ff") is None


def test_get_device_detail_returns_row_history_and_events(settings_db):
    _insert_device(settings_db, "aa-bb-cc-dd-ee-01", custom_name="Lab PC")
    with sqlite3.connect(settings_db) as conn:
        conn.execute(
            "INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES (?, ?, ?)",
            ("aa-bb-cc-dd-ee-01", "192.168.1.10", "2026-11-12 10:05:00"),
        )
        conn.execute(
            "INSERT INTO events (ts, level, category, message, mac_address, ip_address) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("2026-11-12 10:06:00", "info", "wol", "WOL sent", "aa-bb-cc-dd-ee-01", "192.168.1.10"),
        )
        conn.commit()

    detail = db.get_device_detail("AA:BB:CC:DD:EE:01")  # non-canonical form still resolves
    assert detail is not None
    assert detail["device"]["custom_name"] == "Lab PC"
    assert detail["device"]["mac_address"] == "aa-bb-cc-dd-ee-01"
    assert list(detail["ip_history"]["ip_address"]) == ["192.168.1.10"]
    assert list(detail["events"]["category"]) == ["wol"]


def test_get_device_detail_includes_tags(settings_db):
    _insert_device(settings_db, "aa-bb-cc-dd-ee-02", tags="lab, printer")
    detail = db.get_device_detail("aa-bb-cc-dd-ee-02")
    assert detail["device"]["tags"] == "lab, printer"


# ----------------- TAGS -----------------


def test_update_device_credentials_persists_tags(settings_db):
    _insert_device(settings_db, "aa-bb-cc-dd-ee-03")
    db.update_device_credentials(
        mac="aa-bb-cc-dd-ee-03",
        custom_name="Renamed",
        remote_user="admin",
        remote_password="secret",
        notes="front desk",
        tags="office, vip",
    )
    with sqlite3.connect(settings_db) as conn:
        row = conn.execute(
            "SELECT custom_name, tags FROM devices WHERE mac_address = ?",
            ("aa-bb-cc-dd-ee-03",),
        ).fetchone()
    assert row == ("Renamed", "office, vip")


def test_update_device_credentials_without_tags_keeps_existing(settings_db):
    _insert_device(settings_db, "aa-bb-cc-dd-ee-04", tags="keep-me")
    db.update_device_credentials(
        mac="aa-bb-cc-dd-ee-04",
        custom_name="X",
        remote_user="",
        remote_password="",
        notes="",
    )
    with sqlite3.connect(settings_db) as conn:
        row = conn.execute(
            "SELECT custom_name, tags FROM devices WHERE mac_address = ?",
            ("aa-bb-cc-dd-ee-04",),
        ).fetchone()
    assert row == ("X", "keep-me")


def test_update_device_tags_replaces_list(settings_db):
    _insert_device(settings_db, "aa-bb-cc-dd-ee-05", tags="old")
    db.update_device_tags("aa-bb-cc-dd-ee-05", "new")
    with sqlite3.connect(settings_db) as conn:
        assert conn.execute(
            "SELECT tags FROM devices WHERE mac_address = ?", ("aa-bb-cc-dd-ee-05",)
        ).fetchone()[0] == "new"


def test_append_device_tags_merges_without_duplicates(settings_db):
    _insert_device(settings_db, "aa-bb-cc-dd-ee-06", tags="lab")
    _insert_device(settings_db, "aa-bb-cc-dd-ee-07", tags="")
    updated = db.append_device_tags(
        ["AA-BB-CC-DD-EE-06", "aa-bb-cc-dd-ee-07", "aa-bb-cc-dd-ee-99"], "lab printer"
    )
    # The third MAC does not exist, so only two devices are updated.
    assert updated == 2
    with sqlite3.connect(settings_db) as conn:
        first = conn.execute(
            "SELECT tags FROM devices WHERE mac_address = ?", ("aa-bb-cc-dd-ee-06",)
        ).fetchone()[0]
        second = conn.execute(
            "SELECT tags FROM devices WHERE mac_address = ?", ("aa-bb-cc-dd-ee-07",)
        ).fetchone()[0]
    assert first == "lab, printer"
    assert second == "lab, printer"


def test_append_device_tags_with_empty_input_is_noop(settings_db):
    _insert_device(settings_db, "aa-bb-cc-dd-ee-08", tags="keep")
    assert db.append_device_tags(["aa-bb-cc-dd-ee-08"], "   ") == 0
    assert db.append_device_tags([], "lab") == 0
    with sqlite3.connect(settings_db) as conn:
        assert conn.execute(
            "SELECT tags FROM devices WHERE mac_address = ?", ("aa-bb-cc-dd-ee-08",)
        ).fetchone()[0] == "keep"


# ----------------- CONFIRMED MIGRATION -----------------


def test_devices_get_confirmed_and_tags_columns(settings_db):
    with sqlite3.connect(settings_db) as conn:
        cols = [row[1] for row in conn.execute("PRAGMA table_info(devices)").fetchall()]
    assert "tags" in cols
    assert "confirmed" in cols
