"""Unit tests for backup/restore, CSV import, and event pruning in db.py."""

import gc
import sqlite3
from datetime import datetime, timedelta

import pandas as pd
import pytest

import db


@pytest.fixture
def maint_db(tmp_path, monkeypatch):
    test_db = tmp_path / "live.db"
    monkeypatch.setattr(db, "DB_FILE", test_db)
    monkeypatch.setattr(db, "load_oui_csv", lambda: 0)
    monkeypatch.setattr(db, "lookup_vendor", lambda mac: "")
    db.init_db()
    return test_db


def _add_device(test_db, mac, custom_name=""):
    with sqlite3.connect(test_db) as conn:
        conn.execute(
            """
            INSERT INTO devices
                (mac_address, hostname, vendor, custom_name, remote_user,
                 remote_password, notes, status, first_seen, last_seen)
            VALUES (?, 'host', 'Dell', ?, '', '', '', 'Online', '2026-11-12 10:00:00', '2026-11-12 10:00:00')
            """,
            (mac, custom_name),
        )
        conn.commit()


def _delete_all_devices(test_db):
    with sqlite3.connect(test_db) as conn:
        conn.execute("DELETE FROM devices")
        conn.commit()


def _count_devices(test_db):
    with sqlite3.connect(test_db) as conn:
        return conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]


# ----------------- backup / restore -----------------


def test_backup_database_creates_compacted_copy(maint_db, tmp_path):
    _add_device(maint_db, "aa-bb-cc-dd-ee-01")
    backup_dir = tmp_path / "backups"
    backup_path = db.backup_database(backup_dir=backup_dir)
    assert backup_path is not None and backup_path.exists()
    assert backup_path.name.startswith("devices_cache_")

    listed = db.list_backups(backup_dir=backup_dir)
    assert [row["file"] for row in listed] == [backup_path.name]


def test_restore_database_swaps_live_file(maint_db, tmp_path):
    _add_device(maint_db, "aa-bb-cc-dd-ee-02")
    backup_dir = tmp_path / "backups"
    backup_path = db.backup_database(backup_dir=backup_dir)

    # Remove the device after the backup, then restore.
    _delete_all_devices(maint_db)
    assert _count_devices(maint_db) == 0

    gc.collect()  # release any lingering sqlite handles from the helpers above
    ok, message = db.restore_database(backup_path)
    assert ok
    assert _count_devices(maint_db) == 1
    # The pre-restore database is kept aside, not deleted.
    aside = list(maint_db.parent.glob("live.db.*.bak"))
    assert aside


def test_restore_database_missing_file_fails(maint_db, tmp_path):
    ok, _ = db.restore_database(tmp_path / "nope.db")
    assert not ok


# ----------------- CSV import -----------------


def test_import_devices_inserts_and_replaces(maint_db):
    _add_device(maint_db, "aa-bb-cc-dd-ee-03", custom_name="Old Name")
    frame = pd.DataFrame(
        [
            {
                "mac_address": "AA-BB-CC-DD-EE-03",  # existing MAC, replaced
                "custom_name": "Imported Name",
                "vendor": "Lenovo",
                "notes": "from csv",
                "unknown_column": "ignored",
            },
            {
                "mac_address": "aa-bb-cc-dd-ee-04",  # new device
                "custom_name": "New Device",
            },
            {"mac_address": "not-a-mac"},  # skipped
            {"mac_address": ""},  # skipped
        ]
    )
    imported, skipped = db.import_devices_from_df(frame)
    assert imported == 2
    assert skipped == 2
    # One existing device replaced + one new device = 2 rows in total.
    assert _count_devices(maint_db) == 2

    with sqlite3.connect(maint_db) as conn:
        row = conn.execute(
            "SELECT custom_name, vendor, status FROM devices WHERE mac_address = 'aa-bb-cc-dd-ee-03'"
        ).fetchone()
        new_row = conn.execute(
            "SELECT custom_name, status FROM devices WHERE mac_address = 'aa-bb-cc-dd-ee-04'"
        ).fetchone()
    assert row == ("Imported Name", "Lenovo", "Offline")
    assert new_row == ("New Device", "Offline")


def test_import_devices_empty_frame_is_noop(maint_db):
    assert db.import_devices_from_df(pd.DataFrame()) == (0, 0)
    assert db.import_devices_from_df(pd.DataFrame({"ip": ["1.2.3.4"]})) == (0, 1)
    assert _count_devices(maint_db) == 0


# ----------------- event pruning -----------------


def test_prune_events_deletes_only_old_rows(maint_db):
    now = datetime.now()
    old_ts = (now - timedelta(days=200)).strftime("%Y-%m-%d %H:%M:%S")
    new_ts = now.strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(maint_db) as conn:
        conn.execute(
            "INSERT INTO events (ts, level, category, message) VALUES (?, 'info', 'inventory', 'old')",
            (old_ts,),
        )
        conn.execute(
            "INSERT INTO events (ts, level, category, message) VALUES (?, 'info', 'inventory', 'new')",
            (new_ts,),
        )
        conn.commit()

    deleted = db.prune_events(days=90)
    assert deleted == 1
    with sqlite3.connect(maint_db) as conn:
        remaining = [
            row[0]
            for row in conn.execute("SELECT message FROM events").fetchall()
        ]
    assert remaining == ["new"]
