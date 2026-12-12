"""Regression and security tests covering Phase 1 & Phase 2 fixes."""

import io
import sqlite3
import openpyxl
import pandas as pd
import pytest
from fastapi.testclient import TestClient

import api
import auth
import config
import crypto
import db
import discovery
import exporter
import oui


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "sec_test.db"
    monkeypatch.setattr(config, "DB_FILE", test_db)
    monkeypatch.setattr(db, "DB_FILE", test_db)
    monkeypatch.setattr(oui, "DB_FILE", test_db)
    oui._lookup_oui_cache.cache_clear()
    db.init_db()
    with TestClient(api.app) as c:
        yield c


def _setup_admin(client: TestClient) -> None:
    res = client.post("/api/auth/setup", json={"username": "admin", "password": "StrongAdminPass123!"})
    assert res.status_code == 200


def test_export_xlsx_docx_csv_and_formula_sanitization(client):
    _setup_admin(client)
    db.upsert_devices(
        [{"mac_address": "aa-bb-cc-11-22-33", "ip_address": "192.168.1.50", "hostname": "=CMD|' /C calc'!A0", "vendor": "Dell"}],
        {"192.168.1.50"},
    )
    db.update_device_credentials("aa-bb-cc-11-22-33", "+EvilName", "admin", "TopSecretPw!", "@note")
    db.save_free_ips([("192.168.1.51", "192.168.1.0/24")], ["192.168.1.0/24"])

    # Excel export previously crashed with TypeError (missing df_free)
    xlsx_res = client.get("/api/export/devices.xlsx")
    assert xlsx_res.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_res.content))
    assert "Device Inventory" in wb.sheetnames
    assert "Available IPs Pool" in wb.sheetnames
    ws = wb["Device Inventory"]
    assert ws.cell(row=5, column=5).value == "'=CMD|' /C calc'!A0"
    assert ws.cell(row=5, column=6).value == "'+EvilName"
    assert ws.cell(row=5, column=8).value == "••••••••"
    assert ws.cell(row=5, column=9).value == "'@note"

    # Excel with credentials included (admin)
    xlsx_cred = client.get("/api/export/devices.xlsx?include_credentials=true")
    assert xlsx_cred.status_code == 200
    wb2 = openpyxl.load_workbook(io.BytesIO(xlsx_cred.content))
    assert wb2["Device Inventory"].cell(row=5, column=8).value == "TopSecretPw!"

    # CSV export neutralizes formulas
    csv_res = client.get("/api/export/devices.csv")
    assert csv_res.status_code == 200
    assert "'=CMD|" in csv_res.text

    # DOCX export works
    docx_res = client.get("/api/export/devices.docx")
    assert docx_res.status_code == 200


def test_csv_import_encrypts_passwords_and_preserves_redacted(client):
    _setup_admin(client)
    csv_body = (
        "mac_address,hostname,vendor,custom_name,remote_user,remote_password,notes,tags,status\n"
        "aa-bb-cc-44-55-66,lab-pc,Dell,Lab PC,labuser,PlainPass99!,,server,Online\n"
        "not-a-mac,bad,None,,,,,,Offline\n"
    )
    res = client.post(
        "/api/import/devices",
        files={"file": ("devices.csv", csv_body.encode("utf-8"), "text/csv")},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["imported"] == 1
    assert data["skipped"] == 1

    # Stored password must be DPAPI-encrypted at rest and NaN notes must be empty string (not 'nan')
    with sqlite3.connect(config.DB_FILE) as conn:
        pw_raw, notes_raw = conn.execute(
            "SELECT remote_password, notes FROM devices WHERE mac_address = 'aa-bb-cc-44-55-66'"
        ).fetchone()
    assert pw_raw.startswith("dpapi:v1:")
    assert "PlainPass99!" not in pw_raw
    assert notes_raw == ""

    # Re-importing a redacted CSV preserves existing encrypted password
    redacted_csv = (
        "mac_address,hostname,vendor,custom_name,remote_user,remote_password,notes,tags,status\n"
        "aa-bb-cc-44-55-66,lab-pc,Dell,Lab PC Renamed,labuser,••••••,updated,server,Online\n"
    )
    res2 = client.post(
        "/api/import/devices",
        files={"file": ("redacted.csv", redacted_csv.encode("utf-8"), "text/csv")},
    )
    assert res2.status_code == 200
    rev = client.get("/api/devices/aa-bb-cc-44-55-66/reveal-password")
    assert rev.status_code == 200
    assert rev.json()["remote_password"] == "PlainPass99!"


def test_rdp_and_ping_input_validation(client):
    _setup_admin(client)
    db.upsert_devices(
        [{"mac_address": "aa-bb-cc-77-88-99", "ip_address": "192.168.1.77", "hostname": "pc77", "vendor": "HP"}],
        {"192.168.1.77"},
    )
    # Invalid IP in ping
    assert client.post("/api/devices/aa-bb-cc-77-88-99/ping", json={"ip": "-t 127.0.0.1"}).status_code == 400
    # Invalid IP / CRLF injection in RDP
    assert client.get("/api/devices/aa-bb-cc-77-88-99/rdp?ip=192.168.1.77%0d%0aalternate%20shell:s:cmd.exe").status_code == 400
    # Valid RDP download succeeds
    ok_rdp = client.get("/api/devices/aa-bb-cc-77-88-99/rdp")
    assert ok_rdp.status_code == 200
    assert "full address:s:192.168.1.77" in ok_rdp.text


def test_viewer_cannot_see_snmp_community(client):
    _setup_admin(client)
    assert client.post("/api/settings", json={"snmp_community": "secret_comm"}).status_code == 200
    assert client.get("/api/settings").json()["snmp_community"] == "secret_comm"

    assert client.post("/api/users", json={"username": "v1", "password": "ViewerPass123!", "role": "viewer"}).status_code == 200
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={"username": "v1", "password": "ViewerPass123!"}).status_code == 200
    viewer_settings = client.get("/api/settings").json()
    assert "snmp_community" not in viewer_settings


def test_historical_device_ips_do_not_cause_false_conflicts_or_false_offline(client):
    # Device A had 192.168.1.10 earlier, then moved to 192.168.2.20
    with db.db_conn() as conn:
        conn.execute(
            "INSERT INTO devices (mac_address, hostname, vendor, status, first_seen, last_seen) VALUES (?, ?, ?, 'Online', '2026-01-01 00:00:00', '2026-01-02 00:00:00')",
            ("aa-00-00-00-00-01", "devA", "Dell"),
        )
        conn.execute(
            "INSERT INTO devices (mac_address, hostname, vendor, status, first_seen, last_seen) VALUES (?, ?, ?, 'Online', '2026-01-02 00:00:00', '2026-01-02 00:00:00')",
            ("aa-00-00-00-00-02", "devB", "HP"),
        )
        conn.execute("INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES ('aa-00-00-00-00-01', '192.168.1.10', '2026-01-01 00:00:00')")
        conn.execute("INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES ('aa-00-00-00-00-01', '192.168.2.20', '2026-01-02 00:00:00')")
        conn.execute("INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES ('aa-00-00-00-00-02', '192.168.1.10', '2026-01-02 00:00:00')")

    # No IP conflict because devA's latest IP is 192.168.2.20, not 192.168.1.10
    conflicts = db.detect_ip_conflicts()
    assert conflicts.empty

    # Scanning 192.168.1.0/24 where devB is active should NOT mark devA Offline
    db.upsert_devices(
        [{"mac_address": "aa-00-00-00-00-02", "ip_address": "192.168.1.10", "hostname": "devB", "vendor": "HP"}],
        {"192.168.1.10", "192.168.1.11"},
    )
    idx = db.get_device_index()
    assert idx["by_mac"]["aa-00-00-00-00-01"]["status"] == "Online"


def test_device_index_includes_tags_and_ber_len(client):
    # The client fixture points db.DB_FILE at a temp database; without it this
    # test wrote straight into the operator's real inventory (and failed on CI,
    # where no database exists yet).
    db.upsert_devices(
        [{"mac_address": "aa-11-22-33-44-55", "ip_address": "10.0.0.5", "hostname": "srv1", "vendor": "Dell"}],
        {"10.0.0.5"},
    )
    db.update_device_credentials("aa-11-22-33-44-55", "Srv1", "", "", "", tags="server,prod")
    idx = db.get_device_index()
    assert idx["by_ip"]["10.0.0.5"]["tags"] == "server,prod"

    assert discovery._ber_len(10) == b"\x0a"
    assert discovery._ber_len(200) == b"\x81\xc8"
    assert discovery._ber_len(300) == b"\x82\x01\x2c"


def test_dpapi_roundtrip_and_spa_path_traversal(client):
    enc = crypto.encrypt_secret("MySecret!123")
    assert enc.startswith("dpapi:v1:")
    assert crypto.decrypt_secret(enc) == "MySecret!123"

    # Attempt path traversal against SPA catch-all
    r = client.get("/..\\..\\api.py")
    assert r.status_code in (400, 404)
    assert "FastAPI" not in r.text
