import sqlite3
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

import api
import auth
import config
import db
import remote_actions


@pytest.fixture()
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_api.db"
    monkeypatch.setattr(config, "DB_FILE", test_db)
    monkeypatch.setattr(db, "DB_FILE", test_db)
    monkeypatch.setattr(config, "BASE_DIR", tmp_path)
    monkeypatch.setattr(db, "BASE_DIR", tmp_path)
    # Disable actual OUI gzip loading in fast API tests
    monkeypatch.setattr(db, "load_oui_csv", lambda: None)
    auth._ip_attempts.clear()

    db.init_db()
    with TestClient(api.app) as tc:
        yield tc


def _setup_admin(client: TestClient, username: str = "admin", password: str = "StrongPass123!"):
    res = client.post("/api/auth/setup", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return res.json()


def test_unauthenticated_requests_return_401(client):
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/devices").status_code == 401
    assert client.get("/api/policies").status_code == 401
    assert client.post("/api/scan", json={}).status_code == 401
    assert client.get("/api/auth/me").status_code == 401


def test_initial_setup_and_single_use(client):
    status = client.get("/api/auth/status").json()
    assert status["needs_setup"] is True

    user = _setup_admin(client)
    assert user["username"] == "admin"
    assert user["role"] == "admin"

    status2 = client.get("/api/auth/status").json()
    assert status2["needs_setup"] is False

    # Second setup attempt must be rejected
    res2 = client.post("/api/auth/setup", json={"username": "admin2", "password": "StrongPass123!"})
    assert res2.status_code == 403


def test_login_lockout_and_logout(client):
    _setup_admin(client)
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401

    for _ in range(config.AUTH_MAX_FAILURES):
        r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
        assert r.status_code == 401

    locked = client.post("/api/auth/login", json={"username": "admin", "password": "StrongPass123!"})
    assert locked.status_code == 401
    assert "locked" in locked.json()["detail"].lower()


def test_viewer_blocked_on_mutations_and_credentials(client):
    _setup_admin(client)
    r = client.post("/api/users", json={"username": "viewer1", "password": "ViewerPass123!", "role": "viewer"})
    assert r.status_code == 200

    # Seed one device
    db.upsert_devices(
        [{"mac_address": "aa-bb-cc-dd-ee-ff", "ip_address": "192.168.1.50", "hostname": "pc1", "vendor": "Dell"}],
        {"192.168.1.50"},
    )
    db.update_device_credentials("aa-bb-cc-dd-ee-ff", "PC1", "rdpadmin", "SuperSecret99!", "notes")

    # Log in as viewer
    client.post("/api/auth/logout")
    login_res = client.post("/api/auth/login", json={"username": "viewer1", "password": "ViewerPass123!"})
    assert login_res.status_code == 200
    assert login_res.json()["role"] == "viewer"

    # Read endpoints work, and remote_password is never exposed
    devs = client.get("/api/devices").json()["devices"]
    assert len(devs) == 1
    assert "remote_password" not in devs[0]
    detail = client.get("/api/devices/aa-bb-cc-dd-ee-ff").json()
    assert "remote_password" not in detail["device"]

    # Mutating / admin-only endpoints return 403
    assert client.post("/api/scan", json={}).status_code == 403
    assert client.post("/api/devices/aa-bb-cc-dd-ee-ff/credentials", json={"custom_name": "X"}).status_code == 403
    assert client.post("/api/settings", json={"ping_count": 2}).status_code == 403
    assert client.get("/api/devices/aa-bb-cc-dd-ee-ff/reveal-password").status_code == 403
    assert client.get("/api/export/devices.csv?include_credentials=true").status_code == 403
    assert client.post("/api/policies", json={"ip_address": "192.168.1.50"}).status_code == 403


def test_dpapi_encryption_at_rest_and_admin_reveal(client):
    _setup_admin(client)
    db.upsert_devices(
        [{"mac_address": "11-22-33-44-55-66", "ip_address": "192.168.1.60", "hostname": "srv", "vendor": "HP"}],
        {"192.168.1.60"},
    )
    res = client.post(
        "/api/devices/11-22-33-44-55-66/credentials",
        json={"custom_name": "Server", "remote_user": "root", "remote_password": "MySecretPassword!"},
    )
    assert res.status_code == 200

    # Raw SQLite row must be DPAPI-encrypted
    with sqlite3.connect(config.DB_FILE) as conn:
        raw_pw = conn.execute(
            "SELECT remote_password FROM devices WHERE mac_address = '11-22-33-44-55-66'"
        ).fetchone()[0]
    assert raw_pw.startswith("dpapi:v1:")
    assert "MySecretPassword!" not in raw_pw

    # List & detail never expose password
    devs = client.get("/api/devices").json()["devices"]
    assert "remote_password" not in devs[0]
    assert devs[0]["has_credentials"] is True

    # Admin reveal returns plaintext
    rev = client.get("/api/devices/11-22-33-44-55-66/reveal-password")
    assert rev.status_code == 200
    assert rev.json()["remote_password"] == "MySecretPassword!"

    # CSV export redacts by default, includes when requested by admin
    csv_redacted = client.get("/api/export/devices.csv").text
    assert "MySecretPassword!" not in csv_redacted
    csv_full = client.get("/api/export/devices.csv?include_credentials=true").text
    assert "MySecretPassword!" in csv_full


def test_scan_logs_events_and_notify_toggle(client, monkeypatch):
    _setup_admin(client)
    client.post("/api/settings", json={"notify_new_devices": "on"})

    fake_scan = AsyncMock(
        return_value=(
            [{"mac_address": "aa-11-22-33-44-55", "ip_address": "192.168.1.77", "hostname": "nas", "vendor": "Synology"}],
            [("192.168.1.78", "192.168.1.0/24")],
            ["192.168.1.77", "192.168.1.78"],
        )
    )
    monkeypatch.setattr(api.scanner, "scan_multiple_subnets", fake_scan)

    res = client.post("/api/scan", json={"cidrs": ["192.168.1.0/24"]})
    assert res.status_code == 200
    data = res.json()
    assert data["online_count"] == 1
    assert data["notify"] is True
    assert len(data["diff"]["new_devices"]) == 1

    events = db.get_recent_events(limit=10)
    assert any(events["category"] == "device_new")


def test_tier1_and_tier2_endpoints(client, monkeypatch):
    _setup_admin(client)

    # Readiness & live health
    assert client.get("/api/health/ready").json()["ready"] is True
    live = client.get("/api/health/live").json()
    assert "jobs" in live

    # Seed device
    db.upsert_devices(
        [{"mac_address": "aa-bb-cc-11-22-33", "ip_address": "192.168.1.90", "hostname": "printer1", "vendor": "HP"}],
        {"192.168.1.90"},
    )

    # Port scan baseline + dangerous port alert (Telnet 23)
    async def fake_audit(_ip):
        return {23: ("Telnet", True), 80: ("HTTP", True), 443: ("HTTPS", False)}

    monkeypatch.setattr(api.scanner, "audit_host_ports", fake_audit)
    p1 = client.post("/api/ports/scan", json={"ip": "192.168.1.90"}).json()
    assert p1["baseline"]["audits_count"] == 1
    p2 = client.post("/api/ports/scan", json={"ip": "192.168.1.90"}).json()
    assert p2["baseline"]["audits_count"] == 2
    assert 23 in p2["baseline"]["baseline_ports"]

    # Alerts should contain Telnet 23 alert
    al = client.get("/api/alerts").json()
    assert al["unread_count"] >= 1
    aid = al["alerts"][0]["id"]
    assert client.post(f"/api/alerts/{aid}/snooze", json={"minutes": 30}).status_code == 200
    assert client.post("/api/alerts/ack-all").status_code == 200

    # Analytics
    an = client.get("/api/analytics").json()
    assert an["total_devices"] >= 1

    # Asset lifecycle + quarantine dry-run + approve
    assert client.post(
        "/api/devices/aa-bb-cc-11-22-33/asset",
        json={"owner": "Ops", "location": "Floor 2", "asset_tag": "AST-01", "criticality": "high"},
    ).status_code == 200

    q_res = client.post("/api/devices/aa-bb-cc-11-22-33/quarantine").json()
    assert q_res["ok"] is True
    assert q_res["dry_run"] is True

    app_res = client.post("/api/devices/aa-bb-cc-11-22-33/approve").json()
    assert app_res["ok"] is True

    # Policies CRUD + prune preview
    pol = client.post("/api/policies", json={"ip_address": "192.168.1.90", "port": 23, "apply_now": False}).json()
    assert pol["ok"] is True
    assert len(client.get("/api/policies").json()["policies"]) == 1
    assert client.delete(f"/api/policies/{pol['id']}").status_code == 200

    prev = client.get("/api/maintenance/prune-preview?target=events&days=30").json()
    assert "count" in prev

    # Backup + list backups
    bk = client.post("/api/database/backup")
    assert bk.status_code == 200
    bks = client.get("/api/database/backups")
    assert bks.status_code == 200
    assert len(bks.json()["backups"]) >= 1


def test_remote_actions_url_args_and_credential_fallback():
    # Structured URL
    assert (
        remote_actions.build_target_url(
            url_mode="structured",
            protocol="http",
            target_ip="192.168.1.50",
            target_port=8080,
            path="lab",
        )
        == "http://192.168.1.50:8080/lab"
    )
    assert (
        remote_actions.build_target_url(
            url_mode="structured",
            protocol="https",
            target_ip="10.0.0.5",
            target_port=None,
            path="",
        )
        == "https://10.0.0.5"
    )
    # Custom URL
    assert (
        remote_actions.build_target_url(
            url_mode="custom",
            custom_url="portal.local:8443/exam?id=1",
        )
        == "http://portal.local:8443/exam?id=1"
    )
    assert (
        remote_actions.build_target_url(
            url_mode="custom",
            custom_url="https://portal.local/login",
        )
        == "https://portal.local/login"
    )

    with pytest.raises(ValueError):
        remote_actions.build_target_url(url_mode="custom", custom_url='http://bad"quote')
    with pytest.raises(ValueError):
        remote_actions.build_target_url(url_mode="structured", target_ip="")

    # Browser CLI flags
    assert remote_actions.build_browser_args("chrome", "http://10.0.0.1:8080", "normal", False) == [
        "--new-window",
        "http://10.0.0.1:8080",
    ]
    assert remote_actions.build_browser_args("chrome", "http://10.0.0.1:8080", "kiosk", True) == [
        "--incognito",
        "--kiosk",
        "http://10.0.0.1:8080",
    ]
    assert remote_actions.build_browser_args("edge", "http://10.0.0.1:8080", "fullscreen", True) == [
        "--inprivate",
        "--start-fullscreen",
        "--new-window",
        "http://10.0.0.1:8080",
    ]
    assert remote_actions.build_browser_args("edge", "http://10.0.0.1:8080", "app", False) == [
        "--app=http://10.0.0.1:8080",
    ]
    assert remote_actions.build_browser_args("ie", "http://10.0.0.1:8080", "kiosk", True) == [
        "-private",
        "-k",
        "http://10.0.0.1:8080",
    ]
    assert remote_actions.build_browser_args("ie", "http://10.0.0.1:8080", "normal", False) == [
        "http://10.0.0.1:8080",
    ]

    # Credential fallback resolution
    grp = {"remote_user": "labadmin", "remote_password": "GroupPass!"}
    assert remote_actions.resolve_member_credentials(
        {"remote_user": "pcuser", "remote_password": "PcPass!"}, grp
    ) == ("pcuser", "PcPass!", "device")
    assert remote_actions.resolve_member_credentials(
        {"remote_user": "pcuser", "remote_password": ""}, grp
    ) == ("pcuser", "GroupPass!", "mixed")
    assert remote_actions.resolve_member_credentials(
        {"remote_user": "", "remote_password": ""}, grp
    ) == ("labadmin", "GroupPass!", "group")
    assert remote_actions.resolve_member_credentials(
        {"remote_user": "", "remote_password": ""}, {"remote_user": "", "remote_password": ""}
    ) == ("", "", "none")


def test_pc_groups_crud_dpapi_rbac_and_execution(client, monkeypatch):
    _setup_admin(client)
    assert client.post("/api/users", json={"username": "viewer1", "password": "ViewerPass123!", "role": "viewer"}).status_code == 200

    # Seed two PCs: PC1 has override credentials, PC2 inherits group credentials
    db.upsert_devices(
        [
            {"mac_address": "aa-bb-cc-00-00-01", "ip_address": "192.168.1.101", "hostname": "lab-pc1", "vendor": "Dell"},
            {"mac_address": "aa-bb-cc-00-00-02", "ip_address": "192.168.1.102", "hostname": "lab-pc2", "vendor": "HP"},
        ],
        {"192.168.1.101", "192.168.1.102"},
    )
    db.update_device_credentials("aa-bb-cc-00-00-01", "Lab PC 1", "pc1admin", "Pc1Secret!", "")

    # Create group
    create_res = client.post(
        "/api/groups",
        json={
            "name": "Lab 1",
            "description": "Main exam room",
            "color": "emerald",
            "default_browser": "edge",
            "default_url_mode": "structured",
            "default_protocol": "http",
            "default_target_ip": "192.168.1.50",
            "default_target_port": 8080,
            "default_path": "/exam",
            "default_window_mode": "kiosk",
            "default_incognito": True,
            "default_close_existing": True,
            "default_boot_delay_sec": 8,
            "default_wake_timeout_sec": 90,
            "remote_user": "labadmin",
            "remote_password": "LabGroupPassword!",
            "macs": ["aa-bb-cc-00-00-01", "aa-bb-cc-00-00-02"],
        },
    )
    assert create_res.status_code == 200, create_res.text
    grp = create_res.json()["group"]
    gid = grp["id"]
    assert grp["name"] == "Lab 1"
    assert grp["total_count"] == 2
    assert grp["online_count"] == 2
    assert grp["has_credentials"] is True
    assert "remote_password" not in grp

    # DPAPI encryption at rest in SQLite
    with sqlite3.connect(config.DB_FILE) as conn:
        raw_pw = conn.execute("SELECT remote_password FROM device_groups WHERE id = ?", (gid,)).fetchone()[0]
    assert raw_pw.startswith("dpapi:v1:")
    assert "LabGroupPassword!" not in raw_pw

    # GET /api/groups never leaks password
    listed = client.get("/api/groups").json()["groups"]
    assert len(listed) == 1
    assert "remote_password" not in listed[0]
    for m in listed[0]["members"]:
        assert "remote_password" not in m

    # Admin can reveal group password
    rev = client.get(f"/api/groups/{gid}/reveal-password")
    assert rev.status_code == 200
    assert rev.json()["remote_password"] == "LabGroupPassword!"

    # Setup script contains required Win7 & Win10 commands
    script_res = client.get("/api/groups/setup-script")
    assert script_res.status_code == 200
    script_txt = script_res.json()["script"]
    assert "LocalAccountTokenFilterPolicy" in script_txt
    assert "HiberbootEnabled" in script_txt
    assert "powercfg -deviceenablewake" in script_txt
    assert "Enable-PSRemoting -SkipNetworkProfileCheck -Force" in script_txt
    assert "Enable-PSRemoting -Force" in script_txt
    assert "winrm quickconfig" in script_txt

    # Mock WoL and remote launch for group execution tests
    wol_calls = []
    monkeypatch.setattr(
        remote_actions.scanner,
        "send_wake_on_lan",
        lambda mac, broadcast_ip="255.255.255.255", port=9: wol_calls.append((mac, broadcast_ip, port)) or True,
    )
    wol_res = client.post(f"/api/groups/{gid}/wol", json={})
    assert wol_res.status_code == 200
    assert wol_res.json()["sent_count"] == 2
    assert any(b == "255.255.255.255" for _, b, _ in wol_calls)
    assert any(b == "192.168.1.255" for _, b, _ in wol_calls)

    launch_calls = []

    async def fake_launch(ip, user, pw, **kwargs):
        launch_calls.append((ip, user, pw, kwargs))
        return {"ok": True, "message": f"OK:taskcom:{user}"}

    monkeypatch.setattr(remote_actions, "launch_browser_on_host", fake_launch)

    # Launch with saved group defaults (Edge + http://192.168.1.50:8080/exam + kiosk)
    l_res = client.post(f"/api/groups/{gid}/launch-browser", json={})
    assert l_res.status_code == 200
    l_data = l_res.json()
    assert l_data["succeeded"] == 2
    assert l_data["target_url"] == "http://192.168.1.50:8080/exam"
    assert l_data["browser"] == "edge"
    by_ip = {c[0]: c for c in launch_calls}
    assert by_ip["192.168.1.101"][1:3] == ("pc1admin", "Pc1Secret!")
    assert by_ip["192.168.1.102"][1:3] == ("labadmin", "LabGroupPassword!")

    # Per-PC async Wake & Launch (mock ping so PC1 responds immediately and PC2 responds on 2nd check)
    ping_counts = {"192.168.1.101": 0, "192.168.1.102": 0}

    async def fake_ping(ip, timeout_ms=1000):
        ping_counts[ip] = ping_counts.get(ip, 0) + 1
        if ip == "192.168.1.101":
            return True
        return ping_counts[ip] >= 2

    monkeypatch.setattr(remote_actions, "_ping_once", fake_ping)
    launch_calls.clear()
    wal_res = client.post(
        f"/api/groups/{gid}/wake-and-launch",
        json={
            "browser": "chrome",
            "url_mode": "custom",
            "custom_url": "https://portal.school.local/quiz",
            "boot_delay_sec": 0,
            "wake_timeout_sec": 15,
        },
    )
    assert wal_res.status_code == 200
    wal_data = wal_res.json()
    assert wal_data["succeeded"] == 2
    assert wal_data["browser"] == "chrome"
    assert wal_data["target_url"] == "https://portal.school.local/quiz"

    # Single-device launch endpoint with group_id fallback
    single_res = client.post(
        "/api/devices/aa-bb-cc-00-00-02/launch-browser",
        json={
            "browser": "chrome",
            "url_mode": "structured",
            "target_ip": "192.168.1.60",
            "target_port": 3000,
            "group_id": gid,
        },
    )
    assert single_res.status_code == 200
    assert single_res.json()["credential_source"] == "group"
    assert single_res.json()["target_url"] == "http://192.168.1.60:3000"

    # Sleep group endpoint (mock sleep_host)
    sleep_calls = []

    async def fake_sleep(ip, user, pw, **kwargs):
        sleep_calls.append((ip, user, pw))
        return {"ok": True, "message": "OK:sleeping:taskcom"}

    monkeypatch.setattr(remote_actions, "sleep_host", fake_sleep)
    slp_res = client.post(f"/api/groups/{gid}/sleep", json={})
    assert slp_res.status_code == 200
    assert slp_res.json()["succeeded"] == 2
    assert {c[:3] for c in sleep_calls} == {
        ("192.168.1.101", "pc1admin", "Pc1Secret!"),
        ("192.168.1.102", "labadmin", "LabGroupPassword!"),
    }

    # Shutdown group endpoint (mock shutdown_host)
    shutdown_calls = []

    async def fake_shutdown(ip, user, pw, **kwargs):
        shutdown_calls.append((ip, user, pw))
        return {"ok": True, "message": "OK:shutting-down"}

    monkeypatch.setattr(remote_actions, "shutdown_host", fake_shutdown)
    sd_res = client.post(f"/api/groups/{gid}/shutdown", json={})
    assert sd_res.status_code == 200
    assert sd_res.json()["succeeded"] == 2
    assert {c[:3] for c in shutdown_calls} == {
        ("192.168.1.101", "pc1admin", "Pc1Secret!"),
        ("192.168.1.102", "labadmin", "LabGroupPassword!"),
    }

    # Update group preserving existing password when remote_password is omitted/null
    upd_res = client.put(
        f"/api/groups/{gid}",
        json={
            "name": "Lab 1 Updated",
            "default_browser": "chrome",
            "default_target_ip": "192.168.1.77",
            "default_target_port": 9000,
            "remote_user": "labadmin",
            "remote_password": None,
            "macs": ["aa-bb-cc-00-00-01"],
        },
    )
    assert upd_res.status_code == 200
    assert upd_res.json()["group"]["name"] == "Lab 1 Updated"
    assert upd_res.json()["group"]["total_count"] == 1
    assert client.get(f"/api/groups/{gid}/reveal-password").json()["remote_password"] == "LabGroupPassword!"

    # Viewer role RBAC checks
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={"username": "viewer1", "password": "ViewerPass123!"}).status_code == 200
    assert client.get("/api/groups").status_code == 200
    assert client.get("/api/groups/setup-script").status_code == 200
    assert client.post("/api/groups/add-user-script", json={"username": "netpulse", "password": "TestPass123!"}).status_code == 403
    assert client.post("/api/groups", json={"name": "Nope"}).status_code == 403
    assert client.put(f"/api/groups/{gid}", json={"name": "Nope"}).status_code == 403
    assert client.delete(f"/api/groups/{gid}").status_code == 403
    assert client.get(f"/api/groups/{gid}/reveal-password").status_code == 403
    assert client.post(f"/api/groups/{gid}/wol", json={}).status_code == 403
    assert client.post(f"/api/groups/{gid}/sleep", json={}).status_code == 403
    assert client.post(f"/api/groups/{gid}/shutdown", json={}).status_code == 403
    assert client.post(f"/api/groups/{gid}/launch-browser", json={}).status_code == 403
    assert client.post(f"/api/groups/{gid}/wake-and-launch", json={}).status_code == 403
    assert client.post(
        "/api/devices/aa-bb-cc-00-00-02/launch-browser",
        json={"target_ip": "192.168.1.50"},
    ).status_code == 403

    # Log back in as admin and delete group
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={"username": "admin", "password": "StrongPass123!"}).status_code == 200
    add_user_res = client.post(
        "/api/groups/add-user-script",
        json={"username": "netpulse", "password": "LabPass123!", "hide_from_login": True},
    )
    assert add_user_res.status_code == 200
    add_bat = add_user_res.json()["script"]
    assert 'net user "netpulse" "LabPass123!" /add /Y' in add_bat
    assert "S-1-5-32-544" in add_bat
    assert "SpecialAccounts\\UserList" in add_bat
    assert client.post(
        "/api/groups/add-user-script",
        json={"username": "bad user", "password": "LabPass123!"},
    ).status_code == 400
    assert client.delete(f"/api/groups/{gid}").status_code == 200
    assert client.get("/api/groups").json()["groups"] == []


def test_launch_browser_on_host_requires_ok_and_uses_encoded_command(monkeypatch):
    import asyncio as _asyncio

    recorded_cmds = []

    class _FakeProc:
        def __init__(self, rc, stdout_b, stderr_b=b""):
            self.returncode = rc
            self._stdout = stdout_b
            self._stderr = stderr_b

        async def communicate(self):
            return self._stdout, self._stderr

    def make_exec(rc, stdout_b, stderr_b=b""):
        async def _fake_exec(*args, **kwargs):
            recorded_cmds.append(args)
            return _FakeProc(rc, stdout_b, stderr_b)

        return _fake_exec

    # 1. Empty stdout with rc=0 must fail (never report false-positive success)
    monkeypatch.setattr(_asyncio, "create_subprocess_exec", make_exec(0, b"", b""))
    res_empty = _asyncio.run(
        remote_actions.launch_browser_on_host(
            "192.168.1.93", "ahmed-admin", "secret", browser="chrome", url="http://192.168.1.93:3000"
        )
    )
    assert res_empty["ok"] is False
    assert "without OK confirmation" in res_empty["message"]
    assert "-EncodedCommand" in recorded_cmds[-1]
    assert "-Command" not in recorded_cmds[-1]

    # 2. ERR: output must fail and strip ERR: prefix
    monkeypatch.setattr(
        _asyncio,
        "create_subprocess_exec",
        make_exec(1, b"ERR:WinRM port 5985 is closed on 192.168.1.93\r\n", b""),
    )
    res_err = _asyncio.run(
        remote_actions.launch_browser_on_host(
            "192.168.1.93", "ahmed-admin", "secret", browser="chrome", url="http://192.168.1.93:3000"
        )
    )
    assert res_err["ok"] is False
    assert "5985 is closed" in res_err["message"]

    # 3. OK: output with rc=0 succeeds
    monkeypatch.setattr(
        _asyncio,
        "create_subprocess_exec",
        make_exec(0, b"OK:taskcom:Usef-PC\\ahmed\r\n", b""),
    )
    res_ok = _asyncio.run(
        remote_actions.launch_browser_on_host(
            "192.168.1.93", "ahmed-admin", "secret", browser="chrome", url="http://192.168.1.93:3000"
        )
    )
    assert res_ok["ok"] is True
    assert "OK:taskcom" in res_ok["message"]

    # Setup script includes Public->Private network profile fix and 5985 listener verification
    bat = remote_actions.generate_target_setup_bat()
    assert "NetworkList\\Profiles" in bat
    assert "Address=*+Transport=HTTP" in bat
    assert ":5985" in bat


def test_device_wol_sends_every_broadcast_on_every_port(client, monkeypatch):
    _setup_admin(client)
    calls = []
    monkeypatch.setattr(
        remote_actions.scanner,
        "get_local_ipv4_broadcasts",
        lambda refresh=False: ["255.255.255.255", "192.168.1.255"],
    )
    monkeypatch.setattr(
        remote_actions.scanner,
        "get_local_ipv4_subnets",
        lambda refresh=False: [("192.168.1.100", 24, "192.168.1.255")],
    )
    monkeypatch.setattr(
        remote_actions.scanner,
        "send_wake_on_lan",
        lambda mac, broadcast_ip="255.255.255.255", port=9: calls.append((broadcast_ip, port)) or True,
    )

    res = client.post("/api/devices/aa-bb-cc-dd-ee-ff/wol")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is True
    assert body["mac"] == "aa-bb-cc-dd-ee-ff"
    assert "192.168.1.255" in body["broadcasts"]
    assert body["ports"] == [9, 7]
    assert ("192.168.1.255", 7) in calls
    assert ("255.255.255.255", 9) in calls


def test_device_wol_rejects_an_unusable_mac(client, monkeypatch):
    _setup_admin(client)
    monkeypatch.setattr(remote_actions.scanner, "get_local_ipv4_broadcasts", lambda refresh=False: ["255.255.255.255"])
    monkeypatch.setattr(remote_actions.scanner, "get_local_ipv4_subnets", lambda refresh=False: [])
    res = client.post("/api/devices/not-a-mac/wol")
    assert res.status_code == 400
    assert "Wake-on-LAN" in res.json()["detail"]


def test_wol_diagnose_lists_local_broadcasts(client, monkeypatch):
    _setup_admin(client)
    monkeypatch.setattr(
        remote_actions.scanner,
        "get_local_ipv4_subnets",
        lambda refresh=False: [("1.55.2.89", 16, "1.55.255.255")],
    )
    res = client.get("/api/wol/diagnose")
    assert res.status_code == 200
    body = res.json()
    assert body["subnets"] == [{"ip": "1.55.2.89", "prefix": 16, "broadcast": "1.55.255.255"}]
    assert "1.55.255.255" in body["broadcasts"]
