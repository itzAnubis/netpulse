import auth
import db


def test_hash_and_verify_roundtrip():
    digest, salt, iterations = auth.hash_password("correct horse battery staple")
    assert auth.verify_password("correct horse battery staple", digest, salt, iterations)
    assert not auth.verify_password("wrong password", digest, salt, iterations)


def test_hashes_are_salted():
    first, _, _ = auth.hash_password("same-password")
    second, _, _ = auth.hash_password("same-password")
    assert first != second


def test_short_password_rejected():
    ok, _ = auth.validate_password("short")
    assert not ok


def test_reasonable_password_accepted():
    ok, message = auth.validate_password("a-long-local-password")
    assert ok
    assert message == ""


def test_create_and_authenticate_user(tmp_path, monkeypatch):
    test_db = tmp_path / "test.db"
    monkeypatch.setattr(db, "DB_FILE", test_db)
    monkeypatch.setattr(auth, "DB_FILE", test_db)
    monkeypatch.setattr(db, "load_oui_csv", lambda: 0)
    db.init_db()

    ok, message = auth.create_user("testadmin", "a-long-local-password", "admin")
    assert ok, message

    ok, message, user = auth.authenticate("testadmin", "a-long-local-password")
    assert ok, message
    assert user == {"username": "testadmin", "role": "admin"}

    ok, _, user = auth.authenticate("testadmin", "wrong-password")
    assert not ok
    assert user is None

    assert auth.has_users()
    assert [u["username"] for u in auth.list_users()] == ["testadmin"]


def test_lockout_after_repeated_failures(tmp_path, monkeypatch):
    test_db = tmp_path / "test-lockout.db"
    monkeypatch.setattr(db, "DB_FILE", test_db)
    monkeypatch.setattr(auth, "DB_FILE", test_db)
    monkeypatch.setattr(db, "load_oui_csv", lambda: 0)
    db.init_db()

    ok, message = auth.create_user("lockuser", "a-long-local-password", "viewer")
    assert ok, message

    for _ in range(5):
        ok, _, _ = auth.authenticate("lockuser", "wrong-password")
        assert not ok

    ok, message, user = auth.authenticate("lockuser", "a-long-local-password")
    assert not ok
    assert "Too many" in message
    assert user is None
