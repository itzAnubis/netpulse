"""Offline local authentication (no OIDC, no internet calls).

Passwords are stored as PBKDF2-HMAC-SHA256 hashes with a per-user salt.
"""

import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

import streamlit as st

from config import (
    AUTH_LOCKOUT_MINUTES,
    AUTH_MAX_FAILURES,
    AUTH_MIN_PASSWORD_LENGTH,
    AUTH_SESSION_MAX_HOURS,
    AUTH_SESSION_TIMEOUT_MINUTES,
    DB_FILE,
)
from db import log_event

PBKDF2_ITERATIONS = 260_000
SESSION_USER_KEY = "auth_user"
SESSION_ACTIVITY_KEY = "auth_last_activity"
SESSION_LOGIN_KEY = "auth_login_at"
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


def _connect() -> sqlite3.Connection:
    return sqlite3.connect(DB_FILE, timeout=10)


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def hash_password(password: str, salt_hex: Optional[str] = None, iterations: int = PBKDF2_ITERATIONS) -> Tuple[str, str, int]:
    salt_hex = salt_hex or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iterations
    )
    return digest.hex(), salt_hex, iterations


def verify_password(password: str, expected_hash: str, salt_hex: str, iterations: int) -> bool:
    actual, _, _ = hash_password(password, salt_hex, iterations)
    return hmac.compare_digest(actual, expected_hash)


def validate_password(password: str) -> Tuple[bool, str]:
    if len(password) < AUTH_MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {AUTH_MIN_PASSWORD_LENGTH} characters."
    if password.lower() in {"password", "12345678", "admin123"}:
        return False, "Choose a less predictable password."
    return True, ""


def has_users() -> bool:
    try:
        with _connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0
    except sqlite3.Error:
        return False


def list_users() -> List[Dict[str, object]]:
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT username, role, disabled, created_at, last_login FROM users ORDER BY username"
        ).fetchall()
        return [dict(row) for row in rows]


def create_user(username: str, password: str, role: str = "viewer") -> Tuple[bool, str]:
    username = username.strip().lower()
    if not USERNAME_RE.match(username):
        return False, "Username must be 3-32 characters (letters, numbers, dot, dash, underscore)."
    if role not in ("admin", "viewer"):
        return False, "Invalid role."
    ok, message = validate_password(password)
    if not ok:
        return False, message

    password_hash, salt_hex, iterations = hash_password(password)
    try:
        with _connect() as conn:
            conn.execute(
                """
                INSERT INTO users
                    (username, password_hash, salt, iterations, role, disabled, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (username, password_hash, salt_hex, iterations, role, _now_str()),
            )
            conn.commit()
    except sqlite3.IntegrityError:
        return False, "That username already exists."
    log_event("info", "auth", f"User '{username}' created with role '{role}'.")
    return True, ""


def _get_user(username: str) -> Optional[Dict[str, object]]:
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None


def _get_attempts(username: str) -> Dict[str, object]:
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM login_attempts WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else {"username": username, "failures": 0, "locked_until": None}


def _is_locked(username: str) -> Tuple[bool, str]:
    attempts = _get_attempts(username)
    locked_until = attempts.get("locked_until")
    if locked_until:
        try:
            until = datetime.strptime(str(locked_until), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return False, ""
        if until > datetime.now():
            seconds = int((until - datetime.now()).total_seconds())
            return True, f"Too many failed attempts. Try again in {max(1, seconds // 60)} minute(s)."
    return False, ""


def _record_failure(username: str) -> None:
    attempts = _get_attempts(username)
    failures = int(attempts.get("failures") or 0) + 1
    locked_until = None
    if failures >= AUTH_MAX_FAILURES:
        locked_until = (datetime.now() + timedelta(minutes=AUTH_LOCKOUT_MINUTES)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO login_attempts (username, failures, locked_until, last_failure)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                failures = excluded.failures,
                locked_until = excluded.locked_until,
                last_failure = excluded.last_failure
            """,
            (username, failures, locked_until, _now_str()),
        )
        conn.commit()


def _clear_failures(username: str) -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM login_attempts WHERE username = ?", (username,))
        conn.commit()


def authenticate(username: str, password: str) -> Tuple[bool, str, Optional[Dict[str, object]]]:
    username = username.strip().lower()
    if not username or not password:
        return False, "Enter both username and password.", None

    locked, lock_message = _is_locked(username)
    if locked:
        return False, lock_message, None

    user = _get_user(username)
    if not user:
        log_event("warning", "auth", f"Failed login for unknown user '{username}'.")
        return False, "Invalid username or password.", None
    if int(user.get("disabled") or 0):
        log_event("warning", "auth", f"Failed login for disabled user '{username}'.")
        return False, "Invalid username or password.", None

    if not verify_password(
        password,
        str(user["password_hash"]),
        str(user["salt"]),
        int(user["iterations"]),
    ):
        _record_failure(username)
        log_event("warning", "auth", f"Failed login for '{username}'.")
        return False, "Invalid username or password.", None

    _clear_failures(username)
    with _connect() as conn:
        conn.execute(
            "UPDATE users SET last_login = ? WHERE username = ?", (_now_str(), username)
        )
        conn.commit()

    session_user = {"username": username, "role": str(user["role"])}
    log_event("info", "auth", f"User '{username}' logged in.")
    return True, "", session_user


def current_user() -> Optional[Dict[str, object]]:
    user = st.session_state.get(SESSION_USER_KEY)
    return user if isinstance(user, dict) and user.get("username") else None


def is_admin() -> bool:
    user = current_user()
    return bool(user and user.get("role") == "admin")


def touch_session() -> bool:
    """Checks the idle/absolute timeout and refreshes the activity timestamp."""
    user = current_user()
    if not user:
        return False
    now = time.time()
    login_at = float(st.session_state.get(SESSION_LOGIN_KEY) or 0)
    if login_at and (now - login_at) > AUTH_SESSION_MAX_HOURS * 3600:
        logout()
        return False
    last = float(st.session_state.get(SESSION_ACTIVITY_KEY) or 0)
    if last and (now - last) > AUTH_SESSION_TIMEOUT_MINUTES * 60:
        logout()
        return False
    st.session_state[SESSION_ACTIVITY_KEY] = now
    return True


def logout() -> None:
    st.session_state.pop(SESSION_USER_KEY, None)
    st.session_state.pop(SESSION_ACTIVITY_KEY, None)
    st.session_state.pop(SESSION_LOGIN_KEY, None)


def _login_success(user: Dict[str, object]) -> None:
    st.session_state[SESSION_USER_KEY] = user
    st.session_state[SESSION_ACTIVITY_KEY] = time.time()
    st.session_state[SESSION_LOGIN_KEY] = time.time()


def _render_setup() -> None:
    st.title("🔐 First-Run Setup")
    st.caption(
        "Create the local administrator account. No internet connection is used. "
        "Do this before exposing the dashboard to other LAN devices."
    )
    _, center, _ = st.columns([1, 2, 1])
    with center:
        with st.form("first_run_setup"):
            username = st.text_input("Admin username", value="admin")
            password = st.text_input("Admin password", type="password")
            confirm = st.text_input("Confirm password", type="password")
            submitted = st.form_submit_button("Create administrator", type="primary", use_container_width=True)
        if submitted:
            if password != confirm:
                st.error("Passwords do not match.")
            else:
                ok, message = create_user(username, password, role="admin")
                if not ok:
                    st.error(message)
                else:
                    success, auth_message, user = authenticate(username, password)
                    if success and user:
                        _login_success(user)
                        st.rerun()
                    else:
                        st.error(auth_message)


def _render_login() -> None:
    st.title("🔐 Network Inventory Login")
    st.caption("Local accounts only. The app works entirely offline.")
    _, center, _ = st.columns([1, 2, 1])
    with center:
        with st.form("login_form"):
            username = st.text_input("Username", autocomplete="username")
            password = st.text_input("Password", type="password", autocomplete="current-password")
            submitted = st.form_submit_button("Sign in", type="primary", use_container_width=True)
        if submitted:
            ok, message, user = authenticate(username, password)
            if ok and user:
                _login_success(user)
                st.rerun()
            else:
                st.error(message)


def require_login() -> Dict[str, object]:
    """Renders login/setup and stops the app until a valid session exists."""
    user = current_user()
    if user and touch_session():
        return user

    if not has_users():
        _render_setup()
    else:
        _render_login()
    st.stop()


def change_password(username: str, current_password: str, new_password: str) -> Tuple[bool, str]:
    user = _get_user(username)
    if not user:
        return False, "User not found."
    if not verify_password(
        current_password,
        str(user["password_hash"]),
        str(user["salt"]),
        int(user["iterations"]),
    ):
        return False, "Current password is incorrect."

    ok, message = validate_password(new_password)
    if not ok:
        return False, message

    password_hash, salt_hex, iterations = hash_password(new_password)
    with _connect() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, salt = ?, iterations = ? WHERE username = ?",
            (password_hash, salt_hex, iterations, username),
        )
        conn.commit()
    log_event("info", "auth", f"Password changed for '{username}'.")
    return True, ""


def admin_reset_password(username: str, new_password: str) -> Tuple[bool, str]:
    ok, message = validate_password(new_password)
    if not ok:
        return False, message
    if not _get_user(username):
        return False, "User not found."

    password_hash, salt_hex, iterations = hash_password(new_password)
    with _connect() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, salt = ?, iterations = ? WHERE username = ?",
            (password_hash, salt_hex, iterations, username),
        )
        conn.commit()
    log_event("info", "auth", f"Password reset for '{username}'.")
    return True, ""


def set_user_disabled(username: str, disabled: bool) -> Tuple[bool, str]:
    if not _get_user(username):
        return False, "User not found."
    with _connect() as conn:
        conn.execute(
            "UPDATE users SET disabled = ? WHERE username = ?",
            (1 if disabled else 0, username),
        )
        conn.commit()
    state = "disabled" if disabled else "enabled"
    log_event("info", "auth", f"User '{username}' {state}.")
    return True, ""
