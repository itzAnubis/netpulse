"""Offline local authentication and session management for NetPulse.

Uses PBKDF2-HMAC-SHA256 in the SQLite `users` table, lockout tracking in
`login_attempts`, and HttpOnly session tokens hashed into `sessions`.
"""

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from fastapi import Depends, HTTPException, Request

import config

SESSION_COOKIE_NAME = "netpulse_session"
PBKDF2_ITERATIONS = 260_000
VALID_ROLES = {"admin", "viewer"}
_DUMMY_SALT_HEX = "00" * 16
_LAST_SEEN_THROTTLE_SEC = 60

_ip_lock = threading.Lock()
_ip_attempts: Dict[str, List[float]] = {}
_IP_WINDOW_SEC = 300
_IP_MAX_ATTEMPTS = 20


def _open_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_FILE, timeout=10)
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def _now_str(dt: Optional[datetime] = None) -> str:
    return (dt or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")


def _parse_ts(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        return datetime.strptime(val, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _hash_password(password: str, salt_hex: Optional[str] = None, iterations: int = PBKDF2_ITERATIONS) -> Tuple[str, str, int]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return dk.hex(), salt.hex(), iterations


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def check_ip_throttle(ip: str) -> bool:
    """Return True if the IP is allowed to attempt login, False if throttled."""
    now = time.monotonic()
    with _ip_lock:
        # Evict expired entries periodically to prevent unbounded memory growth
        if len(_ip_attempts) > 128:
            stale = [
                k for k, ts_list in _ip_attempts.items()
                if not any(now - t < _IP_WINDOW_SEC for t in ts_list)
            ]
            for k in stale:
                _ip_attempts.pop(k, None)

        recent = [t for t in _ip_attempts.get(ip, []) if now - t < _IP_WINDOW_SEC]
        if len(recent) >= _IP_MAX_ATTEMPTS:
            _ip_attempts[ip] = recent
            return False
        recent.append(now)
        _ip_attempts[ip] = recent
        return True


def has_any_users() -> bool:
    with closing(_open_conn()) as conn:
        row = conn.execute("SELECT COUNT(*) FROM users").fetchone()
    return bool(row and row[0] > 0)


def validate_password_strength(password: str) -> Tuple[bool, str]:
    if not password or len(password) < config.AUTH_MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {config.AUTH_MIN_PASSWORD_LENGTH} characters."
    return True, ""


def create_user(username: str, password: str, role: str = "viewer") -> Tuple[bool, str]:
    clean_user = (username or "").strip().lower()
    if not clean_user or len(clean_user) < 2:
        return False, "Username must be at least 2 characters."
    if role not in VALID_ROLES:
        return False, "Role must be 'admin' or 'viewer'."
    ok, msg = validate_password_strength(password)
    if not ok:
        return False, msg

    pw_hash, salt_hex, iterations = _hash_password(password)
    now = _now_str()
    try:
        with closing(_open_conn()) as conn:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, salt, iterations, role, disabled, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (clean_user, pw_hash, salt_hex, iterations, role, now),
            )
            conn.commit()
    except sqlite3.IntegrityError:
        return False, f"User '{clean_user}' already exists."
    return True, clean_user


def list_users() -> List[Dict[str, Any]]:
    with closing(_open_conn()) as conn:
        rows = conn.execute(
            "SELECT username, role, disabled, created_at, last_login FROM users ORDER BY username ASC"
        ).fetchall()
    return [
        {
            "username": r[0],
            "role": r[1],
            "disabled": bool(r[2]),
            "created_at": r[3],
            "last_login": r[4],
        }
        for r in rows
    ]


def set_user_disabled(username: str, disabled: bool) -> bool:
    clean_user = (username or "").strip().lower()
    with closing(_open_conn()) as conn:
        cur = conn.execute(
            "UPDATE users SET disabled = ? WHERE username = ?",
            (1 if disabled else 0, clean_user),
        )
        if disabled:
            conn.execute("DELETE FROM sessions WHERE username = ?", (clean_user,))
        conn.commit()
        return cur.rowcount > 0


def set_user_role(username: str, role: str) -> Tuple[bool, str]:
    if role not in VALID_ROLES:
        return False, "Role must be 'admin' or 'viewer'."
    clean_user = (username or "").strip().lower()
    with closing(_open_conn()) as conn:
        cur = conn.execute(
            "UPDATE users SET role = ? WHERE username = ?",
            (role, clean_user),
        )
        conn.execute("UPDATE sessions SET role = ? WHERE username = ?", (role, clean_user))
        conn.commit()
        if cur.rowcount == 0:
            return False, "User not found."
    return True, ""


def reset_user_password(username: str, new_password: str) -> Tuple[bool, str]:
    ok, msg = validate_password_strength(new_password)
    if not ok:
        return False, msg
    clean_user = (username or "").strip().lower()
    pw_hash, salt_hex, iterations = _hash_password(new_password)
    with closing(_open_conn()) as conn:
        cur = conn.execute(
            "UPDATE users SET password_hash = ?, salt = ?, iterations = ? WHERE username = ?",
            (pw_hash, salt_hex, iterations, clean_user),
        )
        conn.execute("DELETE FROM sessions WHERE username = ?", (clean_user,))
        conn.commit()
        if cur.rowcount == 0:
            return False, "User not found."
    return True, ""


def delete_user(username: str) -> bool:
    clean_user = (username or "").strip().lower()
    with closing(_open_conn()) as conn:
        conn.execute("DELETE FROM sessions WHERE username = ?", (clean_user,))
        cur = conn.execute("DELETE FROM users WHERE username = ?", (clean_user,))
        conn.commit()
        return cur.rowcount > 0


def authenticate_user(username: str, password: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """Verify credentials, enforce lockout, and return (user_dict, error_message)."""
    clean_user = (username or "").strip().lower()
    if not clean_user or not password:
        return None, "Username and password are required."

    now_dt = datetime.now()
    now = _now_str(now_dt)

    with closing(_open_conn()) as conn:
        att = conn.execute(
            "SELECT failures, locked_until FROM login_attempts WHERE username = ?",
            (clean_user,),
        ).fetchone()
        if att:
            locked_dt = _parse_ts(att[1])
            if locked_dt and locked_dt > now_dt:
                mins = max(1, int((locked_dt - now_dt).total_seconds() // 60) + 1)
                return None, f"Account temporarily locked. Try again in {mins} minute(s)."

        row = conn.execute(
            "SELECT username, password_hash, salt, iterations, role, disabled FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()

        valid = False
        if row and not row[5]:
            computed_hash, _, _ = _hash_password(password, salt_hex=row[2], iterations=int(row[3]))
            valid = hmac.compare_digest(computed_hash, row[1])
        else:
            # Constant-time mitigation: still run PBKDF2 when user is missing or disabled
            _hash_password(password, salt_hex=_DUMMY_SALT_HEX, iterations=PBKDF2_ITERATIONS)

        if not valid:
            failures = (att[0] if att else 0) + 1
            locked_until = None
            if failures >= config.AUTH_MAX_FAILURES:
                locked_until = _now_str(now_dt + timedelta(minutes=config.AUTH_LOCKOUT_MINUTES))
            conn.execute(
                """
                INSERT INTO login_attempts (username, failures, locked_until, last_failure)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    failures = excluded.failures,
                    locked_until = excluded.locked_until,
                    last_failure = excluded.last_failure
                """,
                (clean_user, failures, locked_until, now),
            )
            conn.commit()
            return None, "Invalid username or password."

        conn.execute("DELETE FROM login_attempts WHERE username = ?", (clean_user,))
        conn.execute("UPDATE users SET last_login = ? WHERE username = ?", (now, clean_user))
        conn.commit()

        return {"username": row[0], "role": row[4]}, ""


def create_session(username: str, role: str, ip_address: str = "") -> str:
    token = secrets.token_urlsafe(32)
    token_hash = _hash_token(token)
    now_dt = datetime.now()
    now = _now_str(now_dt)
    expires_at = _now_str(now_dt + timedelta(hours=config.AUTH_SESSION_MAX_HOURS))

    with closing(_open_conn()) as conn:
        conn.execute(
            """
            INSERT INTO sessions (token_hash, username, role, created_at, last_seen, expires_at, ip_address)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (token_hash, username, role, now, now, expires_at, ip_address),
        )
        conn.commit()
    return token


def validate_session(token: str) -> Optional[Dict[str, str]]:
    if not token:
        return None
    token_hash = _hash_token(token)
    now_dt = datetime.now()
    now = _now_str(now_dt)

    with closing(_open_conn()) as conn:
        row = conn.execute(
            """
            SELECT s.token_hash, s.username, u.role, s.last_seen, s.expires_at, u.disabled
            FROM sessions s
            JOIN users u ON u.username = s.username
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if not row:
            return None

        stored_hash, username, role, last_seen_str, expires_str, disabled = row
        if not hmac.compare_digest(stored_hash, token_hash) or disabled:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
            return None

        expires_dt = _parse_ts(expires_str)
        last_seen_dt = _parse_ts(last_seen_str)
        if not expires_dt or expires_dt <= now_dt:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
            return None

        if last_seen_dt and (now_dt - last_seen_dt) > timedelta(minutes=config.AUTH_SESSION_TIMEOUT_MINUTES):
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
            return None

        if not last_seen_dt or (now_dt - last_seen_dt).total_seconds() >= _LAST_SEEN_THROTTLE_SEC:
            conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, token_hash))
            conn.commit()

    return {"username": username, "role": role}


def delete_session(token: str) -> None:
    if not token:
        return
    token_hash = _hash_token(token)
    with closing(_open_conn()) as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        conn.commit()


def require_user(request: Request) -> Dict[str, str]:
    token = request.cookies.get(SESSION_COOKIE_NAME, "")
    user = validate_session(token)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def require_admin(user: Dict[str, str] = Depends(require_user)) -> Dict[str, str]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return user
