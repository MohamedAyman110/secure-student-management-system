"""Passwords, sessions and TOTP.

- bcrypt cost 12, per-user salt, constant-time comparison.
- Session id: 256 bits from secrets, stored only as SHA-256, rotated on login.
- Cookie: HttpOnly, Secure, SameSite=Lax.
- TOTP: 30-second step, +/- one step window, five attempts per challenge.
"""
import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

import bcrypt
import pyotp
from flask import g, request

from .. import config
from ..db import get_db, query
from .crypto import decrypt
from .errors import ApiError

_DUMMY_HASH = None


def _iso(dt: datetime) -> str:
    """UTC timestamp in the same shape SQLite's strftime('%Y-%m-%dT%H:%M:%fZ') writes."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _parse(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"),
                         bcrypt.gensalt(rounds=config.BCRYPT_ROUNDS)).decode("utf-8")


def verify_password(password: str, stored: str | None) -> bool:
    global _DUMMY_HASH
    if not stored:
        # Spend the same time on an unknown account so timing leaks nothing.
        if _DUMMY_HASH is None:
            _DUMMY_HASH = bcrypt.hashpw(b"not-a-real-password",
                                        bcrypt.gensalt(rounds=config.BCRYPT_ROUNDS))
        bcrypt.checkpw(password.encode("utf-8"), _DUMMY_HASH)
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored.encode("utf-8"))
    except ValueError:
        return False


# ----------------------------------------------------------------- sessions
def _sid_hash(sid: str) -> str:
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()


def create_session(user_id: int, ip: str, user_agent: str) -> tuple[str, str]:
    sid = secrets.token_urlsafe(32)          # 256 bits of entropy
    csrf = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    db = get_db()
    db.execute(
        """INSERT INTO sessions
           (sid_hash, user_id, csrf_token, ip, user_agent, created_at, last_seen, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (_sid_hash(sid), user_id, csrf, ip, (user_agent or "")[:200],
         _iso(now), _iso(now),
         _iso(now + timedelta(hours=config.SESSION_ABSOLUTE_HOURS))))
    db.execute("DELETE FROM sessions WHERE expires_at < ?", (_iso(now),))
    db.commit()
    return sid, csrf


def rotate_session(user_id: int, ip: str, user_agent: str, old_sid: str | None) -> tuple[str, str]:
    """A new id at every login: a fixed session id cannot be replayed."""
    if old_sid:
        destroy_session(old_sid)
    return create_session(user_id, ip, user_agent)


def destroy_session(sid: str | None) -> None:
    if not sid:
        return
    db = get_db()
    db.execute("UPDATE sessions SET revoked = 1 WHERE sid_hash = ?", (_sid_hash(sid),))
    db.commit()


def load_session():
    """Return (user, session) for the current cookie, or (None, None)."""
    if "current_user" in g:
        return g.current_user, g.current_session
    g.current_user, g.current_session = None, None
    sid = request.cookies.get(config.Config.SESSION_COOKIE_NAME)
    if not sid:
        return None, None
    row = query("SELECT * FROM sessions WHERE sid_hash = ? AND revoked = 0",
                (_sid_hash(sid),), one=True)
    if row is None:
        return None, None
    now = datetime.now(timezone.utc)
    if now >= _parse(row["expires_at"]) or \
            now - _parse(row["last_seen"]) > timedelta(minutes=config.SESSION_IDLE_MINUTES):
        destroy_session(sid)
        return None, None
    user = query("SELECT * FROM users WHERE id = ? AND is_active = 1", (row["user_id"],), one=True)
    if user is None:
        return None, None
    db = get_db()
    db.execute("UPDATE sessions SET last_seen = ? WHERE sid_hash = ?",
               (_iso(now), row["sid_hash"]))
    db.commit()
    g.current_user = dict(user)
    g.current_session = dict(row)
    return g.current_user, g.current_session


def current_user():
    return load_session()[0]


def current_session():
    return load_session()[1]


def set_session_cookie(response, sid: str):
    response.set_cookie(
        config.Config.SESSION_COOKIE_NAME, sid,
        max_age=config.SESSION_ABSOLUTE_HOURS * 3600,
        httponly=True, secure=True, samesite="Lax", path="/")
    return response


def clear_session_cookie(response):
    response.delete_cookie(config.Config.SESSION_COOKIE_NAME, path="/",
                           httponly=True, secure=True, samesite="Lax")
    return response


# --------------------------------------------------------------------- TOTP
def totp_secret_for(user) -> str | None:
    return decrypt(user["mfa_secret_enc"]) if user["mfa_secret_enc"] else None


def totp_now(secret: str) -> str:
    return pyotp.TOTP(secret).now()


def totp_verify(secret: str | None, code: str) -> bool:
    if not secret or not code:
        return False
    if not code.strip().isdigit():
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


def issue_challenge(user_id: int) -> str:
    challenge_id = secrets.token_urlsafe(24)
    now = datetime.now(timezone.utc)
    db = get_db()
    db.execute("DELETE FROM mfa_challenges WHERE expires_at < ?", (_iso(now),))
    db.execute(
        "INSERT INTO mfa_challenges (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (challenge_id, user_id, _iso(now), _iso(now + timedelta(minutes=5))))
    db.commit()
    return challenge_id


def challenge_user(challenge_id: str):
    return query(
        "SELECT c.*, u.email, u.role, u.full_name, u.mfa_secret_enc, u.student_id "
        "FROM mfa_challenges c JOIN users u ON u.id = c.user_id "
        "WHERE c.id = ? AND c.consumed = 0", (challenge_id,), one=True)


def consume_challenge(challenge_id: str) -> None:
    db = get_db()
    db.execute("UPDATE mfa_challenges SET consumed = 1 WHERE id = ?", (challenge_id,))
    db.commit()


def bump_challenge_attempts(challenge_id: str) -> int:
    db = get_db()
    db.execute("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id = ?",
               (challenge_id,))
    db.commit()
    row = query("SELECT attempts FROM mfa_challenges WHERE id = ?", (challenge_id,), one=True)
    return row["attempts"] if row else 0


def find_user_by_email(email: str):
    row = query("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,), one=True)
    return dict(row) if row else None


def get_user(user_id: int):
    row = query("SELECT * FROM users WHERE id = ?", (user_id,), one=True)
    return dict(row) if row else None
