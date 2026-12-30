"""Resource limits: request size, body shape, and sliding-window rate limits."""
import time

from .. import config
from .errors import ApiError


def enforce_rate(key: str, name: str) -> None:
    """Raise 429 RATE_LIMITED with Retry-After when the window is exhausted."""
    limit, window = config.RATE_LIMITS[name]
    from ..db import get_db
    db = get_db()
    now = time.time()
    db.execute("DELETE FROM rate_events WHERE ts < ?", (now - max(window, 3600),))
    cur = db.execute(
        "SELECT COUNT(*), MIN(ts) FROM rate_events WHERE key = ? AND ts >= ?",
        (key, now - window))
    count, oldest = cur.fetchone()
    cur.close()
    if count >= limit:
        retry_after = int(max(1, window - (now - (oldest or now)))) + 1
        db.commit()
        raise ApiError("RATE_LIMITED", 429, retry_after=retry_after)
    db.execute("INSERT INTO rate_events (key, ts) VALUES (?, ?)", (key, now))
    db.commit()


def client_ip() -> str:
    from flask import request
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"
