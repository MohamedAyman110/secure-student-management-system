"""Security event logging: append-only table plus a rotating file log."""
import logging
import logging.handlers
import sqlite3
from datetime import datetime, timezone

from flask import has_request_context, request

from .. import config

_LOGGER_NAME = "ssms.security"
_configured = False


def _iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def get_logger() -> logging.Logger:
    """Rotating handler: 5 MB per file, three backups, nothing grows forever."""
    global _configured
    logger = logging.getLogger(_LOGGER_NAME)
    if not _configured:
        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(
            config.LOG_DIR / "security.log", maxBytes=config.LOG_MAX_BYTES,
            backupCount=config.LOG_BACKUP_COUNT, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        _configured = True
    return logger


def log_event(actor, role, action, target=None, result="OK", ip=None,
              request_id=None, detail=None) -> None:
    """Write one audit row and one log line. Never raises into the request."""
    ts = _iso()
    if has_request_context():
        ip = ip or (request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
                    or request.remote_addr)
        request_id = request_id or getattr(request, "request_id", None)
        if request_id is None:
            from flask import g
            request_id = getattr(g, "request_id", None)
    line = (f"ts={ts} actor={actor} role={role} action={action} target={target} "
            f"result={result} ip={ip} request_id={request_id}")
    if detail:
        line += f" detail={str(detail)[:500]}"
    try:
        get_logger().info(line)
    except Exception:
        pass
    try:
        from ..db import get_db
        db = get_db()
        db.execute(
            """INSERT INTO audit_events
               (ts, actor, role, action, target, result, ip, request_id, detail)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ts, str(actor), str(role), str(action), str(target or ""), str(result),
             str(ip or ""), str(request_id or ""), (str(detail)[:500] if detail else None)))
        db.commit()
    except (sqlite3.Error, RuntimeError):
        # The audit row failing must not take the request down with it.
        pass


def count_recent(seconds: int) -> int:
    from ..db import scalar
    return scalar(
        "SELECT COUNT(*) FROM audit_events WHERE result IN ('DENIED','BLOCKED') "
        "AND ts >= strftime('%Y-%m-%dT%H:%M:%fZ','now', ?)", (f"-{seconds} seconds",))
