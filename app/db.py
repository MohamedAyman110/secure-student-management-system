"""SQLite access layer: one connection per request, always closed in a finally."""
import os
import sqlite3
from pathlib import Path

from flask import current_app, g

from . import config


def ensure_directories() -> None:
    """Create the storage tree with least-privilege permissions."""
    for path in (config.INSTANCE_DIR, config.STORAGE_DIR, config.UPLOAD_DIR,
                 config.TMP_DIR, config.LOG_DIR):
        path.mkdir(parents=True, exist_ok=True)
        try:
            # 0700 on a directory: only the service user may enter it. The
            # semgrep rule recommends 0644, which would make private uploads
            # world-readable, so this finding is accepted and documented.
            os.chmod(path, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        except OSError:
            pass


def connect(path: Path | None = None) -> sqlite3.Connection:
    """One connection, with the per-connection pragmas only.

    The journal mode is a property of the database file, so it is set once when
    the schema is created (see init_schema). Re-issuing `PRAGMA journal_mode`
    on every request makes each connection negotiate the mode again, which under
    concurrency can make a reader see a half-switched header.
    """
    conn = sqlite3.connect(str(path or config.DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect()
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_schema(conn: sqlite3.Connection) -> None:
    schema = (Path(__file__).resolve().parent / "schema.sql").read_text(encoding="utf-8")
    conn.executescript(schema)
    conn.commit()
    conn.execute("PRAGMA journal_mode = WAL")   # once, for the file
    conn.commit()


def init_app(app) -> None:
    app.teardown_appcontext(close_db)


def query(sql: str, args=(), one: bool = False):
    cur = get_db().execute(sql, args)
    try:
        rows = cur.fetchall()
    finally:
        cur.close()
    if one:
        return rows[0] if rows else None
    return rows


def execute(sql: str, args=()) -> int:
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    lastrow = cur.lastrowid
    cur.close()
    return lastrow


def scalar(sql: str, args=(), default=0):
    row = query(sql, args, one=True)
    if row is None:
        return default
    value = row[0]
    return default if value is None else value
