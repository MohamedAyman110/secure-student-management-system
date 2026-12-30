"""Central configuration. Every limit lives here, never inline in a route."""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = Path(os.environ.get("SSMS_INSTANCE_DIR", BASE_DIR / "instance"))
STORAGE_DIR = Path(os.environ.get("SSMS_STORAGE_DIR", BASE_DIR / "storage"))
UPLOAD_DIR = STORAGE_DIR / "uploads"
TMP_DIR = STORAGE_DIR / "tmp"
LOG_DIR = INSTANCE_DIR / "logs"
DB_PATH = Path(os.environ.get("SSMS_DB_PATH", INSTANCE_DIR / "app.db"))

# ---------------------------------------------------------------- size limits
MAX_REQUEST_BYTES = 8 * 1024 * 1024        # anything larger -> 413
MAX_UPLOAD_BYTES = 5 * 1024 * 1024         # documents
MAX_CSV_BYTES = 2 * 1024 * 1024            # student import
MAX_CSV_ROWS = 500
MAX_QUERY_LEN = 100                        # search box
MAX_PER_PAGE = 50                          # hard ceiling, per plan
DEFAULT_PER_PAGE = 20
MAX_PAGE = 10000                           # integer-overflow guard
MAX_BODY_KEYS = 25                         # mass-assignment guard

# ------------------------------------------------------------------ sessions
SESSION_IDLE_MINUTES = 30
SESSION_ABSOLUTE_HOURS = 8
BCRYPT_ROUNDS = 12
PASSWORD_MIN_LEN = 12
PASSWORD_MAX_LEN = 128

# --------------------------------------------------------------- rate limits
RATE_LIMITS = {
    "login_ip": (5, 60),          # 5 requests / 60 s / IP
    "login_account": (10, 3600),  # 10 requests / 1 h / account
    "mfa": (5, 60),               # 5 challenge attempts / 60 s
    "api": (60, 60),              # 60 API requests / 60 s / session
    "upload": (10, 60),           # 10 uploads / 60 s
    "import": (3, 60),            # 3 CSV imports / 60 s (admin)
    "export": (5, 60),            # 5 CSV exports / 60 s (admin)
}

# -------------------------------------------------------------- logging/audit
LOG_MAX_BYTES = 5 * 1024 * 1024
LOG_BACKUP_COUNT = 3

# ------------------------------------------------------------------ allowed
ALLOWED_UPLOAD_TYPES = {
    "pdf": {"ext": "pdf", "mime": "application/pdf", "magic": (b"%PDF-",)},
    "png": {"ext": "png", "mime": "image/png", "magic": (b"\x89PNG\r\n\x1a\n",)},
    "jpg": {"ext": "jpg", "mime": "image/jpeg", "magic": (b"\xff\xd8\xff",)},
    "docx": {
        "ext": "docx",
        "mime": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "magic": (b"PK\x03\x04",),
    },
}
DOC_TYPES = ("transcript", "id_card", "certificate", "medical", "other")


def _load_or_create(path: Path, size: int, mode: int = 0o600) -> bytes:
    """Read a secret from disk, creating it with tight permissions on first run."""
    if path.exists():
        return path.read_bytes()
    path.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_bytes(size)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(value)
    return value


class Config:
    """Flask config object. Secrets come from the environment when set."""

    MAX_CONTENT_LENGTH = MAX_REQUEST_BYTES
    JSON_SORT_KEYS = False
    SESSION_COOKIE_NAME = "sid"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = True       # browser accepts this on http://localhost
    SESSION_COOKIE_SAMESITE = "Lax"
    TEMPLATES_AUTO_RELOAD = False

    @staticmethod
    def secret_key() -> str:
        env = os.environ.get("SSMS_SECRET_KEY")
        if env:
            return env
        return _load_or_create(INSTANCE_DIR / "secret_key", 32).hex()

    @staticmethod
    def field_key() -> bytes:
        """AES-256-GCM key for sensitive columns: env first, then instance file."""
        env = os.environ.get("SSMS_FIELD_KEY")
        if env:
            return bytes.fromhex(env)
        return _load_or_create(INSTANCE_DIR / "field.key", 32)
