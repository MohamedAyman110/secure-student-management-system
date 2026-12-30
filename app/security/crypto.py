"""Symmetric encryption for sensitive columns (AES-256-GCM) and display masking."""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import Config


def _key() -> bytes:
    return Config.field_key()


def encrypt(plain: str | None) -> str | None:
    """Return base64(nonce || ciphertext || tag). Never logs its input."""
    if plain is None:
        return None
    nonce = os.urandom(12)
    ct = AESGCM(_key()).encrypt(nonce, str(plain).encode("utf-8"), None)
    return base64.b64encode(nonce + ct).decode("ascii")


def decrypt(token: str | None) -> str | None:
    if not token:
        return None
    raw = base64.b64decode(token)
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(_key()).decrypt(nonce, ct, None).decode("utf-8")


def mask_phone(last4: str | None) -> str:
    """Sensitive fields are never rendered in full, only the last four digits."""
    if not last4:
        return "—"
    return f"*** *** {last4}"


def mask_national_id(value: str | None) -> str:
    if not value:
        return "—"
    return "********" + value[-2:]
