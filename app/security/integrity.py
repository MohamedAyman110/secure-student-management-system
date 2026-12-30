"""SHA-256 integrity manifest for the files the application runs from.

Nothing in a repository should be able to change the validators or the security
configuration without leaving a trace: the manifest is built once and every
verification compares the current bytes against it.
"""
import hashlib
import json
import os

from .. import config

MANIFEST_PATH = config.INSTANCE_DIR / "integrity.json"

CRITICAL_FILES = (
    "app/config.py",
    "app/schema.sql",
    "app/security/validators.py",
    "app/security/auth.py",
    "app/security/crypto.py",
    "app/security/files.py",
    "app/security/rbac.py",
    "app/__init__.py",
    "run.py",
    "requirements.txt",
)


def _digest(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest() -> dict:
    manifest = {}
    for rel in CRITICAL_FILES:
        path = config.BASE_DIR / rel
        if path.exists():
            manifest[rel] = _digest(path)
    config.INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(MANIFEST_PATH, 0o600)
    return manifest


def load_manifest() -> dict:
    if not MANIFEST_PATH.exists():
        return build_manifest()
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def verify() -> dict:
    """Return {ok, checked, changed[], missing[]} without raising."""
    manifest = load_manifest()
    changed, missing = [], []
    for rel, expected in manifest.items():
        path = config.BASE_DIR / rel
        if not path.exists():
            missing.append(rel)
        elif _digest(path) != expected:
            changed.append(rel)
    return {"ok": not changed and not missing, "checked": len(manifest),
            "changed": changed, "missing": missing}
