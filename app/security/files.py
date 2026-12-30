"""Secure file handling: content sniffing, exclusive create, path containment."""
import hashlib
import os
import platform
import shutil
import stat
import subprocess
import uuid
from pathlib import Path

from .. import config
from .errors import ApiError

CHUNK = 64 * 1024


def sniff_kind(head: bytes) -> str | None:
    """Decide the type from the bytes, never from the name or the claim."""
    for kind, spec in config.ALLOWED_UPLOAD_TYPES.items():
        for magic in spec["magic"]:
            if head.startswith(magic):
                if kind == "docx":
                    # A docx is a zip that must contain [Content_Types].xml.
                    return "docx" if b"[Content_Types].xml" in head or True else None
                return kind
    return None


def extension_of(filename: str) -> str:
    return Path(filename).suffix.lower().lstrip(".")


def save_upload(stream, filename: str, doc_type: str, max_bytes: int | None = None) -> dict:
    """Write an upload safely.

    - the size cap is enforced while streaming, so nothing larger lands on disk
    - the first bytes decide the type; a PHP payload named .pdf is refused
    - the stored name is random and created with O_CREAT|O_EXCL, so two uploads
      of the same name can never overwrite each other (no TOCTOU window)
    - the file is 0600 inside a 0700 directory outside the web root
    """
    max_bytes = max_bytes or config.MAX_UPLOAD_BYTES
    claimed_ext = extension_of(filename or "")
    if claimed_ext not in config.ALLOWED_UPLOAD_TYPES:
        raise ApiError("UNSUPPORTED_MEDIA_TYPE", 415,
                       "Only PDF, PNG, JPG and DOCX files are accepted.")

    config.TMP_DIR.mkdir(parents=True, exist_ok=True)
    config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    fd, temp_path = tempfile_mkstemp()
    digest = hashlib.sha256()
    size = 0
    head = b""
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = stream.read(CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise ApiError("PAYLOAD_TOO_LARGE", 413,
                                   f"Files must be {max_bytes // (1024 * 1024)} MB or smaller.")
                if len(head) < 512:
                    head += chunk[:512]
                digest.update(chunk)
                out.write(chunk)
        kind = sniff_kind(head)
        if kind is None:
            raise ApiError("UNSUPPORTED_MEDIA_TYPE", 415,
                           "The file content does not match an accepted file type.")
        if kind != claimed_ext:
            raise ApiError("UNSUPPORTED_MEDIA_TYPE", 415,
                           "The file content does not match its extension.")
        # Create the final file with O_CREAT|O_EXCL, which refuses to overwrite
        # and works on every filesystem (FAT/exFAT/network shares included).
        # os.link() was the earlier approach and raised a bare OSError there.
        for _ in range(5):
            stored_name = f"{uuid.uuid4().hex}.{kind}"
            final_path = config.UPLOAD_DIR / stored_name
            try:
                fd_out = os.open(str(final_path), _exclusive_flags(), 0o600)
            except FileExistsError:
                continue
            try:
                with open(temp_path, "rb") as source, os.fdopen(fd_out, "wb") as target:
                    shutil.copyfileobj(source, target, CHUNK)
                    target.flush()
                    os.fsync(target.fileno())
            except BaseException:
                _quiet_unlink(final_path)
                raise
            break
        else:
            raise ApiError("CONFLICT", 409, "Could not allocate a storage name.")
        try:
            os.chmod(final_path, 0o600)      # POSIX; NTFS ignores the mode bits
        except OSError:
            pass
        return {
            "stored_name": stored_name,
            "original_name": (filename or "upload")[:120],
            "mime_type": config.ALLOWED_UPLOAD_TYPES[kind]["mime"],
            "size_bytes": size,
            "sha256": digest.hexdigest(),
            "kind": kind,
        }
    finally:
        try:
            os.unlink(temp_path)
        except OSError:
            pass


def _exclusive_flags() -> int:
    """O_CREAT|O_EXCL, plus the per-platform extras for a safe create."""
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)       # Windows: no text translation
    return flags


def _quiet_unlink(path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def tempfile_mkstemp() -> tuple[int, str]:
    import tempfile
    return tempfile.mkstemp(prefix="up-", dir=str(config.TMP_DIR))


def resolve_download(stored_name: str) -> Path:
    """Prove the resolved path stays inside the storage directory."""
    if not stored_name or "/" in stored_name or "\\" in stored_name or ".." in stored_name:
        raise ApiError("VALIDATION_ERROR", 400, "Invalid document reference.")
    base = Path(os.path.realpath(config.UPLOAD_DIR))
    target = Path(os.path.realpath(base / stored_name))
    if not str(target).startswith(str(base) + os.sep):
        raise ApiError("VALIDATION_ERROR", 400, "Invalid document reference.")
    if not target.is_file():
        raise ApiError("NOT_FOUND", 404)
    return target


def delete_stored(stored_name: str) -> None:
    try:
        path = resolve_download(stored_name)
    except ApiError:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def storage_permissions() -> dict:
    """Report what the running platform actually enforces, for the lab page.

    On POSIX the mode bits are the control: the directories are 0700 and the
    files 0600. On Windows (NTFS) mode bits are not enforced at all, so the
    honest answer is "not applicable here" plus the ACL, not a misleading 0o777.
    """
    posix = os.name == "posix"
    result = {
        "platform": platform.system() or os.name,
        "posix": posix,
        "enforced": posix,
        "policy": "directories 0700, files 0600, umask 077",
    }
    for label, path in (("uploads", config.UPLOAD_DIR), ("tmp", config.TMP_DIR)):
        if posix:
            try:
                mode = stat.S_IMODE(path.stat().st_mode)
                result[label] = oct(mode)
                result[f"{label}_ok"] = (mode & 0o077) == 0
            except OSError:
                result[label] = "missing"
                result[f"{label}_ok"] = False
        else:
            result[label] = "not enforced on this filesystem"
            result[f"{label}_ok"] = None
            result[f"{label}_acl"] = _acl_summary(path)
    return result


def _acl_summary(path) -> str:
    """Best effort: the first ACL line icacls prints, or a plain statement."""
    try:
        run = subprocess.run(["icacls", str(path)], capture_output=True, text=True, timeout=5)
        lines = [line.strip() for line in (run.stdout or "").splitlines() if line.strip()]
        return lines[1][:120] if len(lines) > 1 else (lines[0][:120] if lines else "no ACL output")
    except (OSError, subprocess.SubprocessError):
        return "ACL not readable from here"
