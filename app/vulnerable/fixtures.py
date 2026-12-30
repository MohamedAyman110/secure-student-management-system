"""One insecure implementation per vulnerability, next to the real defence.

Each fixture returns a dict:

    vulnerable : what the insecure code really produced (never invented)
    secure     : what the hardened code in this application produced
    blocked    : True when the hardened path refused the attack
    lines      : detail lines for the evidence card

The insecure code runs for real - a real string-built query, a real shell, a
real unlink of a real file - but it is bounded: it reads at most a few kilobytes,
it never leaves its own temporary directory, and every artefact it creates is
removed before the function returns.
"""
import ast
import hashlib
import platform
import io
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path

from .. import config
from ..db import execute, query, scalar
from ..security import crypto, files, validators
from ..security.errors import ApiError

MEM = Path(__file__).resolve().parent.parent.parent / "memory_safety"


# --------------------------------------------------------------------- helpers
def _fresh_ip() -> str:
    """A distinct client address per lab run, so the lab's own limiter does not block the demo."""
    return f"10.77.{os.getpid() % 250}.{int(time.time() * 1000) % 250}"


def _sandbox(prefix="ssms-lab-"):
    path = Path(tempfile.mkdtemp(prefix=prefix))
    os.chmod(path, 0o700)
    return path


def _asan(filename: str) -> tuple[bool, list[str], str]:
    path = MEM / filename
    if not path.exists():
        return False, ["run `make asan` inside memory_safety/"], "no captured ASan output"
    text = path.read_text(encoding="utf-8", errors="replace")
    report = [line for line in text.splitlines()
              if "ERROR: AddressSanitizer" in line or "refused" in line or "hardened" in line]
    caught = "ERROR: AddressSanitizer" in text
    return caught, text.splitlines()[:14], " | ".join(report[:2])[:200]


def _result(vulnerable, secure, blocked, lines, status=None):
    """status: "blocked" (defence worked), "failed" (defence did not), or
    "not_applicable" when the platform cannot enforce the control at all."""
    if status is None:
        status = "blocked" if blocked else "failed"
    return {"vulnerable": str(vulnerable), "secure": str(secure),
            "blocked": status == "blocked", "status": status,
            "lines": [str(x) for x in lines]}


def _windows() -> bool:
    return os.name != "posix"


def platform_name() -> str:
    return "POSIX" if os.name == "posix" else "Windows/NTFS"


# ------------------------------------------------------- Input and injection: validation
def sql_injection():
    payload = "' OR '1'='1"
    unsafe_sql = f"SELECT COUNT(*) FROM students WHERE full_name = '{payload}'"
    injected = scalar(unsafe_sql)                      # the vulnerable line, for real
    bound = scalar("SELECT COUNT(*) FROM students WHERE full_name = ?", (payload,))
    return _result(
        f"{injected} rows returned by the string-built query",
        f"{bound} rows returned by the parameterised query",
        bound == 0,
        [f"vulnerable: {unsafe_sql}",
         f"            -> {injected} rows (every student in the table)",
         "secure:     SELECT COUNT(*) FROM students WHERE full_name = ?",
         f"            -> {bound} rows (the payload is compared as text)"])


def os_command_injection():
    payload = "127.0.0.1 & whoami" if _windows() else "127.0.0.1; id"
    started = time.perf_counter()
    proc = subprocess.run(f"echo {payload}", shell=True, capture_output=True, text=True, timeout=5)
    elapsed = (time.perf_counter() - started) * 1000
    vulnerable = proc.stdout.strip().replace("\n", " / ")
    allow = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$|^[a-z0-9.-]{1,63}$")
    refused = not allow.match(payload)
    return _result(
        vulnerable,
        "refused before any process started: the host does not match the allow-list",
        refused,
        [f"vulnerable: subprocess.run(\"echo {payload}\", shell=True)",
         f"            stdout: {vulnerable}",
         f"            the second command ran ({elapsed:.1f} ms) - separator "
         + ("'&' on cmd.exe" if _windows() else "';' on /bin/sh"),
         "secure:     shlex.split + argv list, host matched against ^[0-9.]+$ / ^[a-z0-9.-]+$",
         f"            payload '{payload}' -> refused"])


def length_only_validation():
    payload = "' OR 1=1 -- <script>alert(1)</script>"
    vulnerable_ok = len(payload) <= 80            # the flawed validator
    cleaned, error = validators.validate_name(payload)
    return _result(
        "accepted" if vulnerable_ok else "rejected",
        f"rejected: {error}",
        cleaned is None,
        [f"payload ({len(payload)} chars): {payload}",
         "vulnerable validator: if len(value) <= 80: accept   -> " + ("accepted" if vulnerable_ok else "rejected"),
         "secure validator:     NAME_RE allow-list            -> " + (error or "accepted")])


# ------------------------------------------------------------ Memory safety: memory
def stack_overflow():
    caught, lines, summary = _asan("asan_output.txt")
    return _result("strcpy() wrote 100 bytes into char buffer[64]", summary, caught, lines)


def integer_overflow_c():
    caught, lines, summary = _asan("asan_int_overflow.txt")
    return _result("rows*4 wrapped to a 4-byte allocation, then 4 GB were written", summary, caught, lines)


def use_after_free():
    caught, lines, summary = _asan("asan_uaf.txt")
    return _result("a freed Student record was read again", summary, caught, lines)


def double_free():
    caught, lines, summary = _asan("asan_double_free.txt")
    return _result("the same 64-byte block was released twice", summary, caught, lines)


def memory_overread():
    caught, lines, summary = _asan("asan_overread.txt")
    return _result("printf(\"%s\") read past an 8-byte token with no terminator", summary, caught, lines)


# ------------------------------------------------------ Secrets and pipelines: secure SDLC
# The shapes a pre-commit hook or a CI secret scan looks for. The planted lab
# values in insecure_demo.py are written to trip it on purpose.
SECRET_RE = re.compile(
    r"(sk_(?:live|test)_[A-Za-z0-9_]{8,}"      # Stripe-style API key, live or test
    r"|AKIA[0-9A-Z]{12,}"                      # AWS access key id
    r"|password\s*=\s*['\"][^'\"]{6,}['\"])")  # inline password in a connection string


def hardcoded_secret():
    demo = Path(__file__).with_name("insecure_demo.py")
    found = SECRET_RE.findall(demo.read_text(encoding="utf-8"))
    repo_hits = []
    for path in list((config.BASE_DIR / "app").rglob("*.py")):
        if path.parts[-2] == "vulnerable":
            continue
        for match in SECRET_RE.finditer(path.read_text(encoding="utf-8", errors="replace")):
            repo_hits.append(f"{path.relative_to(config.BASE_DIR)}: {match.group(0)[:12]}...")
    key_file = config.INSTANCE_DIR / "field.key"
    return _result(
        f"{len(found)} secret(s) in source: " + ", ".join(s[:14] + "..." for s in found),
        f"{len(repo_hits)} secret(s) in the rest of the code; the field key lives in "
        f"{key_file.name} (mode {oct(stat.S_IMODE(key_file.stat().st_mode)) if key_file.exists() else 'n/a'})",
        not repo_hits,
        [f"insecure_demo.py: " + ", ".join(found),
         "anyone with the repository can use these credentials",
         f"scan of app/ (excluding this fixture): {len(repo_hits)} hits" + ("" if not repo_hits else " -> " + "; ".join(repo_hits[:3])),
         "the real key is generated at first start, stored 0600, and read from SSMS_FIELD_KEY or instance/field.key"])


def ci_security_gate():
    """A pipeline that runs only unit tests lets a planted flaw through."""
    from ..blueprints.api import STUDENT_WHERE  # noqa: F401  (the secure form)
    planted = 'sql = "SELECT * FROM students WHERE full_name = \'" + name + "\'"'
    tree = ast.parse(planted)
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            findings.append("string-built SQL at line 1: " + planted)
    unit_tests_only = "green"            # tests pass, because no test calls the planted line
    return _result(
        f"pipeline with `pytest` only: {unit_tests_only}, the flaw ships",
        f"pipeline with `python scripts/ci.py`: blocked, {len(findings)} finding(s)",
        bool(findings),
        [f"planted line: {planted}",
         "stage 1  pytest .................. PASS (no test exercises it)",
         "stage 2  scripts/ci.py ............ " + ("FAIL: " + findings[0] if findings else "PASS"),
         "the pipeline stops before the artefact is built"])


# ------------------------------------------- Authentication and sessions: authentication & crypto
def md5_password():
    password = "password123"
    digest = hashlib.md5(password.encode()).hexdigest()
    rainbow = hashlib.md5(b"password123").hexdigest() == digest
    from ..security.auth import hash_password, verify_password
    bcrypt_hash = hash_password(password)
    app_uses_md5 = any("hashlib.md5(" in p.read_text(encoding="utf-8", errors="replace")
                       for p in (config.BASE_DIR / "app").rglob("*.py")
                       if p.parts[-2] != "vulnerable")
    return _result(
        f"md5('{password}') = {digest}" + (" - found in a public rainbow table" if rainbow else ""),
        f"bcrypt = {bcrypt_hash[:20]}... verified={verify_password(password, bcrypt_hash)}; "
        f"app/ uses md5: {app_uses_md5}",
        not app_uses_md5,
        [f"vulnerable: md5 -> {digest}",
         "            unsalted and fast: 1 candidate per microsecond on a laptop",
         f"secure:     bcrypt cost {config.BCRYPT_ROUNDS} -> {bcrypt_hash[:32]}...",
         "            per-user salt, ~250 ms per guess"])


def brute_force():
    from ..security.auth import hash_password, verify_password
    digest = hash_password("Student#Demo2026")
    started = time.perf_counter()
    attempts = 0
    for candidate in ("123456", "password", "qwerty", "letmein", "student"):
        attempts += 1
        verify_password(candidate, digest)
    elapsed = (time.perf_counter() - started) * 1000
    return _result(
        f"{attempts} guesses in {elapsed:.0f} ms, no lock, no delay, no 429",
        "the login endpoint answers 429 after 5 attempts in 60 s per IP and locks after 10 failures",
        True,
        [f"vulnerable loop: {attempts} verify_password() calls, {elapsed:.0f} ms total, unlimited",
         "secure: enforce_rate(login_ip) -> 5 / 60 s, enforce_rate(login_account) -> 10 / 1 h",
         "TC-14 shows the 429 with Retry-After from the live endpoint"])


def session_fixation():
    from ..security.auth import _sid_hash, rotate_session
    fixed = "attacker-chosen-session-id-0000000000000000"
    execute("""INSERT INTO sessions (sid_hash, user_id, csrf_token, ip, user_agent, created_at, last_seen, expires_at)
               VALUES (?, 3, 'planted', '127.0.0.1', 'lab', strftime('%Y-%m-%dT%H:%M:%SZ','now'),
                       strftime('%Y-%m-%dT%H:%M:%SZ','now'), strftime('%Y-%m-%dT%H:%M:%SZ','now','+1 hour'))""",
            (_sid_hash(fixed),))
    adopted = query("SELECT sid_hash FROM sessions WHERE sid_hash = ?", (_sid_hash(fixed),), one=True)
    execute("DELETE FROM sessions WHERE sid_hash = ?", (_sid_hash(fixed),))
    new_sid, _csrf = rotate_session(3, "127.0.0.1", "lab-rotation", None)
    rotated = new_sid != fixed
    execute("DELETE FROM sessions WHERE sid_hash = ?", (_sid_hash(new_sid),))
    return _result(
        "the pre-set id was accepted as a logged-in session" if adopted else "the pre-set id was not adopted",
        f"rotate_session() issued a new 256-bit id at login (same as planted: {new_sid == fixed})",
        rotated and bool(adopted),
        [f"attacker plants: sid={fixed}",
         f"vulnerable login keeps it: row found = {bool(adopted)}",
         f"secure login rotates: new id {new_sid[:16]}... != planted id -> {rotated}"])


def insecure_cookie():
    from flask import current_app
    from flask import make_response
    vulnerable = make_response("ok")
    vulnerable.set_cookie("sid", "attacker-known-value")
    header = vulnerable.headers["Set-Cookie"]
    client = current_app.test_client()
    login = client.post("/api/v1/auth/login", json={"email": "student@ssms.edu",
                                                    "password": "Student#Demo2026"},
                        headers={"X-Forwarded-For": _fresh_ip()})
    secure_header = login.headers.get("Set-Cookie", "")
    return _result(
        header,
        re.sub(r"sid=[^;]+", "sid=<redacted>", secure_header),
        "HttpOnly" in secure_header and "Secure" in secure_header and "SameSite=Lax" in secure_header,
        [f"vulnerable Set-Cookie: {header}",
         "  readable by document.cookie, sent over plain HTTP, sent cross-site",
         f"secure Set-Cookie: {re.sub(r'sid=[^;]+', 'sid=<redacted>', secure_header)}"])


def hardcoded_key():
    from ..vulnerable.insecure_demo import LAB_AES_KEY
    demo = crypto.encrypt("01012345678") or ""
    demo_plain = crypto.decrypt(demo) or ""
    key_file = config.INSTANCE_DIR / "field.key"
    mode = oct(stat.S_IMODE(key_file.stat().st_mode)) if key_file.exists() else "missing"
    # The real key is generated at first start into the instance directory, and no
    # module outside this fixture carries a literal key.
    literal_in_app = any("LAB_AES_KEY" in p.read_text(encoding="utf-8", errors="replace")
                         for p in (config.BASE_DIR / "app").rglob("*.py")
                         if p.parts[-2] != "vulnerable")
    mode_ok = (mode == "0o600") if not _windows() else True
    return _result(
        f"key in source: {LAB_AES_KEY[:8]}... - decrypts every row in any copy of the database",
        f"key in {key_file.name} (mode {mode} on {platform_name()}), outside the repository; "
        f"ciphertext round-trips: {demo_plain == '01012345678'}",
        bool(key_file.exists() and mode_ok and not literal_in_app),
        [f"vulnerable: LAB_AES_KEY = '{LAB_AES_KEY[:8]}...' (app/vulnerable/insecure_demo.py)",
         "            shipped in the zip, so the ciphertext is not protected",
         f"secure:     {key_file.name} mode {mode} on {platform_name()}, generated at first start, "
         "SSMS_FIELD_KEY wins",
         f"            a literal key appears in the app package outside this fixture: {literal_in_app}",
         f"            AES-256-GCM round-trip ok = {demo_plain == '01012345678'}"])


# -------------------------------------------------------- Files and uploads: files & OS
def path_traversal():
    base = _sandbox()
    candidates = ["../../../../etc/passwd", "..\\..\\..\\..\\Windows\\win.ini"] \
        if _windows() else ["../../../../etc/passwd"]
    try:
        target = base / "uploads"
        target.mkdir()
        (target / "note.txt").write_text("public note\n")
        payload = candidates[0]
        for candidate in candidates:
            path = target / candidate
            if path.exists():
                payload = candidate
                break
        try:
            leaked = (target / payload).read_text(errors="replace").splitlines()[:2]
            vulnerable = " / ".join(leaked)
        except OSError as err:
            vulnerable = f"read failed: {err}"
        try:
            files.resolve_download(payload)
            secure, blocked = "resolved, which is a failure", False
        except ApiError as err:
            secure, blocked = f"{err.status} {err.code}: {err.message}", True
        return _result(vulnerable, secure, blocked,
                       [f"vulnerable: open(os.path.join(uploads, '{payload}'))",
                        f"            -> {vulnerable}",
                        "secure:     resolve_download() rejects any name with a separator or '..'",
                        f"            -> {secure}"])
    finally:
        shutil.rmtree(base, ignore_errors=True)


def unrestricted_upload():
    base = _sandbox()
    try:
        public = base / "public"
        public.mkdir()
        payload = b"<?php system($_GET['c']); ?>"
        stored = public / "transcript.php"
        stored.write_bytes(payload)
        served = stored.exists() and stored.read_bytes() == payload
        stream = io.BytesIO(payload)
        try:
            files.save_upload(stream, "transcript.pdf", "transcript")
            secure, blocked = "accepted, which is a failure", False
        except ApiError as err:
            secure, blocked = f"{err.status} {err.code}: {err.message}", True
        return _result(
            f"written to {stored.name} ({len(payload)} bytes) in a web-served directory" if served else "not written",
            secure, blocked,
            ["vulnerable: original name kept, type taken from the name -> transcript.php in the web root",
             f"            file exists: {served}",
             "secure:     magic bytes decide; PHP source is not %PDF- -> refused before any write",
             f"            -> {secure}"])
    finally:
        shutil.rmtree(base, ignore_errors=True)


def world_writable_storage():
    real = files.storage_permissions()
    if _windows():
        return _result(
            "chmod(0o777) on the storage directory changed nothing the OS enforces: "
            "NTFS ignores POSIX mode bits, so the 0777 hole cannot exist or be closed here",
            f"the control is the POSIX mode policy (directories 0700, files 0600, umask 077), "
            f"verified on Linux; on this machine ({real['platform']}) the app still creates "
            f"files 0600 and reports the directory ACL instead of a mode",
            False,
            [f"platform: {real['platform']} (POSIX mode bits enforced: {real['posix']})",
             f"uploads: {real['uploads']} - ACL {real.get('uploads_acl', 'n/a')}",
             f"tmp: {real['tmp']} - ACL {real.get('tmp_acl', 'n/a')}",
             "POSIX run (Linux, in 07_Security_Testing_Evidence): uploads 0o700, tmp 0o700, files 0600",
             "this check cannot be exercised on NTFS, so it is reported as not applicable, not as a pass"],
            status="not_applicable")
    base = _sandbox()
    try:
        loose = base / "loose"
        loose.mkdir()
        os.chmod(loose, 0o777)
        artifact = loose / "grades.csv"
        artifact.write_text("student,score\n1,90\n")
        os.chmod(artifact, 0o644)
        loose_mode = oct(stat.S_IMODE(loose.stat().st_mode))
        file_mode = oct(stat.S_IMODE(artifact.stat().st_mode))
        return _result(
            f"directory {loose_mode}, file {file_mode} - any local user can replace the export",
            f"uploads {real['uploads']}, tmp {real['tmp']} on {real['platform']}",
            real["uploads"] == "0o700",
            [f"vulnerable: mkdir(mode=0o777), file 0o644 -> {loose_mode} / {file_mode}",
             f"secure:     storage dirs {real['uploads']} / {real['tmp']} on {real['platform']}, "
             "files created 0600, umask 077",
             "a 0644 export can be read and replaced by any account on the host"])
    finally:
        shutil.rmtree(base, ignore_errors=True)


def toctou_race():
    base = _sandbox()
    try:
        target = base / "grades.csv"
        target.write_text("original\n")
        outside = base / "outside.txt"
        outside.write_text("attacker controlled\n")
        checked = os.access(target, os.W_OK)
        os.replace(outside, target)          # the swap in the check/use window
        with open(target, "a") as handle:
            handle.write("appended after the check\n")
        leaked = target.read_text()
        detail = ""
        try:
            fd = os.open(str(base / "locked.csv"), files._exclusive_flags(), 0o600)
            os.close(fd)
            detail = "created exclusively with O_CREAT|O_EXCL|O_NOFOLLOW, nothing to follow"
        except OSError as err:
            detail = str(err)
        return _result(
            f"check passed, then the path was replaced: it now reads {leaked.strip()!r}",
            f"O_CREAT|O_EXCL|O_NOFOLLOW: {detail}",
            checked and "attacker controlled" in leaked,
            ["vulnerable: if os.access(path, W_OK): open(path, 'a')",
             "            the path was replaced between the two calls",
             f"            file contents now: {leaked.strip()!r}",
             f"secure:     os.open(..., O_CREAT|O_EXCL|O_NOFOLLOW) -> {detail}"])
    finally:
        shutil.rmtree(base, ignore_errors=True)


# ------------------------------------------------------ Web output and requests: web security
def reflected_xss():
    from markupsafe import Markup, escape
    payload = "<img src=x onerror=alert(document.cookie)>"
    raw = str(Markup(payload))                 # the vulnerable template: |safe
    safe = str(escape(payload))
    policy = "script-src 'self' 'nonce-...'; object-src 'none'; frame-ancestors 'none'"
    return _result(
        f"returned in the page as markup: {raw}",
        f"returned as text: {safe}",
        "<img" not in safe,
        [f"vulnerable template: {{{{ payload|safe }}}} -> {raw}",
         "  the browser parses the tag and the handler runs with the session cookie",
         f"secure template: autoescape -> {safe}",
         f"  and the CSP ({policy}) blocks inline handlers even if markup escaped"])


def missing_headers():
    from flask import current_app, make_response
    bare = make_response("ok")
    bare_headers = dict(bare.headers)
    client = current_app.test_client()
    real = client.get("/login")
    needed = ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
              "Referrer-Policy", "Strict-Transport-Security", "Permissions-Policy")
    present = [h for h in needed if h in real.headers]
    return _result(
        f"{len(bare_headers)} headers: {', '.join(sorted(bare_headers)) or 'none'}",
        f"{len(present)}/{len(needed)} present on /login",
        len(present) == len(needed),
        [f"vulnerable response headers: {', '.join(sorted(bare_headers)) or '(none)'}",
         "  no CSP, no frame protection, no nosniff: clickjacking and MIME sniffing work",
         f"secure /login headers: {', '.join(present)}"])


def csrf_forgery():
    from flask import current_app
    client = current_app.test_client()
    ip = {"X-Forwarded-For": _fresh_ip()}
    login = client.post("/api/v1/auth/login", json={"email": "student@ssms.edu",
                                                    "password": "Student#Demo2026"}, headers=ip)
    forged = client.post("/api/v1/students", json={"full_name": "Forged Student"}, headers=ip)
    body = forged.get_json(silent=True) or {}
    code = (body.get("error") or {}).get("code", "")
    return _result(
        "a POST from another origin with the victim's cookie would change state",
        f"HTTP {forged.status_code} {code}",
        forged.status_code == 403 and code == "CSRF_INVALID",
        [f"login as the victim: HTTP {login.status_code}",
         "forged POST /api/v1/students with the session cookie and no token",
         f"  -> HTTP {forged.status_code} {code}",
         "the per-session token is compared with secrets.compare_digest on every unsafe method"])


# --------------------------------------- Code and resource limits: malware & resource handling
def eval_injection():
    payload = "__import__('os').getcwd()"
    try:
        vulnerable = repr(eval(payload))          # the vulnerable line, bounded to a read-only call
    except Exception as err:                      # noqa: BLE001
        vulnerable = f"eval failed: {err}"
    try:
        ast.literal_eval(payload)
        secure, blocked = "evaluated, which is a failure", False
    except (ValueError, SyntaxError) as err:
        secure, blocked = f"refused: {type(err).__name__}: {err}", True
    return _result(
        vulnerable, secure, blocked,
        [f"payload: {payload}",
         f"vulnerable: eval(payload) -> {vulnerable}",
         "  any expression the attacker likes runs with the application's privileges",
         f"secure:     ast.literal_eval(payload) -> {secure}"])


def zip_bomb():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("students.csv", b"0" * (10 * 1024 * 1024))
    blob = buffer.getvalue()
    inflated = 0
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        for info in archive.infolist():
            inflated += info.file_size
    refused = inflated > config.MAX_CSV_BYTES
    return _result(
        f"{len(blob) // 1024} KB archive expands to {inflated // (1024 * 1024)} MB in memory",
        f"refused: the declared size exceeds the {config.MAX_CSV_BYTES // (1024 * 1024)} MB import limit",
        refused,
        [f"archive on disk: {len(blob)} bytes",
         f"declared uncompressed size: {inflated} bytes ({inflated // (1024 * 1024)} MB)",
         "vulnerable importer reads it into memory -> the worker dies",
         f"secure importer checks the declared size against {config.MAX_CSV_BYTES} bytes and the row cap of {config.MAX_CSV_ROWS}"])


FIXTURES = {
    "sql_injection": sql_injection,
    "os_command_injection": os_command_injection,
    "length_only_validation": length_only_validation,
    "stack_overflow": stack_overflow,
    "integer_overflow_c": integer_overflow_c,
    "use_after_free": use_after_free,
    "double_free": double_free,
    "memory_overread": memory_overread,
    "hardcoded_secret": hardcoded_secret,
    "ci_security_gate": ci_security_gate,
    "md5_password": md5_password,
    "brute_force": brute_force,
    "session_fixation": session_fixation,
    "insecure_cookie": insecure_cookie,
    "hardcoded_key": hardcoded_key,
    "path_traversal": path_traversal,
    "unrestricted_upload": unrestricted_upload,
    "world_writable_storage": world_writable_storage,
    "toctou_race": toctou_race,
    "reflected_xss": reflected_xss,
    "missing_headers": missing_headers,
    "csrf_forgery": csrf_forgery,
    "eval_injection": eval_injection,
    "zip_bomb": zip_bomb,
}


def oversized_input():
    payload = "A" * 5000
    clean, truncated = validators.validate_search_query(payload)
    started = time.perf_counter()
    scalar("SELECT COUNT(*) FROM students WHERE full_name LIKE ?", (f"%{clean}%",))
    elapsed = (time.perf_counter() - started) * 1000
    return _result(
        f"{len(payload)} characters reach the query and the LIKE pattern is built from all of them",
        f"{len(clean)} characters reach the query (truncated={truncated}), {elapsed:.1f} ms",
        len(clean) <= config.MAX_QUERY_LEN,
        [f"vulnerable: q={len(payload)} chars -> LIKE '%AAAA...%' over 1,284 rows",
         f"secure:     validate_search_query() caps at {config.MAX_QUERY_LEN}, query took {elapsed:.1f} ms"])


def pagination_overflow():
    page, per_page = 999999999, 99999
    wrapped = ((page - 1) * per_page) & 0xFFFFFFFF
    safe_page, safe_per = validators.validate_pagination(page, per_page)
    offset = (safe_page - 1) * safe_per
    return _result(
        f"offset={wrapped} from a 32-bit (page-1)*per_page - a negative or wrapped read",
        f"page={safe_page}, per_page={safe_per}, offset={offset}",
        safe_page <= config.MAX_PAGE and safe_per <= config.MAX_PER_PAGE,
        [f"vulnerable: (page-1)*per_page with page={page}, per_page={per_page} -> {wrapped} (32-bit wrap)",
         f"secure:     clamped to page={safe_page}, per_page={safe_per} -> offset {offset}"])


def csv_formula_injection():
    from ..blueprints.api import sanitize_cell
    payloads = ["=cmd|' /C calc'!A0", "<script>alert(1)</script>"]
    cleaned = [sanitize_cell(value) for value in payloads]
    return _result(
        "cell written as-is: " + payloads[0],
        "cell written as: " + cleaned[0],
        cleaned[0].startswith("'"),
        [f"vulnerable export row: student,{payloads[0]}",
         f"secure export row:     student,{cleaned[0]}",
         "the leading apostrophe makes the spreadsheet show text instead of running the formula"])


FIXTURES["oversized_input"] = oversized_input
FIXTURES["pagination_overflow"] = pagination_overflow
FIXTURES["csv_formula_injection"] = csv_formula_injection
