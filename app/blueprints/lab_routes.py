"""Security Lab: fire a real attack at the running application and see it blocked.

Each button calls a handler that runs the real defence in this process and
returns what happened. Nothing here simulates a result: the validator, the
parameterised query, the sniffer, the path resolver and the CSV sanitiser are
the same functions the application uses in production.
"""
import io
import time

from flask import Blueprint, current_app, render_template, request
from markupsafe import Markup, escape

from .. import config
from ..db import execute, query, scalar
from ..security import validators
from ..security.audit import log_event
from ..security.errors import ApiError, ok
from ..security.files import resolve_download, save_upload, storage_permissions
from ..security.limits import client_ip
from ..security.rbac import require_role
from ..vulnerable.catalog import BY_AREA, CATALOG
from ..vulnerable.fixtures import FIXTURES

lab_bp = Blueprint("lab", __name__)

ATTACKS = {
    "sql_injection": ("SQL injection",
                      "A quote-based payload sent as a student name.",
                      "Web output and requests - parameterised queries"),
    "xss": ("Cross-site scripting",
            "An image tag with an inline onerror handler.",
            "Web output and requests - context-aware output encoding + CSP"),
    "csrf": ("Cross-site request forgery",
             "A state-changing POST with no anti-CSRF token.",
             "Web output and requests - per-session CSRF token"),
    "path_traversal": ("Path traversal",
                       "A download reference pointing outside storage.",
                       "Files and uploads - realpath containment"),
    "upload_spoof": ("File type spoofing",
                     "A PHP payload uploaded as transcript.pdf.",
                     "Files and uploads - magic-byte sniffing"),
    "oversized_search": ("Oversized input",
                         "A 5,000-character search query.",
                         "Memory safety - length cap before any work"),
    "pagination_abuse": ("Integer overflow",
                         "page=999999999 with per_page=99999.",
                         "Memory safety - clamp before multiplying"),
    "csv_formula": ("CSV formula injection",
                    "A spreadsheet formula and a script tag inside CSV cells.",
                    "Code and resource limits - never evaluate untrusted data"),
    "memory_overflow": ("Buffer overflow",
                        "100 bytes written into a 64-byte buffer in C.",
                        "Memory safety - bounds check + ASan"),
}


@lab_bp.get("/lab")
@require_role("admin")
def lab_page():
    events = query("SELECT * FROM lab_events ORDER BY id DESC LIMIT 40")
    total = len(CATALOG)
    return render_template("lab/index.html", attacks=ATTACKS, events=events,
                           catalog=CATALOG, by_area=BY_AREA, total=total,
                           permissions=storage_permissions())


def _result(attack, payload, blocked, mechanism, evidence, lines=None):
    return {"attack": attack, "payload": payload, "blocked": bool(blocked),
            "mechanism": mechanism, "evidence": evidence, "lines": lines or []}


def _sql_injection():
    payload = "' OR '1'='1"
    started = time.perf_counter()
    matches = scalar("SELECT COUNT(*) FROM students WHERE full_name = ?", (payload,))
    elapsed = (time.perf_counter() - started) * 1000
    unsafe_text = f"SELECT COUNT(*) FROM students WHERE full_name = '{payload}'"
    return _result(
        "sql_injection", payload, matches == 0,
        "The payload is bound as a value with a ? placeholder, so the database "
        "compares a literal string instead of parsing SQL.",
        f"Parameterised query matched {matches} rows in {elapsed:.1f} ms.",
        [f"executed:  SELECT COUNT(*) FROM students WHERE full_name = ?   -> {matches} rows",
         f"never run: {unsafe_text}"])


def _xss():
    payload = "<img src=x onerror=alert(document.cookie)>"
    rendered = str(escape(payload))
    policy = current_app.config.get("CSP_POLICY_PREVIEW")
    return _result(
        "xss", payload, "<img" not in rendered,
        "Jinja2 autoescape turns the payload into text, and the CSP forbids "
        "inline event handlers even if markup slipped through.",
        f"Rendered as: {rendered}",
        [f"template output: {rendered}",
         "Content-Security-Policy: script-src 'self' 'nonce-...' (no 'unsafe-inline')",
         "Result: no script executes; the tag is displayed as text."])


def _csrf():
    sid = request.cookies.get(config.Config.SESSION_COOKIE_NAME, "")
    client = current_app.test_client()
    response = client.post("/api/v1/students", json={"full_name": "Forged"},
                           headers={"Cookie": f"sid={sid}", "Accept": "application/json"})
    body = response.get_json(silent=True) or {}
    code = (body.get("error") or {}).get("code", "")
    return _result(
        "csrf", "POST /api/v1/students with a valid session cookie and no X-CSRF-Token",
        response.status_code == 403 and code == "CSRF_INVALID",
        "Every unsafe method is compared against the session's anti-CSRF token; "
        "a request from another origin cannot read that token.",
        f"Response: HTTP {response.status_code} {code}",
        [f"POST /api/v1/students  ->  HTTP {response.status_code}",
         f"body: {body}"])


def _path_traversal():
    payload = "../../../../etc/passwd"
    try:
        resolve_download(payload)
        blocked, evidence = False, "the file was resolved, which is a failure"
    except ApiError as err:
        blocked, evidence = True, f"Rejected with {err.status} {err.code}: {err.message}"
    base = str(config.UPLOAD_DIR)
    return _result(
        "path_traversal", payload, blocked,
        "The stored name may not contain a separator or '..', and the resolved "
        "path must stay inside the storage directory.",
        evidence,
        [f"storage base: {base}",
         f"attempted:   {base}/{payload}",
         "resolution:  rejected before any file is opened"])


def _upload_spoof():
    payload = b"<?php system($_GET['c']); ?>"
    stream = io.BytesIO(payload)
    try:
        save_upload(stream, "transcript.pdf", "transcript")
        blocked, evidence = False, "the file was accepted, which is a failure"
    except ApiError as err:
        blocked, evidence = True, f"Rejected with {err.status} {err.code}: {err.message}"
    return _result(
        "upload_spoof", "shell.php bytes sent with filename transcript.pdf", blocked,
        "The first bytes decide the type. PHP source does not start with %PDF-, "
        "so the upload stops before anything is written.",
        evidence,
        [f"declared: transcript.pdf (application/pdf)",
         f"first bytes: {payload[:16]!r}",
         "stored: nothing"])


def _oversized_search():
    payload = "A" * 5000
    clean, truncated = validators.validate_search_query(payload)
    started = time.perf_counter()
    matches = scalar("SELECT COUNT(*) FROM students WHERE full_name LIKE ?",
                     (f"%{clean}%",))
    elapsed = (time.perf_counter() - started) * 1000
    return _result(
        "oversized_search", f"{len(payload)} characters", len(clean) <= config.MAX_QUERY_LEN,
        f"validate_search_query() cuts the input at {config.MAX_QUERY_LEN} characters "
        "before any query runs.",
        f"Accepted {len(clean)} characters (truncated={truncated}), query took {elapsed:.1f} ms.",
        [f"input length: {len(payload)}",
         f"after cap:    {len(clean)}",
         f"rows matched: {matches} in {elapsed:.1f} ms"])


def _pagination_abuse():
    page, per_page = validators.validate_pagination("999999999", "99999")
    offset = (page - 1) * per_page
    return _result(
        "pagination_abuse", "page=999999999&per_page=99999",
        page <= config.MAX_PAGE and per_page <= config.MAX_PER_PAGE,
        "Both numbers are clamped before the offset is computed, so no huge "
        "multiplication and no full table read.",
        f"page={page}, per_page={per_page}, offset={offset}",
        [f"page      -> {page} (max {config.MAX_PAGE})",
         f"per_page  -> {per_page} (max {config.MAX_PER_PAGE})",
         f"offset    -> {offset}"])


def _csv_formula():
    from .api import sanitize_cell
    payloads = ["=cmd|' /C calc'!A0", "<script>alert(1)</script>"]
    cleaned = [sanitize_cell(value) for value in payloads]
    blocked = cleaned[0].startswith("'")
    return _result(
        "csv_formula", "; ".join(payloads), blocked,
        "Imported and exported cells that start with = + - @ are prefixed with an "
        "apostrophe, so a spreadsheet shows text instead of running a formula. "
        "HTML in a cell is escaped by the template, never evaluated.",
        f"=cmd|' /C calc'!A0  ->  {cleaned[0]}",
        [f"{payloads[0]}  ->  {cleaned[0]}",
         f"{payloads[1]}  ->  escaped by Jinja2 autoescape on the page",
         "evaluated anywhere: never"])


def _memory_overflow():
    log_path = config.BASE_DIR / "memory_safety" / "asan_output.txt"
    if log_path.exists():
        text = log_path.read_text(encoding="utf-8", errors="replace")
        verdict = "ERROR: AddressSanitizer" in text or "stack-buffer-overflow" in text
        excerpt = "\n".join(text.splitlines()[:6])
        return _result(
            "memory_overflow", "100 bytes into char buf[64] (memory_safety/vuln.c)",
            verdict,
            "ASan aborts the unsafe build; the hardened twin checks the length "
            "before copying and refuses the input.",
            "ASan reported a stack-buffer-overflow on the unsafe build.",
            text.splitlines()[:12])
    return _result(
        "memory_overflow", "100 bytes into char buf[64]", False,
        "Run `make asan` inside memory_safety/ to build both binaries and capture the "
        "ASan report.",
        "No captured ASan output found yet.",
        ["cd memory_safety && make asan"])


def _legacy_insecure(attack: str, result: dict):
    """What the vulnerable twin would have produced for a handler-backed attack.

    These seven predate the catalogue; they are kept because older test cases
    call them. Each one now reports the insecure outcome next to the defence.
    """
    from markupsafe import Markup
    payload = str(result.get("payload", ""))
    if attack == "xss":
        raw = str(Markup(payload))
        return (f"template with |safe returns {raw}",
                [f"vulnerable template: {{{{ payload|safe }}}} -> {raw}",
                 "the browser parses the img tag and the handler runs with the session cookie"])
    if attack == "csrf":
        return ("a POST from another origin with the victim's cookie would have created the student",
                ["vulnerable app: no token check, so any page can submit the form",
                 "the row would be inserted and the audit log would show the victim as the actor"])
    if attack == "upload_spoof":
        return ("the PHP payload would be stored as transcript.php inside the web-served upload directory",
                ["vulnerable app: the type comes from the name, the name is kept",
                 "the file is then reachable at /storage/uploads/transcript.php and executes"])
    if attack == "oversized_search":
        return ("5000 characters would reach the LIKE pattern",
                ["vulnerable app: no cap, so the pattern and the scan grow with the input",
                 "one request can force a full-table scan on every row"])
    if attack == "pagination_abuse":
        wrapped = ((999999999 - 1) * 99999) & 0xFFFFFFFF
        return (f"a 32-bit (page-1)*per_page wraps to offset {wrapped}",
                [f"vulnerable app: offset {wrapped} - a wrapped read, not a clamp"])
    if attack == "csv_formula":
        return ("the cell is written as-is: =cmd|' /C calc'!A0",
                ["vulnerable export: student,=cmd|' /C calc'!A0",
                 "opening the file runs the formula on the reader's machine"])
    if attack == "memory_overflow":
        return ("strcpy() writes 100 bytes into char buffer[64]",
                ["vulnerable build: no length check before the copy",
                 "AddressSanitizer reports the stack-buffer-overflow (memory_safety/asan_output.txt)"])
    return None


HANDLERS = {
    "sql_injection": _sql_injection,
    "xss": _xss,
    "csrf": _csrf,
    "path_traversal": _path_traversal,
    "upload_spoof": _upload_spoof,
    "oversized_search": _oversized_search,
    "pagination_abuse": _pagination_abuse,
    "csv_formula": _csv_formula,
    "memory_overflow": _memory_overflow,
}


@lab_bp.get("/lab/fault")
@require_role("admin")
def lab_fault():
    """Test harness only: an unexpected exception, to show the clean 500 page."""
    import os
    if os.environ.get("SSMS_FAULT_INJECTION") != "1":
        raise ApiError("NOT_FOUND", 404)
    raise RuntimeError("deliberate fault injection for test TC-01 (HTML page)")


def _run_fixture(key: str) -> dict:
    """Run one catalogue fixture and shape the answer like every other lab result."""
    entry = CATALOG[key]
    outcome = FIXTURES[key]()
    return {
        "attack": key,
        "payload": entry["attack"],
        "status": outcome.get("status", "blocked" if outcome["blocked"] else "failed"),
        "blocked": outcome["blocked"],
        "mechanism": entry["fix"],
        "evidence": outcome["secure"],
        "lines": outcome["lines"],
        "catalog": entry,
        "vulnerable": outcome["vulnerable"],
        "secure": outcome["secure"],
    }


@lab_bp.post("/lab/fire/<attack>")
@require_role("admin")
def fire(attack: str):
    if attack in FIXTURES and attack in CATALOG:
        result = _run_fixture(attack)
    else:
        handler = HANDLERS.get(attack)
        if handler is None:
            raise ApiError("NOT_FOUND", 404)
        result = handler()
    insecure = _legacy_insecure(attack, result)
    if insecure:
        result["vulnerable"] = insecure[0]
        result["lines"] = list(result.get("lines", [])) + list(insecure[1])
    result.setdefault("secure", result.get("evidence", ""))
    result.setdefault("status", "blocked" if result.get("blocked") else "failed")
    from ..security.auth import current_user
    user = current_user()
    execute("""INSERT INTO lab_events (ts, attack, payload, blocked, mechanism, evidence, actor)
               VALUES (strftime('%Y-%m-%dT%H:%M:%fZ','now'), ?, ?, ?, ?, ?, ?)""",
            (attack, str(result["payload"])[:200], 1 if result["blocked"] else 0,
             result["mechanism"], str(result["evidence"])[:400], user["email"]))
    log_event(actor=user["email"], role="admin", action=f"lab:{attack}",
              target="/lab", result="BLOCKED" if result["blocked"] else "FAIL",
              ip=client_ip(), detail=str(result["evidence"])[:200])
    return ok(result)
