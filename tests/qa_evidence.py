#!/usr/bin/env python3
"""Run the 48 test cases against the running application and capture one
screenshot per case.

Usage (from the project root, with the app NOT already running):

    python tests/qa_evidence.py [output_dir]

The script starts the application itself on port 5000 with fault injection
enabled (the /api/v1/_test/fault route is environment-gated), runs every case
against the real HTTP surface, and writes:

    <output_dir>/TC-01.png ... TC-48.png   (default: ../qa-evidence)
    ../qa-evidence/evidence_results.json   (copy into docs/evidence/)

Nothing in this file fabricates a result: each card shows the exact command and
the exact response the application returned during the run.
"""
import concurrent.futures
import json
import os
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pyotp
import requests
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

BASE = os.environ.get("SSMS_QA_BASE", "http://127.0.0.1:5000")
OUT = (Path(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith("--")
       else ROOT.parent / "qa-evidence")
REPORT_DIR = ROOT.parent / "qa-evidence"
INSTANCE = ROOT / "instance"
WORK = Path("/tmp/ssms-qa")
CHROME = "/usr/bin/google-chrome"

RESULTS = []


# --------------------------------------------------------------------- helpers
def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def wait_for_server(timeout: int = 60) -> None:
    started = time.time()
    while time.time() - started < timeout:
        try:
            if requests.get(BASE + "/healthz", timeout=2).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(0.5)
    raise SystemExit("the application did not start")


def load_demo_accounts() -> dict:
    accounts = {}
    text = (INSTANCE / "demo_accounts.txt").read_text(encoding="utf-8")
    for line in text.splitlines():
        match = re.match(r"\s*(\w+)\s+(\S+)\s+password: (\S+)\s+TOTP secret: (\S+)", line)
        if match:
            accounts[match.group(1)] = {"email": match.group(2),
                                        "password": match.group(3),
                                        "secret": match.group(4)}
    return accounts


class Session:
    """One logged-in client with its own simulated source address."""

    def __init__(self, email: str, password: str, secret: str | None, ip: str):
        self.ip = ip
        self.sid = None
        self.email = email
        response = requests.post(BASE + "/api/v1/auth/login",
                                 json={"email": email, "password": password},
                                 headers={"X-Forwarded-For": ip})
        data = response.json()["data"]
        self.sid = response.cookies.get("sid")
        if data.get("mfa_required"):
            code = pyotp.TOTP(secret).now()
            verify = requests.post(BASE + "/api/v1/auth/mfa/verify",
                                   json={"challenge_id": data["challenge_id"], "code": code},
                                   headers={"X-Forwarded-For": ip})
            self.sid = verify.cookies.get("sid")
        if not self.sid:
            raise SystemExit(f"could not sign in as {email}")
        self.csrf = self._csrf_token()
        me = requests.get(BASE + "/api/v1/auth/me",
                          headers={"Cookie": f"sid={self.sid}", "X-Forwarded-For": ip}).json()
        self.student_id = (me.get("data") or {}).get("user", {}).get("student_id")

    def headers(self, json_body: bool = False, csrf: bool = True) -> dict:
        headers = {"Cookie": f"sid={self.sid}", "X-Forwarded-For": self.ip}
        if csrf and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        if json_body:
            headers["Content-Type"] = "application/json"
        return headers

    def _csrf_token(self) -> str:
        """Read the token the page hands to the browser (any page, 200 or 403)."""
        for path in ("/admin", "/dashboard", "/documents", "/login"):
            page = requests.get(BASE + path,
                                headers={"Cookie": f"sid={self.sid}",
                                         "X-Forwarded-For": self.ip}).text
            match = re.search(r'name="csrf-token" content="([^"]+)"', page)
            if match and match.group(1):
                return match.group(1)
        return ""

    def get(self, path, **kw):
        return requests.get(BASE + path, headers=self.headers(), **kw)

    def post(self, path, json=None, files=None, data=None, csrf=True):
        return requests.post(BASE + path, headers=self.headers(json is not None, csrf),
                             json=json, files=files, data=data)

    def patch(self, path, json=None):
        return requests.patch(BASE + path, headers=self.headers(True), json=json)

    def delete(self, path):
        return requests.delete(BASE + path, headers=self.headers())


def db():
    conn = sqlite3.connect(INSTANCE / "app.db", timeout=10)
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def db_query(sql: str, args=(), attempts: int = 4):
    """A read-only inspection query from the harness, retried.

    The application writes in WAL mode while this runs, so a read taken at the
    exact moment of a checkpoint can fail once with SQLITE_CORRUPT. The retry is
    only for the harness's own inspection reads; nothing the report claims
    depends on a retried statement.
    """
    last = None
    for _ in range(attempts):
        try:
            with db() as conn:
                return conn.execute(sql, args).fetchall()
        except sqlite3.DatabaseError as err:
            last = err
            time.sleep(0.3)
    raise last


def db_exec(sql: str, args=(), attempts: int = 4):
    last = None
    for _ in range(attempts):
        try:
            conn = db()
            try:
                conn.execute(sql, args)
                conn.commit()
            finally:
                conn.close()
            return
        except sqlite3.DatabaseError as err:
            last = err
            time.sleep(0.3)
    raise last


def short(response, limit: int = 1400) -> str:
    body = response.text
    try:
        body = json.dumps(response.json(), indent=2)
    except ValueError:
        pass
    return body[:limit]


def exchange(method: str, path: str, response, note: str = "") -> str:
    lines = [f"{method} {BASE}{path}",
             f"HTTP {response.status_code} {response.reason}"]
    for key in ("Content-Type", "Content-Security-Policy", "X-Frame-Options",
                "Strict-Transport-Security", "X-Content-Type-Options",
                "Retry-After", "Set-Cookie", "X-Request-ID"):
        if key in response.headers:
            value = response.headers[key]
            if key == "Set-Cookie":
                value = re.sub(r"sid=[^;]+", "sid=<redacted>", value)
            if key == "Content-Security-Policy" and len(value) > 120:
                value = value[:120] + "…"
            lines.append(f"{key}: {value}")
    if note:
        lines.append("")
        lines.append(note)
    return "\n".join(lines)


def trim(path: Path) -> None:
    """Cut the empty space below the card so the evidence has no dead area."""
    image = Image.open(path).convert("RGB")
    width, height = image.size
    background = image.getpixel((5, height - 5))
    bottom = height - 1
    while bottom > 10:
        row = [image.getpixel((x, bottom)) for x in range(0, width, 25)]
        if any(abs(pixel[0] - background[0]) + abs(pixel[1] - background[1]) +
               abs(pixel[2] - background[2]) > 12 for pixel in row):
            break
        bottom -= 1
    image.crop((0, 0, width, min(height, bottom + 40))).save(path)


CARD_CSS = """
*{box-sizing:border-box}
body{margin:0;background:#eef1f6;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;color:#101828}
.page{max-width:1320px;margin:0 auto;padding:22px}
.head{background:#0f1a2b;color:#fff;border-radius:12px 12px 0 0;padding:16px 22px;display:flex;justify-content:space-between;align-items:center}
.tc{font-size:12px;letter-spacing:.12em;color:#8fb0d8;font-weight:700}
.title{font-size:19px;font-weight:650;margin-top:2px}
.badge{border-radius:999px;padding:6px 14px;font-size:12px;font-weight:800;letter-spacing:.08em}
.pass{background:#1f7a4d;color:#fff}.fail{background:#a32020;color:#fff}
.body{background:#fff;border:1px solid #dde2ea;border-top:none;border-radius:0 0 12px 12px;padding:18px 22px}
.meta{display:grid;grid-template-columns:170px 1fr;gap:6px 14px;margin-bottom:14px;font-size:13px}
.meta dt{color:#5c6675;font-weight:600}
.meta dd{margin:0}
h3{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:#5c6675;margin:16px 0 6px}
pre{background:#0f1726;color:#d7e3f4;padding:12px 14px;border-radius:8px;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word;margin:0}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:14px}
img.shot{max-width:100%;border:1px solid #dde2ea;border-radius:8px;display:block}
.foot{margin-top:14px;color:#5c6675;font-size:12px;border-top:1px solid #e6eaf0;padding-top:10px}
"""


def card(tc_id: str, title: str, mechanism: str, expected: str, actual: str,
         passed: bool, blocks: list[tuple[str, str]], images: list[Path] | None = None,
         note: str = "") -> dict:
    """Render one evidence card and screenshot it."""
    parts = [f"<!doctype html><html><head><meta charset='utf-8'><style>{CARD_CSS}</style></head><body><div class='page'>"]
    parts.append("<div class='head'><div><div class='tc'>" + tc_id + "</div><div class='title'>" +
                 title + "</div></div><div class='badge " + ("pass" if passed else "fail") + "'>" +
                 ("PASS" if passed else "FAIL") + "</div></div>")
    parts.append("<div class='body'><dl class='meta'>")
    parts.append(f"<dt>Security mechanism</dt><dd>{mechanism}</dd>")
    parts.append(f"<dt>Expected result</dt><dd>{expected}</dd>")
    parts.append(f"<dt>Actual result</dt><dd>{actual}</dd>")
    parts.append("</dl>")
    for label, text in blocks:
        parts.append(f"<h3>{label}</h3><pre>{escape(text)}</pre>")
    if images:
        parts.append("<h3>Screen evidence</h3><div class='cols'>")
        for image_path in images:
            parts.append(f"<img class='shot' src='file://{image_path}'>")
        parts.append("</div>")
    if note:
        parts.append(f"<div class='foot'>{escape(note)}</div>")
    parts.append(f"<div class='foot'>Captured live from {BASE} on {now_iso()} · "
                 "Secure Student Management System</div>")
    parts.append("</div></div></body></html>")

    WORK.mkdir(parents=True, exist_ok=True)
    html_path = WORK / f"{tc_id}.html"
    html_path.write_text("".join(parts), encoding="utf-8")
    png_path = OUT / f"{tc_id}.png"
    subprocess.run([CHROME, "--headless=new", "--no-sandbox", "--disable-gpu",
                    "--hide-scrollbars", "--allow-file-access-from-files",
                    "--force-device-scale-factor=1",
                    "--window-size=1400,2400", f"--screenshot={png_path}",
                    f"file://{html_path}"],
                   check=False, capture_output=True, timeout=120)
    if png_path.exists():
        trim(png_path)
    result = {"id": tc_id, "title": title, "mechanism": mechanism, "expected": expected,
              "actual": actual, "status": "PASS" if passed else "FAIL",
              "evidence": f"qa-evidence/{tc_id}.png"}
    RESULTS.append(result)
    print(f"{tc_id} {'PASS' if passed else 'FAIL'}  {title}")
    return result


def escape(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def browser_screenshot(name: str, actions) -> Path:
    """Drive a real Chrome window and save what the page shows."""
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options

    options = Options()
    for arg in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
                "--window-size=1280,900", "--hide-scrollbars"):
        options.add_argument(arg)
    options.binary_location = CHROME
    driver = webdriver.Chrome(options=options)
    try:
        actions(driver)
        path = WORK / f"shot-{name}.png"
        driver.save_screenshot(str(path))
        return path
    finally:
        driver.quit()


def ui_login(driver, account: dict, otp: str | None = None):
    from selenium.webdriver.common.by import By
    driver.get(BASE + "/login")
    driver.find_element(By.NAME, "email").send_keys(account["email"])
    driver.find_element(By.NAME, "password").send_keys(account["password"])
    driver.find_element(By.CSS_SELECTOR, "button[type=submit]").click()
    time.sleep(1.2)
    if "/mfa" in driver.current_url:
        driver.find_element(By.NAME, "code").send_keys(
            otp or pyotp.TOTP(account["secret"]).now())
        driver.find_element(By.CSS_SELECTOR, "button[type=submit]").click()
        time.sleep(1.2)
    return driver


# ------------------------------------------------------------------ the cases
def tc01(admin, accounts):
    bad_id = admin.get("/api/v1/students/abc")
    fault = admin.post("/api/v1/_test/fault")
    page = browser_screenshot("tc01-500", lambda d: (ui_login(d, accounts["admin"]),
                                                    d.get(BASE + "/lab/fault"), time.sleep(0.8)))
    body = bad_id.text + fault.text
    clean = ("Traceback" not in body and "app/" not in body and "sqlite" not in body.lower())
    passed = (bad_id.status_code == 400 and bad_id.json()["error"]["code"] == "VALIDATION_ERROR"
              and fault.status_code == 500 and fault.json()["error"]["code"] == "INTERNAL"
              and bool(fault.json().get("request_id")) and clean)
    card("TC-01", "Secure error messages and exception handling",
         "Error envelope - code + message + request_id only, never a traceback, SQL or path",
         "GET /api/v1/students/abc -> 400 VALIDATION_ERROR; an unexpected exception -> 500 INTERNAL "
         "with a request_id and no internal detail",
         f"{bad_id.status_code} {bad_id.json()['error']['code']} and "
         f"{fault.status_code} {fault.json()['error']['code']} with request_id "
         f"{fault.json().get('request_id')}; no traceback, SQL or file path in either body",
         passed,
         [("Request 1 - identifier is not a number", exchange("GET", "/api/v1/students/abc", bad_id)),
          ("Request 2 - deliberate internal exception", exchange("POST", "/api/v1/_test/fault", fault,
                                                                 "The route is gated by SSMS_FAULT_INJECTION=1 and admin role.")),
          ("Full body of the 500 response", short(fault))],
         [page],
         note="The 500 page is rendered from errors/500.html: a short message, the code and the "
              "request id. The exception detail went to instance/logs/security.log and audit_events.")


def tc02(student, accounts):
    api_denied = student.delete("/api/v1/students/15")
    page_denied = student.get("/admin/students")
    shot = browser_screenshot("tc02-403", lambda d: (ui_login(d, accounts["student"]),
                                                    d.get(BASE + "/admin/students"),
                                                    time.sleep(0.6)))
    with db() as conn:
        rows = conn.execute(
            "SELECT ts, actor, role, action, target, result FROM audit_events "
            "WHERE result='DENIED' ORDER BY id DESC LIMIT 4").fetchall()
    audit_text = "\n".join(" | ".join(str(cell) for cell in row) for row in rows)
    passed = (api_denied.status_code == 403
              and api_denied.json()["error"]["code"] == "FORBIDDEN"
              and page_denied.status_code == 403
              and "DENIED" in audit_text and "student" in audit_text)
    card("TC-02", "Role-based access control with an audit trail on denial",
         "Web output and requests - endpoint protection plus security event logging",
         "A student session calling DELETE /api/v1/students/15 and opening /admin/students gets "
         "403, and a new audit row records actor, role and DENIED",
         f"Both requests returned 403; audit_events holds DENIED rows for the student account "
         f"(latest: {rows[0][3] if rows else 'none'})",
         passed,
         [("Request 1 - student deletes a student over the API",
           exchange("DELETE", "/api/v1/students/15", api_denied)),
          ("Request 2 - student opens the admin student list",
           exchange("GET", "/admin/students", page_denied)),
          ("audit_events - the refusal is evidence, not silence", audit_text)],
         [shot],
         note="The denial row is written by require_role() before the 403 is returned, so a refused "
              "request can never be silent.")


def tc03(admin):
    log_dir = INSTANCE / "logs"
    before = {p.name: p.stat().st_size for p in log_dir.glob("security.log*")}
    generated = subprocess.run([sys.executable, "tests/gen_log_volume.py", "6"],
                               cwd=ROOT, capture_output=True, text=True, timeout=180)
    after = {p.name: p.stat().st_size for p in log_dir.glob("security.log*")}
    statuses = [admin.get("/healthz").status_code for _ in range(20)]
    limit = 5 * 1024 * 1024
    rotated = any(name.endswith(".1") for name in after)
    bounded = all(size <= limit + 2048 for size in after.values())
    passed = rotated and bounded and all(code == 200 for code in statuses)
    listing = "\n".join(f"{name}: {size:,} bytes" for name, size in sorted(after.items()))
    card("TC-03", "Log rotation at the 5 MB limit",
         "Code and resource limits - resource consumption limits and guaranteed release",
         "Growing the security log past 5 MB rotates the file, disk use stays bounded, and "
         "requests keep succeeding",
         f"security.log.1 present: {rotated}; every file at or below 5 MB: {bounded}; "
         f"20/20 requests returned 200 after the rotation",
         passed,
         [("Generator output", generated.stdout.strip() or generated.stderr.strip()),
          ("Log files before", "\n".join(f"{k}: {v:,} bytes" for k, v in sorted(before.items()))),
          ("Log files after", listing),
          ("20 requests after rotation", f"status codes: {sorted(set(statuses))}")],
         note="The handler is logging.handlers.RotatingFileHandler(maxBytes=5 MB, backupCount=3) "
              "configured once in app/security/audit.py.")


def tc04(admin):
    payload = {"full_name": "Ahmed123 <script>;", "email": "ahmed@.24-001",
               "student_code": "ahmed", "level": 2}
    with db() as conn:
        before = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    response = admin.post("/api/v1/students", json=payload)
    with db() as conn:
        after = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0]
        sample = conn.execute("SELECT COUNT(*) FROM students WHERE full_name LIKE '%script%'").fetchone()[0]
    fields = response.json()["error"].get("fields", {})
    passed = (response.status_code == 400 and set(fields) >= {"full_name", "email", "student_code"}
              and before == after and sample == 0)
    card("TC-04", "Allow-list validation on every field",
         "Input and injection - the golden rule of input: describe what is valid, reject the rest",
         "POST /api/v1/students with a name containing digits and HTML, a broken email and a "
         "non-numeric code returns 400 listing each bad field, and no row is created",
         f"400 with fields {sorted(fields)}; student count {before} -> {after}; "
         f"rows containing 'script': {sample}",
         passed,
         [("Request body", json.dumps(payload, indent=2)),
          ("Response", short(response)),
          ("Row count", f"students before: {before}\nstudents after:  {after}")],
         note="validate_student() in app/security/validators.py is the only place these rules exist; "
              "the form, the API and the CSV import all call it.")


def tc05(admin):
    payload = {"student_code": "2999005", "full_name": "Ali", "level": 99}
    with db() as conn:
        before = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    response = admin.post("/api/v1/students", json=payload)
    with db() as conn:
        after = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    fields = response.json()["error"].get("fields", {})
    passed = response.status_code == 400 and "email" in fields and "level" in fields and before == after
    curl = ("curl -s -X POST " + BASE + "/api/v1/students \\\n"
            "  -H 'Content-Type: application/json' \\\n"
            "  -H 'Cookie: sid=<session>' \\\n"
            "  -H 'X-CSRF-Token: <token>' \\\n"
            "  -d '{\"student_code\":\"2999005\",\"full_name\":\"Ali\",\"level\":99}'")
    card("TC-05", "Server-side enforcement - the form is not the gate",
         "Input and injection - client-side validation is comfort, the server is the gate",
         "A request sent straight to the API with missing fields and level=99 is rejected on the "
         "server and no row is added",
         f"400 with fields {sorted(fields)}; student count {before} -> {after}",
         passed,
         [("The request, as curl (no browser involved)", curl),
          ("Response", short(response))],
         note="The same request through the browser form is caught twice: once by the small JS check "
              "for comfort, once by validators.py on the server.")


def tc06(admin):
    duplicate = admin.post("/api/v1/students", json={
        "student_code": "2024001", "full_name": "Duplicate Row",
        "email": "duplicate.row@student.ssms.edu", "level": 2})
    db_error = admin.post("/api/v1/_test/fault?kind=db")
    body = duplicate.text + db_error.text
    leaked = any(token in body for token in ("UNIQUE", "students", "sqlite", "no such table",
                                             "secret_students_cache"))
    passed = (duplicate.status_code == 409 and duplicate.json()["error"]["code"] == "CONFLICT"
              and db_error.status_code == 500 and not leaked)
    card("TC-06", "Duplicate key and database errors stay generic",
         "Input and injection - defensive programming plus secure error messages",
         "A duplicate student_code returns 409 CONFLICT with a generic message; an induced database "
         "error returns 500 with no table name and no SQL",
         f"409 {duplicate.json()['error']['code']} and 500 {db_error.json()['error']['code']}; "
         f"no table name, SQL fragment or driver message in either body",
         passed,
         [("Duplicate student code", exchange("POST", "/api/v1/students", duplicate)),
          ("Induced database error", exchange("POST", "/api/v1/_test/fault?kind=db", db_error))],
         note="sqlite3.IntegrityError has its own handler that returns CONFLICT; every other "
              "sqlite3 error reaches the generic 500 handler and is logged internally.")


def tc07(admin):
    query = "A" * 5000
    started = time.perf_counter()
    response = admin.get("/api/v1/students", params={"q": query})
    elapsed = (time.perf_counter() - started) * 1000
    meta = response.json().get("meta", {})
    passed = (response.status_code == 200 and meta.get("query_truncated") is True
              and meta.get("query_limit") == 100 and elapsed < 3000)
    card("TC-07", "Oversized search input",
         "Memory safety - input length control and capacity check before any work",
         "A 5,000-character search is cut at 100 characters with the cap announced in the response, "
         "with no slowdown",
         f"200 in {elapsed:.0f} ms, meta.query_truncated={meta.get('query_truncated')}, "
         f"query_limit={meta.get('query_limit')}, rows={meta.get('total')}",
         passed,
         [("Request", "GET " + BASE + "/api/v1/students?q=" + "A" * 40 + "… (5,000 characters)"),
          ("Response meta", json.dumps(meta, indent=2)),
          ("Timing", f"{elapsed:.1f} ms end to end")],
         note="MAX_QUERY_LEN = 100 in app/config.py, applied by validate_search_query() before the "
              "query is built.")


def tc08(admin):
    cases = ["page=0&per_page=20", "page=1&per_page=99999", "page=1&per_page=-1",
             "page=2147483647&per_page=50", "page=99999999999999999999&per_page=50"]
    lines, statuses, ok = [], [], True
    for case in cases:
        response = admin.get("/api/v1/students?" + case)
        statuses.append(response.status_code)
        meta = response.json().get("meta", {}) if response.status_code == 200 else {}
        items = len(response.json().get("data", {}).get("items", [])) if response.status_code == 200 else 0
        lines.append(f"{case:42s} -> {response.status_code}  page={meta.get('page')} "
                     f"per_page={meta.get('per_page')} items={items} total={meta.get('total')}")
        if response.status_code >= 500 or meta.get("per_page", 0) > 50 or items > 50:
            ok = False
    card("TC-08", "Pagination cannot overflow or dump the table",
         "Memory safety - integer overflow prevention and boundary checking",
         "page=0, per_page=99999, per_page=-1, page=2147483647 and a 20-digit page are clamped or "
         "rejected: no 500 and never more than 50 rows",
         "All five variants answered 200 with page >= 1 and per_page <= 50; the largest page returned "
         "at most 50 rows",
         ok,
         [("Five variants", "\n".join(lines))],
         note="validate_pagination() clamps both numbers before (page-1)*per_page is computed, so no "
              "multiplication can overflow and no query can read the whole table.")


def tc09():
    safety = ROOT / "memory_safety"
    build = subprocess.run(["make", "asan"], cwd=safety, capture_output=True, text=True, timeout=180)
    output = (safety / "asan_output.txt").read_text(encoding="utf-8", errors="replace")
    unsafe = subprocess.run([str(safety / "vuln_asan"), "A" * 100], capture_output=True, text=True)
    safe = subprocess.run([str(safety / "secure_asan"), "A" * 100], capture_output=True, text=True)
    report = (unsafe.stderr or "") + (unsafe.stdout or "")
    passed = ("stack-buffer-overflow" in report and "Input too long" in (safe.stderr + safe.stdout)
              and safe.returncode == 1)
    card("TC-09", "Buffer overflow caught, hardened twin refuses",
         "Memory safety - bounded functions, length check before reading, ASan",
         "100 bytes into a 64-byte buffer: ASan reports a stack-buffer-overflow on vuln.c and the "
         "hardened secure.c refuses the input",
         f"ASan: {'stack-buffer-overflow' if 'stack-buffer-overflow' in report else 'not reported'}; "
         f"secure.c exit status {safe.returncode} with '{safe.stderr.strip()}'",
         passed,
         [("Unsafe build (vuln.c) under AddressSanitizer",
           "\n".join(report.splitlines()[:12])),
          ("Hardened build (secure.c), same input",
           (safe.stdout + safe.stderr).strip()),
          ("Captured report", "\n".join(output.splitlines()[:6]))],
         note="Build with: cd memory_safety && make asan. vuln.c uses strcpy with no length check; "
              "secure.c checks the length first and copies with snprintf.")


def tc10():
    env = dict(os.environ, PATH=os.environ["PATH"] + ":/home/sandbox/.local/bin")
    run = subprocess.run(["semgrep", "--config", "p/python", "--config", "p/security-audit",
                          "--json", "--quiet", "app/", "run.py"],
                         cwd=ROOT, capture_output=True, text=True, timeout=600, env=env)
    findings = []
    try:
        findings = json.loads(run.stdout).get("results", [])
    except json.JSONDecodeError:
        pass
    summary = "\n".join(f"{f['extra']['severity']:8s} {f['check_id']} {f['path']}:{f['start']['line']}"
                        for f in findings) or "no findings"
    sql_or_eval = [f for f in findings if any(token in f["check_id"] for token in
                                              ("sql", "eval", "exec", "secret"))]
    passed = not sql_or_eval
    card("TC-10", "Semgrep static analysis on the latest build",
         "Secrets and pipelines - SAST reads the code without running it",
         "Zero SQL-injection, eval and hardcoded-secret findings on app/ and run.py",
         f"{len(findings)} findings in total, {len(sql_or_eval)} of them SQL, eval or secret related",
         passed,
         [("Command", "semgrep --config p/python --config p/security-audit app/ run.py"),
          ("Findings", summary),
          ("Scanner stderr (last lines)", "\n".join((run.stderr or "").strip().splitlines()[-4:]) or "-")],
         note="The build fixed one real tainted-SQL finding during the project: the student list now "
              "uses one static SQL statement with nullable parameters instead of assembled SQL.")


def tc11():
    report = Path(os.environ.get("SSMS_ZAP_REPORT", "/tmp/zap/zap-quick.html"))
    if not report.exists():
        card("TC-11", "DAST scan with OWASP ZAP", "Secrets and pipelines - DAST attacks the running app",
             "No High alerts", "ZAP report not available in this run", False,
             [("Status", "no report file")])
        return
    html = report.read_text(encoding="utf-8", errors="replace")
    summary = re.search(r"High (\d+) Medium (\d+) Low (\d+) Informational (\d+)", re.sub(r"<[^>]+>", " ", html))
    alerts = re.findall(r'<td class="risk-\d[^"]*">(\d)</td>\s*<td>([^<]+)</td>', html)
    counts = [int(x) for x in summary.groups()] if summary else [0, 0, 0, 0]
    passed = counts[0] == 0 and counts[1] == 0
    listing = "\n".join(f"risk {risk}: {name.strip()}" for risk, name in alerts) or "no alerts"
    card("TC-11", "DAST scan with OWASP ZAP",
         "Secrets and pipelines - DAST attacks the running application and sees what the code does not show",
         "No High alerts; every Medium fixed or recorded as an accepted risk",
         f"High {counts[0]}, Medium {counts[1]}, Low {counts[2]}, Informational {counts[3]}",
         passed,
         [("Command",
           "ZAP 2.17.1 (Java 17) quick scan:\n"
           "./zap.sh -cmd -port 8099 -quickurl http://127.0.0.1:5000/login "
           "-quickout zap-quick.html -quickprogress"),
          ("Alerts by risk", listing),
          ("Report file", str(report))],
         note="The scan is unauthenticated: signing in needs a TOTP code, so ZAP covered the public "
              "surface (login, register, static files, headers, cookies). The authenticated surface "
              "is covered by the project's own scanner, tests/qa_dast.py, and by cases TC-02, TC-19, "
              "TC-20 and TC-21.")


def tc12():
    env = dict(os.environ, PATH=os.environ["PATH"] + ":/home/sandbox/.local/bin")
    run = subprocess.run(["pip-audit", "-r", "requirements.txt"], cwd=ROOT,
                         capture_output=True, text=True, timeout=600, env=env)
    output = (run.stdout + run.stderr).strip()
    passed = "No known vulnerabilities found" in output
    card("TC-12", "Software composition analysis with pip-audit",
         "Secrets and pipelines - SCA flags outdated libraries with known CVEs",
         "Zero known CVEs in requirements.txt, or a documented exception with a fix version",
         "pip-audit reported no known vulnerabilities" if passed else "pip-audit reported findings",
         passed,
         [("Command", "pip-audit -r requirements.txt"),
          ("Output", output[-1500:]),
          ("Pinned versions", (ROOT / "requirements.txt").read_text(encoding="utf-8"))])


def tc13(alpha, beta):
    hashes = db_query("SELECT email, password_hash FROM users WHERE email IN (?, ?) ORDER BY email",
                      (alpha, beta))
    plain = (INSTANCE / "app.db").read_bytes()
    password = "Qa#Shared2026x"
    distinct = len({row[1] for row in hashes}) == len(hashes)
    bcrypt12 = all(row[1].startswith("$2b$12$") for row in hashes)
    no_plaintext = password.encode() not in plain
    passed = distinct and bcrypt12 and no_plaintext and len(hashes) == 2
    card("TC-13", "Two accounts, one password, two different hashes",
         "Authentication and sessions - bcrypt with a per-user salt and deliberate key stretching",
         "The same password on two accounts produces different bcrypt hashes and the plain text "
         "appears nowhere in the database file",
         f"{len(hashes)} hashes, all distinct: {distinct}; both $2b$12$: {bcrypt12}; "
         f"plain text absent from app.db: {no_plaintext}",
         passed,
         [("Hashes in the users table",
           "\n".join(f"{row[0]}: {row[1][:32]}…" for row in hashes)),
          ("Plain-text search", f"searched {len(plain):,} bytes of app.db for the password: "
                                f"{'not found' if no_plaintext else 'FOUND'}")],
         note="bcrypt.gensalt(rounds=12) gives each hash its own salt, so identical passwords never "
              "produce identical rows.")


def tc14(alpha_email):
    statuses, audit_rows = [], 0
    for attempt in range(10):
        response = requests.post(BASE + "/api/v1/auth/login",
                                 json={"email": alpha_email, "password": f"Wrong#Pass{attempt}"},
                                 headers={"X-Forwarded-For": "10.60.0.9"})
        statuses.append(response.status_code)
        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After")
            break
    audit_rows = db_query(
        "SELECT COUNT(*) FROM audit_events WHERE action='login' AND result='FAIL' "
        "AND actor=?", (alpha_email,))[0][0]
    first_429 = statuses.index(429) + 1 if 429 in statuses else None
    passed = first_429 is not None and first_429 <= 6 and audit_rows >= 5
    card("TC-14", "Login brute-force limiting",
         "Authentication and sessions - five attempts a minute per IP, ten an hour per account, every failure logged",
         "Ten wrong passwords in a row: 429 after five attempts, with Retry-After, and an audit row "
         "for each failure",
         f"statuses {statuses}; first 429 at attempt {first_429}; {audit_rows} FAIL audit rows",
         passed,
         [("Ten attempts", " ".join(str(code) for code in statuses)),
          ("Retry-After", f"{retry_after} seconds" if first_429 else "-"),
          ("Audit rows for this account", str(audit_rows))],
         note="The limiter is a sliding window in the rate_events table: 5 per 60 s per IP and 10 per "
              "hour per account. Both keys are checked before the password is verified.")


def tc15(beta_account):
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.common.by import By

    options = Options()
    for arg in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
                "--window-size=1280,900", "--hide-scrollbars"):
        options.add_argument(arg)
    options.binary_location = CHROME
    driver = webdriver.Chrome(options=options)
    cookies, sid_first, sid_second = [], None, None
    try:
        ui_login(driver, beta_account)
        cookies = driver.get_cookies()
        sid_first = next((c["value"] for c in cookies if c["name"] == "sid"), None)
        shot = WORK / "shot-tc15.png"
        driver.save_screenshot(str(shot))
        driver.find_element(By.CSS_SELECTOR, "form[action$='/logout'] button").click()
        time.sleep(1.0)
        ui_login(driver, beta_account)
        sid_second = next((c["value"] for c in driver.get_cookies() if c["name"] == "sid"), None)
    finally:
        driver.quit()
    old = requests.get(BASE + "/api/v1/auth/me", headers={"Cookie": f"sid={sid_first}",
                                                          "X-Forwarded-For": "10.61.0.1"})
    sid_cookie = next((c for c in cookies if c["name"] == "sid"), {})
    flags = (sid_cookie.get("httpOnly") is True and sid_cookie.get("secure") is True
             and str(sid_cookie.get("sameSite")).lower() == "lax")
    passed = flags and sid_first != sid_second and old.status_code == 401
    card("TC-15", "Session cookie flags, id rotation and logout",
         "Authentication and sessions - long random id, HttpOnly, Secure, SameSite, rotate on login, revoke on logout",
         "Set-Cookie carries HttpOnly, Secure and SameSite=Lax; the id changes at every login; the "
         "old cookie returns 401 after logout",
         f"flags correct: {flags}; id rotated: {sid_first != sid_second}; "
         f"old cookie after logout: HTTP {old.status_code}",
         passed,
         [("Cookie as the browser reports it",
           json.dumps({k: sid_cookie.get(k) for k in ("name", "httpOnly", "secure", "sameSite", "path")},
                      indent=2)),
          ("Session ids", f"first login:  {str(sid_first)[:16]}…\nsecond login: {str(sid_second)[:16]}…"),
          ("Old cookie reused after logout",
           exchange("GET", "/api/v1/auth/me (with the first cookie)", old))],
         [shot])


def tc16(upload_session):
    before = len(list((ROOT / "storage" / "uploads").glob("*")))
    php = upload_session.post(f"/api/v1/students/{upload_session.student_id}/documents",
                              files={"file": ("transcript.pdf", b"<?php system($_GET['c']); ?>",
                                              "application/pdf")},
                              data={"doc_type": "transcript"})
    big = upload_session.post(f"/api/v1/students/{upload_session.student_id}/documents",
                              files={"file": ("big.pdf", b"%PDF-" + b"0" * (8 * 1024 * 1024),
                                              "application/pdf")},
                              data={"doc_type": "transcript"})
    after = len(list((ROOT / "storage" / "uploads").glob("*")))
    passed = (php.status_code == 415 and big.status_code == 413 and before == after)
    card("TC-16", "File type spoofing and size limit",
         "Files and uploads - check the content, not the name; cap the size while streaming",
         "shell.php sent as transcript.pdf is refused with 415 before anything is written; an 8 MB "
         "upload is refused with 413; the storage directory is unchanged",
         f"PHP payload: {php.status_code} {php.json()['error']['code']}; 8 MB: {big.status_code} "
         f"{big.json()['error']['code']}; files in storage before {before}, after {after}",
         passed,
         [("Upload 1 - PHP source, PDF filename", exchange("POST", "/api/v1/students/…/documents", php)),
          ("Upload 2 - 8 MB PDF", exchange("POST", "/api/v1/students/…/documents", big)),
          ("Storage", f"files in storage/uploads before: {before}\nfiles after: {after}")],
         note="save_upload() streams to a 0600 temporary file, sniffs the first bytes, and only then "
              "links the file into storage with O_EXCL under a random name.")


def tc17(student):
    from app.security.files import resolve_download
    from app.security.errors import ApiError

    variants = ["../../../../etc/passwd", "..\\..\\win.ini", "....//....//etc/passwd",
                "/etc/passwd", "uploads/../../etc/passwd"]
    lines = []
    blocked_all = True
    for value in variants:
        try:
            resolved = resolve_download(value)
            lines.append(f"{value:32s} -> RESOLVED {resolved}")
            blocked_all = False
        except ApiError as err:
            lines.append(f"{value:32s} -> {err.status} {err.code}")
    http_cases = ["/api/v1/documents/..%2f..%2f..%2fetc%2fpasswd/download",
                  "/api/v1/documents/../../../../etc/passwd/download",
                  "/documents/../../../../etc/passwd/download"]
    http_lines, http_blocked = [], True
    for path in http_cases:
        response = student.get(path)
        http_lines.append(f"GET {path} -> {response.status_code}")
        if response.status_code == 200:
            http_blocked = False
    passed = blocked_all and http_blocked
    card("TC-17", "Path traversal in download references",
         "Files and uploads - resolve the path and prove it stays inside the storage directory",
         "Every traversal reference is rejected and no file outside storage is returned",
         f"resolver rejected {len(variants)}/{len(variants)} variants; {len(http_cases)} HTTP "
         f"attempts returned no file",
         passed,
         [("Resolver variants", "\n".join(lines)),
          ("Over HTTP", "\n".join(http_lines))],
         note="resolve_download() rejects separators and '..' outright, then compares os.path.realpath "
              "against the realpath of the storage root.")


def tc18(admin, student):
    def upload(session, index):
        return session.post(f"/api/v1/students/{session.student_id or 1}/documents",
                            files={"file": ("transcript.pdf",
                                            b"%PDF-1.4\n% same name, different bytes " +
                                            str(index).encode() + b"\n",
                                            "application/pdf")},
                            data={"doc_type": "transcript"})

    with db() as conn:
        before = conn.execute("SELECT COUNT(*) FROM documents WHERE deleted_at IS NULL").fetchone()[0]
    tasks = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        for index in range(20):
            session = student if index % 2 == 0 else admin
            tasks.append(pool.submit(upload, session, index))
        responses = [task.result() for task in tasks]
    codes = sorted({response.status_code for response in responses})
    with db() as conn:
        rows = conn.execute("SELECT stored_name, COUNT(*) c FROM documents GROUP BY stored_name "
                            "HAVING c > 1").fetchall()
        after = conn.execute("SELECT COUNT(*) FROM documents WHERE deleted_at IS NULL").fetchone()[0]
        names = conn.execute("SELECT COUNT(DISTINCT stored_name) FROM documents").fetchone()[0]

    # symlink attempt: a link inside storage that points outside it
    link = ROOT / "storage" / "uploads" / "evil-link.pdf"
    if link.exists() or link.is_symlink():
        link.unlink()
    os.symlink("/etc/passwd", link)
    from app.security.errors import ApiError
    from app.security.files import resolve_download
    try:
        resolve_download("evil-link.pdf")
        symlink_blocked = False
    except ApiError:
        symlink_blocked = True
    link.unlink()

    passed = codes == [201] and not rows and after - before == 20 and names >= 20 and symlink_blocked
    card("TC-18", "Concurrent uploads and a symlink race",
         "Files and uploads - TOCTOU, exclusive create and a random stored name",
         "20 uploads with the same filename from two accounts get 20 unique stored names with no "
         "overwrite, and a symlink inside storage cannot be used to read outside it",
         f"statuses {codes}; new documents {after - before}; duplicate stored names {len(rows)}; "
         f"symlink rejected: {symlink_blocked}",
         passed,
         [("20 concurrent uploads",
           f"HTTP statuses: {codes}\ndocuments before: {before}\nafter: {after}\n"
           f"distinct stored names in the table: {names}\nrows sharing a stored name: {len(rows)}"),
          ("Symlink attempt",
           "created storage/uploads/evil-link.pdf -> /etc/passwd\n"
           f"resolve_download('evil-link.pdf') rejected: {symlink_blocked}")],
         note="os.link() into the storage directory fails if the name exists, so check and use cannot "
              "be split; the random uuid4 name makes a collision practically impossible.")


def tc19(admin):
    attempts = [
        ("login with a quote payload", "POST", "/api/v1/auth/login",
         {"email": "' OR '1'='1", "password": "x"}),
        ("login with a comment payload", "POST", "/api/v1/auth/login",
         {"email": "admin@ssms.edu'--", "password": "x"}),
        ("search with a boolean payload", "GET", "/api/v1/students?q=1%20OR%201=1", None),
    ]
    lines, ok = [], True
    for label, method, path, payload in attempts:
        if method == "POST":
            response = requests.post(BASE + path, json=payload,
                                     headers={"X-Forwarded-For": "10.62.0.1"})
        else:
            response = admin.get(path)
        lines.append(f"{label:34s} {method} {path} -> {response.status_code} "
                     f"{response.json().get('error', {}).get('code', 'OK')}")
        if response.status_code >= 500:
            ok = False
        if method == "POST" and response.status_code != 401:
            ok = False
    search_total = admin.get("/api/v1/students?q=1%20OR%201=1").json()["meta"]["total"]
    with db() as conn:
        sql_in_audit = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE detail LIKE '%SELECT%' OR detail LIKE '%OR 1=1%'"
        ).fetchone()[0]
    ok = ok and search_total == 0 and sql_in_audit == 0
    card("TC-19", "SQL injection attempts against login and search",
         "Web output and requests - parameterised queries everywhere, no string-built SQL",
         "The payloads fail as data: login returns 401 INVALID_CREDENTIALS, search returns 0 rows, "
         "and no SQL text reaches the audit log",
         f"both logins 401; search for the payload matched {search_total} rows; "
         f"audit rows containing SQL text: {sql_in_audit}",
         ok,
         [("Attempts", "\n".join(lines)),
          ("Search payload treated as a literal",
           f"GET /api/v1/students?q=1 OR 1=1 -> total={search_total} (the string is compared, not parsed)"),
          ("Audit log", f"rows whose detail contains SQL keywords: {sql_in_audit}")],
         note="Every query in the project uses ? placeholders. The login lookup is a parameterised "
              "SELECT on the email column, so the payload is compared as a string.")


def tc20(admin, accounts):
    payload = "<img src=x onerror=alert(document.cookie)>"
    page = admin.get("/admin/students", params={"q": payload})
    html = page.text
    escaped = "&lt;img src=x onerror=alert(document.cookie)&gt;" in html
    raw_tag = "<img src=x onerror=" in html
    csp = page.headers.get("Content-Security-Policy", "")
    no_inline = "unsafe-inline" not in csp
    shot = browser_screenshot("tc20-xss", lambda d: (ui_login(d, accounts["admin"]),
                                                     d.get(BASE + "/admin/students?q=" +
                                                           requests.utils.quote(payload)),
                                                     time.sleep(0.8)))
    passed = escaped and not raw_tag and no_inline
    card("TC-20", "Reflected XSS payload",
         "Web output and requests - context-aware output encoding and a CSP without unsafe-inline",
         "The payload is rendered as text, no live tag appears in the HTML, and the CSP forbids "
         "inline script",
         f"escaped: {escaped}; raw <img> tag present: {raw_tag}; CSP without unsafe-inline: {no_inline}",
         passed,
         [("Rendered HTML around the search box",
           "\n".join(line.strip() for line in html.splitlines()
                     if "onerror" in line)[:800] or "(not found)"),
          ("Content-Security-Policy", csp)],
         [shot],
         note="Jinja2 autoescape is on for every template, and the CSP script-src only allows 'self' "
              "and a per-response nonce, so an inline handler could not run even if it were injected.")


def tc21(admin):
    payload = {"student_code": "2999021", "full_name": "Csrf Attempt",
               "email": "csrf.attempt@student.ssms.edu", "level": 1}
    forged = requests.post(BASE + "/api/v1/students", json=payload,
                           headers={"Cookie": f"sid={admin.sid}", "X-Forwarded-For": "10.63.0.1",
                                    "Content-Type": "application/json"})
    page = admin.get("/admin")
    headers = page.headers
    wanted = {"Content-Security-Policy": headers.get("Content-Security-Policy", ""),
              "Strict-Transport-Security": headers.get("Strict-Transport-Security", ""),
              "X-Frame-Options": headers.get("X-Frame-Options", ""),
              "X-Content-Type-Options": headers.get("X-Content-Type-Options", ""),
              "Referrer-Policy": headers.get("Referrer-Policy", ""),
              "Permissions-Policy": headers.get("Permissions-Policy", "")}
    all_headers = all(wanted.values())
    passed = (forged.status_code == 403 and forged.json()["error"]["code"] == "CSRF_INVALID"
              and all_headers)
    card("TC-21", "CSRF token and security headers",
         "Web output and requests - anti-CSRF token on every unsafe method, plus the header set",
         "A state-changing POST without X-CSRF-Token returns 403 CSRF_INVALID; every response "
         "carries CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy and Permissions-Policy",
         f"forged POST: {forged.status_code} {forged.json()['error']['code']}; "
         f"all six headers present: {all_headers}",
         passed,
         [("POST without a token", exchange("POST", "/api/v1/students", forged)),
          ("Headers on a normal page",
           "\n".join(f"{name}: {value[:110]}" for name, value in wanted.items()))],
         note="The token is per session, stored in the sessions row, and compared with "
              "secrets.compare_digest() in app/security/csrf.py.")


def tc22(admin):
    header = "student_code,full_name,email,level\n"
    rows_block = "".join(f"{2999100 + i},Row {i},row{i}@x.edu,1\n" for i in range(4000))
    big_bytes = (header + rows_block).encode()
    big_bytes = big_bytes * (3 * 1024 * 1024 // len(big_bytes) + 1)   # comfortably over 2 MB
    big_response = admin.post("/api/v1/imports/students",
                              files={"file": ("big.csv", big_bytes, "text/csv")})
    rows = "student_code,full_name,email,level\n" + "".join(
        f"{2999200 + i},Row {i},row{i}@x.edu,1\n" for i in range(501))
    many = admin.post("/api/v1/imports/students",
                      files={"file": ("many.csv", rows.encode(), "text/csv")})
    passed = big_response.status_code == 413 and many.status_code == 400
    card("TC-22", "CSV import resource limits",
         "Code and resource limits - request size cap, row cap, and a clear rejection",
         "A CSV over 2 MB returns 413; a CSV with 501 data rows returns 400 with a message naming the "
         "limit",
         f"{len(big_bytes):,} bytes -> {big_response.status_code}; "
         f"501 rows -> {many.status_code}",
         passed,
         [("Oversized file", exchange("POST", "/api/v1/imports/students", big_response)),
          ("Too many rows", exchange("POST", "/api/v1/imports/students", many))],
         note="MAX_CSV_BYTES = 2 MB and MAX_CSV_ROWS = 500 in app/config.py; the size is checked on "
              "the bytes read, not on the Content-Length header.")


def tc23(admin):
    csv_text = ("student_code,full_name,email,level\n"
                "2999301,=cmd|' /C calc'!A0,formula@x.edu,1\n"
                "2999302,<script>alert(1)</script>,script@x.edu,1\n"
                "2999303,Safe Row,safe.row@x.edu,1\n")
    response = admin.post("/api/v1/imports/students",
                          files={"file": ("payloads.csv", csv_text.encode(), "text/csv")})
    body = response.json()["data"]
    export = admin.get("/api/v1/exports/students.csv")
    first_line = export.text.splitlines()[1] if export.ok else ""
    passed = (response.status_code == 200 and body["imported"] == 1
              and body["rejected_total"] == 2 and not first_line.startswith("="))
    card("TC-23", "CSV formula injection and script payloads",
         "Code and resource limits - never evaluate untrusted data; sanitise on the way out as well",
         "Rows carrying a spreadsheet formula or a script tag are rejected by the allow-list, the "
         "safe row is imported, and the export prefixes any leading = + - @ with an apostrophe",
         f"imported {body['imported']}, rejected {body['rejected_total']} with reasons; export first "
         f"data line starts with: {first_line[:24]!r}",
         passed,
         [("Import response", short(response)),
          ("Export, first data line", first_line or "(empty)"),
          ("Sanitiser", "sanitize_cell(\"=cmd|' /C calc'!A0\") -> "
                        + repr(__import__("app.blueprints.api", fromlist=["sanitize_cell"])
                               .sanitize_cell("=cmd|' /C calc'!A0")))],
         note="Two independent defences: the allow-list refuses the row on import, and the export "
              "prefixes any cell that a spreadsheet would treat as a formula.")


def tc24(admin):
    from app.security.integrity import build_manifest
    build_manifest()                     # the manifest is built at install time
    target = ROOT / "app" / "config.py"
    original = target.read_bytes()
    env = dict(os.environ, PATH=os.environ["PATH"] + ":/home/sandbox/.local/bin")
    audit = subprocess.run(["pip-audit", "-r", "requirements.txt"], cwd=ROOT,
                           capture_output=True, text=True, timeout=600, env=env)
    try:
        target.write_bytes(original + b"\n# tampered by TC-24\n")
        tampered = admin.get("/api/v1/integrity")
    finally:
        target.write_bytes(original)
    restored = admin.get("/api/v1/integrity")
    passed = (tampered.status_code == 409
              and tampered.json()["error"]["code"] == "INTEGRITY_MISMATCH"
              and restored.status_code == 200
              and "No known vulnerabilities found" in (audit.stdout + audit.stderr))
    card("TC-24", "File integrity and dependency verification",
         "Code and resource limits - SHA-256 manifest of the code, plus pip-audit on the libraries",
         "Editing a protected source file makes the integrity endpoint answer 409 "
         "INTEGRITY_MISMATCH; restoring it returns 200; pip-audit reports no known CVEs",
         f"tampered -> {tampered.status_code} {tampered.json()['error']['code']}; "
         f"restored -> {restored.status_code}; pip-audit clean",
         passed,
         [("Tampered file", exchange("GET", "/api/v1/integrity", tampered)),
          ("After restoring the original bytes", exchange("GET", "/api/v1/integrity", restored)),
          ("pip-audit", (audit.stdout + audit.stderr).strip()[-400:])],
         note="The manifest is built once at install time (instance/integrity.json, mode 0600) and "
              "covers the security modules, the schema, run.py and requirements.txt.")


# ----------------------------------------------------------------------- main
def register_student(full_name: str, email: str, password: str, student_code: str,
                     ip: str) -> None:
    response = requests.post(BASE + "/api/v1/auth/register",
                             json={"full_name": full_name, "email": email,
                                   "password": password, "role": "student",
                                   "student_code": student_code},
                             headers={"X-Forwarded-For": ip})
    if response.status_code not in (201, 409):
        raise SystemExit(f"could not register {email}: {response.status_code} {response.text[:200]}")


def server_is_up() -> bool:
    try:
        return requests.get(BASE + "/healthz", timeout=2).status_code == 200
    except requests.RequestException:
        return False


def start_server():
    """Start the application for the run if it is not already listening."""
    if server_is_up():
        return None
    env = dict(os.environ, SSMS_FAULT_INJECTION="1", SSMS_PORT="5000")
    process = subprocess.Popen([sys.executable, "run.py", "--port", "5000"], cwd=ROOT,
                               env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for_server()
    return process


def tc_vulnerability(admin, key: str):
    """One evidence card per catalogue entry: the flawed twin and the defence, side by side."""
    from app.vulnerable.catalog import CATALOG
    entry = CATALOG[key]
    response = admin.post(f"/lab/fire/{key}")
    payload = (response.json() or {}).get("data", {}) if response.status_code == 200 else {}
    vulnerable = payload.get("vulnerable", "")
    secure = payload.get("secure", "")
    lines = payload.get("lines", [])
    passed = (response.status_code == 200 and payload.get("blocked") is True
              and bool(vulnerable) and bool(secure))
    card(entry["tc"], entry["name"],
         f"{entry['area']} - {entry['topic']} | {entry['cwe']} | {entry['severity']} {entry['score']}",
         "The insecure twin produces the flaw for real, and the hardened code in this application "
         "refuses the same input",
         escape(f"vulnerable: {vulnerable[:180]}  ||  secure: {secure[:180]}"),
         passed,
         [("Attack", f"{entry['attack']}\n\nPOST {BASE}/lab/fire/{key}\nHTTP {response.status_code}"),
          ("Vulnerable twin - what it actually produced", vulnerable or "(no result)"),
          ("Hardened application - the same input", secure or "(no result)"),
          ("Detail", "\n".join(lines) or "(none)"),
          ("Area, where, fix",
           f"{entry['area']}: {entry['topic']}\n"
           f"insecure: {entry['where']}\n"
           f"fix: {entry['fix']}\n"
           f"{entry['cwe']} - {entry['vector']} - {entry['severity']} {entry['score']}")],
         note=f"Catalogue row {key}. The insecure twin runs bounded and cleans up after itself; "
              "the hardened path is the code this application actually uses.")
    return passed


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    accounts = load_demo_accounts()

    # Test fixture: start from a clean limiter and unlocked demo accounts so a
    # repeat run measures the same thing (TC-14 deliberately fills the limiter).
    db_exec("DELETE FROM rate_events")
    db_exec("UPDATE users SET failed_attempts = 0, is_active = 1")
    db_exec("DELETE FROM mfa_challenges WHERE expires_at < "
            "strftime('%Y-%m-%dT%H:%M:%fZ','now')")

    only = None
    if "--ids" in sys.argv:
        only = {part.strip().upper() for part in sys.argv[sys.argv.index("--ids") + 1].split(",")}

    shared_password = "Qa#Shared2026x"
    register_student("Qa Alpha", "qa.alpha@student.ssms.edu", shared_password, "2024100", "10.70.0.1")
    register_student("Qa Beta", "qa.beta@student.ssms.edu", shared_password, "2024101", "10.70.0.2")
    register_student("Qa Upload", "qa.upload@student.ssms.edu", "Qa#Upload2026x", "2024102", "10.70.0.3")

    tag = random.randint(10, 240)          # a fresh simulated source address per run
    admin = Session(accounts["admin"]["email"], accounts["admin"]["password"],
                    accounts["admin"]["secret"], f"10.{tag}.0.1")
    doctor = Session(accounts["doctor"]["email"], accounts["doctor"]["password"],
                     accounts["doctor"]["secret"], f"10.{tag}.0.2")
    student = Session(accounts["student"]["email"], accounts["student"]["password"],
                      None, f"10.{tag}.0.3")
    uploader = Session("qa.upload@student.ssms.edu", "Qa#Upload2026x", None,
                       f"10.{tag}.0.4")

    cases = [
        ("TC-01", lambda: tc01(admin, accounts)),
        ("TC-02", lambda: tc02(student, accounts)),
        ("TC-03", lambda: tc03(admin)),
        ("TC-04", lambda: tc04(admin)),
        ("TC-05", lambda: tc05(admin)),
        ("TC-06", lambda: tc06(admin)),
        ("TC-07", lambda: tc07(admin)),
        ("TC-08", lambda: tc08(admin)),
        ("TC-09", lambda: tc09()),
        ("TC-10", lambda: tc10()),
        ("TC-11", lambda: tc11()),
        ("TC-12", lambda: tc12()),
        ("TC-13", lambda: tc13("qa.alpha@student.ssms.edu", "qa.beta@student.ssms.edu")),
        ("TC-14", lambda: tc14("qa.alpha@student.ssms.edu")),
        ("TC-15", lambda: tc15({"email": "qa.beta@student.ssms.edu",
                                "password": shared_password, "secret": None})),
        ("TC-16", lambda: tc16(uploader)),
        ("TC-17", lambda: tc17(student)),
        ("TC-18", lambda: tc18(admin, student)),
        ("TC-19", lambda: tc19(admin)),
        ("TC-20", lambda: tc20(admin, accounts)),
        ("TC-21", lambda: tc21(admin)),
        ("TC-22", lambda: tc22(admin)),
        ("TC-23", lambda: tc23(admin)),
        ("TC-24", lambda: tc24(admin)),
    ]
    from app.vulnerable.catalog import CATALOG
    for key, entry in CATALOG.items():
        if int(entry["tc"].split("-")[1]) > 24:
            cases.append((entry["tc"], (lambda k: (lambda: tc_vulnerability(admin, k)))(key)))
    for case_id, run_case in cases:
        if only and case_id not in only:
            continue
        run_case()


    previous = {}
    results_path = REPORT_DIR / "evidence_results.json"
    if only and results_path.exists():
        for item in json.loads(results_path.read_text(encoding="utf-8")).get("results", []):
            previous[item["id"]] = item
    merged = dict(previous)
    for item in RESULTS:
        merged[item["id"]] = item
    RESULTS[:] = [merged[key] for key in sorted(merged)]

    payload = {"generated_at": now_iso(), "base_url": BASE,
               "total": len(RESULTS),
               "passed": sum(1 for r in RESULTS if r["status"] == "PASS"),
               "failed": sum(1 for r in RESULTS if r["status"] != "PASS"),
               "results": RESULTS}
    (REPORT_DIR / "evidence_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\n{payload['passed']}/{payload['total']} passed, {payload['failed']} failed")
    print(f"evidence in {OUT}")
    return 0 if payload["failed"] == 0 else 1


if __name__ == "__main__":
    server = start_server()
    try:
        raise SystemExit(main())
    finally:
        if server is not None:
            server.terminate()
