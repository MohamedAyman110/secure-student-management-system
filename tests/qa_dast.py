#!/usr/bin/env python3
"""Authenticated dynamic scan of the running application (the project's own DAST).

The public scanners cannot reach the signed-in surface because the staff login
needs a TOTP code. This script signs in for real - anonymously, as the student
and as the admin - and checks three things on every response:

  1. the security headers are present and the CSP has no unsafe-inline script,
  2. no response leaks a traceback, a SQL statement or a filesystem path,
  3. no payload turns into a 500, and an injection payload never changes the row count.

It also proves the CSRF token and the login rate limiter are enforced.

Usage (the app must NOT already be running on the port):

    python tests/qa_dast.py            # starts the app, scans, stops it
    SSMS_DAST_BASE=http://127.0.0.1:5000 python tests/qa_dast.py   # scan a running app

Exit status is 0 when every check passed, 1 otherwise. The full result is
written to 04_Security_Testing_Report/dast_results.json.
"""
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pyotp
import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
REPORT = ROOT.parent / "04_Security_Testing_Report" / "dast_results.json"
# The session cookie is Secure, so the scan runs over HTTPS (run.py --https, self-signed).
BASE = os.environ.get("SSMS_DAST_BASE", "https://127.0.0.1:5000")
if not os.environ.get("SSMS_DAST_BASE"):
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

REQUIRED_HEADERS = ("Content-Security-Policy", "X-Content-Type-Options",
                    "X-Frame-Options", "Referrer-Policy", "Permissions-Policy")
LEAK_PATTERNS = ("Traceback (most recent call last)", "sqlite3.", "SELECT * FROM",
                 "werkzeug.", "site-packages", "SECRET_KEY")
PAYLOADS = ["' OR 1=1 --", "'; DROP TABLE students;--", "<script>alert(1)</script>",
            "../../../../etc/passwd", "%00", "\u0000", "A" * 400, "{{7*7}}", "${7*7}"]
PAGES = ["/", "/login", "/register", "/profile", "/documents", "/students", "/courses",
         "/grades", "/audit", "/imports", "/lab", "/healthz", "/api/v1/students",
         "/api/v1/courses", "/api/v1/audit-events", "/api/v1/auth/me"]

CHECKS = []


def record(name, passed, detail):
    CHECKS.append({"check": name, "result": "PASS" if passed else "FAIL", "detail": detail})
    print(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}")


def wait_for(base, timeout=60):
    started = time.time()
    while time.time() - started < timeout:
        try:
            if requests.get(base + "/healthz", timeout=2, verify=False).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.4)
    return False


def sign_in(email, password, mfa=False):
    session = requests.Session()
    session.verify = False
    session.headers["X-Forwarded-For"] = "10.10.10." + str(40 + len(CHECKS))
    response = session.post(BASE + "/api/v1/auth/login", json={"email": email, "password": password})
    if response.status_code != 200:
        raise SystemExit(f"login failed for {email}: {response.status_code} {response.text[:200]}")
    payload = response.json().get("data", response.json())
    if payload.get("mfa_required"):
        code = totp_code_for(email)
        response = session.post(BASE + "/api/v1/auth/mfa/verify",
                                json={"challenge_id": payload["challenge_id"], "code": code})
        if response.status_code != 200:
            raise SystemExit(f"mfa failed for {email}: {response.status_code} {response.text[:200]}")
    page = session.get(BASE + "/profile")
    match = re.search(r'name="csrf-token" content="([^"]+)"', page.text)
    session.headers["X-CSRF-Token"] = match.group(1) if match else ""
    return session


def totp_code_for(email):
    """Read the demo account's secret straight from the database, outside the app context."""
    import sqlite3

    from app import config
    from app.security import crypto
    column = "mfa_secret_enc"
    conn = sqlite3.connect(str(config.DB_PATH))
    try:
        row = conn.execute(f"SELECT {column} FROM users WHERE email = ? COLLATE NOCASE", (email,)).fetchone()
    finally:
        conn.close()
    if not row or not row[0]:
        raise SystemExit(f"{email} has no TOTP secret in {config.DB_PATH}")
    return pyotp.TOTP(crypto.decrypt(row[0])).now()


def reset_limits():
    """Start the scan with empty rate-limit windows and no locked accounts."""
    import sqlite3

    from app import config
    conn = sqlite3.connect(str(config.DB_PATH))
    try:
        conn.execute("DELETE FROM rate_events")
        conn.execute("UPDATE users SET failed_attempts = 0, is_active = 1")
        conn.commit()
    finally:
        conn.close()


def scan_pages(session, label):
    for path in PAGES:
        response = session.get(BASE + path, allow_redirects=False)
        body = response.text
        if response.status_code >= 500:
            record(f"{label} {path} no server error", False, f"HTTP {response.status_code}")
            continue
        missing = [h for h in REQUIRED_HEADERS if h not in response.headers]
        record(f"{label} {path} headers", not missing,
               "all present" if not missing else "missing " + ", ".join(missing))
        csp = response.headers.get("Content-Security-Policy", "")
        script_src = csp.split("script-src")[1].split(";")[0] if "script-src" in csp else ""
        record(f"{label} {path} csp", "unsafe-inline" not in script_src,
               script_src.strip()[:80] or "no script-src")
        leaked = [p for p in LEAK_PATTERNS if p in body]
        record(f"{label} {path} no leak", not leaked,
               "clean" if not leaked else "leaked " + ", ".join(leaked))


def scan_payloads(session):
    before = session.get(BASE + "/api/v1/students", params={"per_page": 1}).json()
    total_before = before.get("data", {}).get("total")
    for payload in PAYLOADS:
        response = session.get(BASE + "/api/v1/students", params={"q": payload, "per_page": 5})
        record(f"payload {payload[:18]!r} handled", response.status_code < 500,
               f"HTTP {response.status_code}")
        if "<script>alert(1)</script>" in response.text:
            record("payload reflected raw", False, "script tag returned unescaped")
        after = session.get(BASE + "/api/v1/students", params={"per_page": 1}).json()
        record(f"payload {payload[:18]!r} no data change",
               after.get("data", {}).get("total") == total_before,
               f"total {total_before} -> {after.get('data', {}).get('total')}")


def check_session(session, label, role):
    response = session.get(BASE + "/api/v1/auth/me")
    body = response.json().get("data", {}) if response.status_code == 200 else {}
    record(f"{label} session is authenticated", response.status_code == 200
           and body.get("user", {}).get("role") == role,
           f"HTTP {response.status_code}, role {body.get('user', {}).get('role')}")


def check_csrf():
    # a fresh session, so the per-session API budget is untouched
    session = sign_in("student@ssms.edu", "Student#Demo2026")
    saved = session.headers.pop("X-CSRF-Token", "")
    response = session.post(BASE + "/api/v1/auth/password",
                            json={"current_password": "whatever-it-is", "new_password": "N3w#Password!x"})
    record("csrf token enforced", response.status_code == 403,
           f"HTTP {response.status_code} {response.text[:80]}")
    session.headers["X-CSRF-Token"] = saved


def check_rate_limit():
    session = requests.Session()
    session.verify = False
    session.headers["X-Forwarded-For"] = "10.10.10.99"
    codes = []
    for _ in range(7):
        codes.append(session.post(BASE + "/api/v1/auth/login",
                                  json={"email": "student@ssms.edu", "password": "wrong-password-1"}).status_code)
    record("login rate limited", 429 in codes, "status codes " + str(codes))


def main():
    server = None
    if not os.environ.get("SSMS_DAST_BASE"):
        server = subprocess.Popen([sys.executable, "run.py", "--https"], cwd=str(ROOT),
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_for(BASE):
            raise SystemExit("the application did not answer on " + BASE)
        reset_limits()
        anonymous = requests.Session()
        anonymous.verify = False
        scan_pages(anonymous, "anonymous")
        student = sign_in("student@ssms.edu", "Student#Demo2026")
        check_session(student, "student", "student")
        check_csrf()
        scan_payloads(student)
        scan_pages(student, "student")
        admin = sign_in("admin@ssms.edu", "Admin#Demo2026", mfa=True)
        check_session(admin, "admin", "admin")
        scan_pages(admin, "admin")
        check_rate_limit()
    finally:
        if server:
            server.terminate()
            server.wait(timeout=10)

    failed = [c for c in CHECKS if c["result"] == "FAIL"]
    summary = {"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
               "base_url": BASE, "checks": CHECKS,
               "total": len(CHECKS), "passed": len(CHECKS) - len(failed), "failed": len(failed)}
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"\n{summary['passed']}/{summary['total']} checks passed -> {REPORT}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
