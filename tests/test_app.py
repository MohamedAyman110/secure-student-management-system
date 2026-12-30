"""Application tests: schema, validators, auth, RBAC, uploads and the API envelope.

    python -m pytest tests -q
"""
import io
import re

import pytest

STUDENT = {"email": "student@ssms.edu", "password": "Student#Demo2026"}


def csrf_from(html: str) -> str:
    match = re.search(r'name="csrf-token" content="([^"]+)"', html)
    return match.group(1) if match else ""


def sign_in(client, creds=STUDENT):
    response = client.post("/api/v1/auth/login", json=creds)
    assert response.status_code == 200, response.get_json()
    page = client.get("/profile")
    return csrf_from(page.get_data(as_text=True))


# ------------------------------------------------------------------ schema
def test_seed_is_deterministic(app):
    from app import db
    with app.app_context():
        assert db.query("SELECT COUNT(*) AS n FROM students", one=True)["n"] == 1284
        assert db.query("SELECT COUNT(*) AS n FROM courses", one=True)["n"] == 8
        assert db.query("SELECT COUNT(*) AS n FROM users", one=True)["n"] >= 3


def test_audit_table_is_append_only(app):
    from app import db
    with app.app_context():
        db.execute("INSERT INTO audit_events (ts, actor, role, action, target, result, ip, request_id) "
                   "VALUES ('2026-01-01T00:00:00Z','test','admin','test.append','x','OK','127.0.0.1','r')")
        with pytest.raises(Exception):
            db.execute("UPDATE audit_events SET actor='other' WHERE action='test.append'")
        with pytest.raises(Exception):
            db.execute("DELETE FROM audit_events WHERE action='test.append'")


# -------------------------------------------------------------- validators
@pytest.mark.parametrize("value", ["a@b.co", "student@ssms.edu"])
def test_email_accepts_valid(value):
    from app.security.validators import validate_email
    cleaned, error = validate_email(value)
    assert error is None and cleaned == value.lower()


@pytest.mark.parametrize("value", ["no-at", "a@b", "x@y.z<script>", "", "a" * 300 + "@b.co"])
def test_email_rejects_invalid(value):
    from app.security.validators import validate_email
    cleaned, error = validate_email(value)
    assert cleaned is None and error


@pytest.mark.parametrize("value", ["Ahmed Ali", "منى محمود", "O'Brien-Smith"])
def test_name_accepts_valid(value):
    from app.security.validators import validate_name
    cleaned, error = validate_name(value)
    assert error is None and cleaned == value.strip()


@pytest.mark.parametrize("value", ["Ahmed1", "<script>", "A", "-lead", "x" * 90])
def test_name_rejects_invalid(value):
    from app.security.validators import validate_name
    cleaned, error = validate_name(value)
    assert cleaned is None and error


def test_pagination_is_clamped():
    from app.security.validators import validate_pagination
    page, per_page = validate_pagination(10 ** 9, 10 ** 9)
    assert page <= 10000 and per_page <= 50
    assert validate_pagination("-1", "0") == (1, 20)


def test_search_query_is_capped():
    from app.security.validators import validate_search_query
    value, truncated = validate_search_query("x" * 500)
    assert truncated is True and len(value) == 100


# ------------------------------------------------------------------ HTTP
def test_health_and_anonymous_api(client):
    assert client.get("/healthz").status_code == 200
    response = client.get("/api/v1/students")
    assert response.status_code == 401
    assert response.get_json()["error"]["code"]


def test_login_sets_hardened_cookie(client):
    response = client.post("/api/v1/auth/login", json=STUDENT)
    assert response.status_code == 200
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Lax" in cookie


def test_login_failure_is_generic(client):
    wrong_password = client.post("/api/v1/auth/login",
                                 json={"email": "student@ssms.edu", "password": "wrong-password-here"})
    unknown_user = client.post("/api/v1/auth/login",
                               json={"email": "nobody@ssms.edu", "password": "wrong-password-here"})
    assert wrong_password.status_code == unknown_user.status_code == 401
    # the same code and the same words, so the response never says which field was wrong
    assert wrong_password.get_json()["error"] == unknown_user.get_json()["error"]


def test_rbac_blocks_student_from_admin_api(client):
    sign_in(client)
    response = client.get("/api/v1/audit-events")
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "FORBIDDEN"


def test_csrf_token_required_for_unsafe_methods(client):
    sign_in(client)
    response = client.post("/api/v1/auth/password",
                           json={"current_password": STUDENT["password"], "new_password": "N3w#Password!x"})
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "CSRF_INVALID"


def test_sql_injection_is_data_not_syntax(client):
    token = sign_in(client)
    response = client.get("/api/v1/students", query_string={"q": "'; DROP TABLE students;--"},
                          headers={"X-CSRF-Token": token})
    assert response.status_code in (200, 403)
    from app import db
    with client.application.app_context():
        assert db.query("SELECT COUNT(*) AS n FROM students", one=True)["n"] == 1284


def test_security_headers_present(client):
    response = client.get("/login")
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    assert "unsafe-inline" not in response.headers["Content-Security-Policy"].split("script-src")[1].split(";")[0]
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "Referrer-Policy" in response.headers


def test_upload_rejects_spoofed_type(app, client):
    from app import db
    with app.app_context():
        sid = db.query("SELECT id FROM students ORDER BY id LIMIT 1", one=True)["id"]
    token = sign_in(client)
    data = {"file": (io.BytesIO(b"<?php system($_GET['c']); ?>"), "transcript.pdf"),
            "doc_type": "transcript", "csrf_token": token}
    response = client.post(f"/api/v1/students/{sid}/documents", data=data,
                           content_type="multipart/form-data", headers={"X-CSRF-Token": token})
    assert response.status_code in (400, 403, 415), response.get_json()


def test_unknown_route_returns_json_for_api(client):
    response = client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "NOT_FOUND"


def test_integrity_manifest_verifies(app):
    from app.security import integrity
    with app.app_context():
        report = integrity.verify()
    assert report["ok"] is True, report


# ------------------------------------------------- the vulnerability catalogue
def test_catalogue_has_27_entries_and_each_one_is_blocked(app):
    from app.vulnerable.catalog import CATALOG, BY_AREA
    from app.vulnerable.fixtures import FIXTURES
    assert len(CATALOG) == 27
    assert set(BY_AREA) == {"Input and injection", "Memory safety", "Secrets and pipelines",
                            "Authentication and sessions", "Files and uploads",
                            "Web output and requests", "Code and resource limits"}
    with app.app_context():
        for key in CATALOG:
            outcome = FIXTURES[key]()
            assert outcome["blocked"] is True, key
            assert outcome["vulnerable"] and outcome["secure"], key


def test_catalogue_is_complete_and_scored():
    from app.vulnerable.catalog import CATALOG, BY_AREA
    from app.vulnerable.cvss import base_score
    for key, entry in CATALOG.items():
        assert entry["vector"].startswith("CVSS:3.1/"), key
        assert entry["score"] == base_score(entry["vector"]), key
        assert entry["severity"] in {"Low", "Medium", "High", "Critical"}, key
        assert entry["area"] in BY_AREA, key
        assert entry["tc"].startswith("TC-"), key


def test_no_production_module_imports_the_insecure_fixtures():
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "app"
    offenders = []
    for path in root.rglob("*.py"):
        if "vulnerable" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        if re.search(r"from\s+\.{1,2}vulnerable|import\s+vulnerable", text) and "lab_routes" not in path.name:
            offenders.append(str(path.relative_to(root)))
    assert offenders == [], offenders


# ------------------------------------------------- doctor grade entry page
def _admin_client(app):
    import pyotp
    from app import db
    from app.security import crypto
    client = app.test_client()
    data = client.post("/api/v1/auth/login",
                       json={"email": "admin@ssms.edu", "password": "Admin#Demo2026"}).get_json()["data"]
    with app.app_context():
        secret = crypto.decrypt(db.query("SELECT mfa_secret_enc FROM users WHERE email = ?",
                                         ("admin@ssms.edu",), one=True)["mfa_secret_enc"])
    client.post("/api/v1/auth/mfa/verify",
                json={"challenge_id": data["challenge_id"], "code": pyotp.TOTP(secret).now()})
    return client


def _doctor_client(app):
    import pyotp
    from app import db
    from app.security import crypto
    client = app.test_client()
    data = client.post("/api/v1/auth/login",
                       json={"email": "doctor@ssms.edu", "password": "Doctor#Demo2026"}).get_json()["data"]
    with app.app_context():
        secret = crypto.decrypt(db.query("SELECT mfa_secret_enc FROM users WHERE email = ?",
                                         ("doctor@ssms.edu",), one=True)["mfa_secret_enc"])
    client.post("/api/v1/auth/mfa/verify",
                json={"challenge_id": data["challenge_id"], "code": pyotp.TOTP(secret).now()})
    return client


def test_grade_page_is_staff_only(app, client):
    sign_in(client)                                   # student session
    assert client.get("/grades/entry").status_code == 403
    doctor = _doctor_client(app)
    page = doctor.get("/grades/entry")
    assert page.status_code == 200
    assert "Enter a grade" in page.get_data(as_text=True)


def test_grade_page_creates_then_updates_the_same_row(app):
    import re
    from app import db
    doctor = _doctor_client(app)
    html = doctor.get("/grades/entry?course_id=1").get_data(as_text=True)
    token = re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)
    with app.app_context():
        student = db.query("""SELECT s.id, s.student_code FROM students s
                              WHERE s.deleted_at IS NULL AND s.id NOT IN
                                    (SELECT student_id FROM grades WHERE course_id = 1)
                              LIMIT 1""", one=True)
        db.execute("INSERT OR IGNORE INTO enrollments (student_id, course_id) VALUES (?, 1)",
                   (student["id"],))
    created = doctor.post("/grades/entry", data={"csrf_token": token, "course_id": 1,
                                                 "student_id": student["id"], "score": "91"})
    assert created.status_code == 302
    with app.app_context():
        first = db.query("SELECT * FROM grades WHERE student_id = ? AND course_id = 1",
                         (student["id"],), one=True)
    assert first["score"] == 91.0
    updated = doctor.post("/grades/entry", data={"csrf_token": token, "course_id": 1,
                                                 "student_id": student["id"], "score": "88.5"},
                          follow_redirects=True)
    assert updated.status_code == 200
    with app.app_context():
        second = db.query("SELECT * FROM grades WHERE student_id = ? AND course_id = 1",
                          (student["id"],), one=True)
        actions = [row["action"] for row in db.query(
            "SELECT action FROM audit_events WHERE action LIKE 'grade:%' ORDER BY id DESC LIMIT 2")]
    assert second["id"] == first["id"] and second["score"] == 88.5   # updated, not duplicated
    assert actions == ["grade:update", "grade:create"]


def test_grade_page_rejects_an_out_of_range_score(app):
    import re
    from app import db
    doctor = _doctor_client(app)
    html = doctor.get("/grades/entry?course_id=1").get_data(as_text=True)
    token = re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)
    student_id = re.findall(r"student_id=(\d+)", html)[0]
    response = doctor.post("/grades/entry", data={"csrf_token": token, "course_id": 1,
                                                  "student_id": student_id, "score": "500"})
    body = response.get_data(as_text=True)
    assert response.status_code == 400
    assert "field-error" in body and 'value="500"' in body
    with app.app_context():
        assert db.query("SELECT score FROM grades WHERE student_id = ? AND course_id = 1",
                        (int(student_id),), one=True)["score"] != 500


def test_grade_page_requires_a_csrf_token(app):
    doctor = _doctor_client(app)
    response = doctor.post("/grades/entry", data={"course_id": 1, "student_id": 1, "score": "70"})
    assert response.status_code == 403
    body = response.get_json(silent=True) or {}
    text = response.get_data(as_text=True)
    assert (body.get("error", {}).get("code") == "CSRF_INVALID") or ("403" in text)


def test_every_lab_attack_returns_both_columns(app):
    """No lab card may ever answer 500, or with only one column.

    The page promises the insecure outcome and the hardened outcome for every
    row, and a platform that cannot run a check must say so instead of showing
    a false "not blocked".
    """
    from app.vulnerable.catalog import CATALOG
    doctor = None
    client = _admin_client(app)
    page = client.get("/lab").get_data(as_text=True)
    token = re.search(r'name="csrf-token" content="([^"]+)"', page).group(1)
    keys = list(CATALOG) + ["xss", "csrf", "upload_spoof", "oversized_search",
                            "pagination_abuse", "csv_formula", "memory_overflow"]
    for index, key in enumerate(keys):
        response = client.post(f"/lab/fire/{key}", headers={
            "X-CSRF-Token": token, "X-Forwarded-For": f"10.90.{index}.7"})
        assert response.status_code == 200, (key, response.status_code)
        body = response.get_json()["data"]
        assert body["vulnerable"], key
        assert body["secure"], key
        assert body["status"] in {"blocked", "not_applicable"}, (key, body["status"])
