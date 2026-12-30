"""The JSON API layer: one envelope, one error shape, role checks on every route."""
import csv
import io
import sqlite3
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, request, send_file

from .. import config
from ..db import execute, get_db, query, scalar
from ..security import validators
from ..security.audit import log_event
from ..security.auth import (bump_challenge_attempts, challenge_user, consume_challenge,
                             create_session, current_session, current_user, destroy_session,
                             find_user_by_email, hash_password, issue_challenge,
                             rotate_session, set_session_cookie, clear_session_cookie,
                             totp_secret_for, totp_verify, verify_password)
from ..security.crypto import decrypt, encrypt, mask_national_id, mask_phone
from ..security.errors import ApiError, ok, pagination_meta
from ..security.files import delete_stored, resolve_download, save_upload
from ..security.integrity import verify as verify_integrity
from ..security.limits import client_ip, enforce_rate
from ..security.rbac import require_role, require_self_or

api_bp = Blueprint("api", __name__)

EXEMPT_FROM_API_LIMIT = {"api.login", "api.register", "api.mfa_verify"}


@api_bp.before_request
def _rate_limit():
    if request.endpoint in EXEMPT_FROM_API_LIMIT:
        return
    session = current_session()
    key = f"api:{session['sid_hash']}" if session else f"api_ip:{client_ip()}"
    enforce_rate(key, "api")


# --------------------------------------------------------------------- helpers
def body() -> dict:
    if not request.is_json:
        raise ApiError("MALFORMED_JSON", 400)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ApiError("MALFORMED_JSON", 400)
    return payload


def parse_id(raw) -> int:
    if not isinstance(raw, str) or not raw.isdigit():
        raise ApiError("VALIDATION_ERROR", 400, "identifier must be a positive whole number")
    value = int(raw)
    if value < 1 or value > config.MAX_PAGE * 1000:
        raise ApiError("VALIDATION_ERROR", 400, "identifier is out of range")
    return value


def student_json(row, include_admin=False) -> dict:
    data = {
        "id": row["id"],
        "student_code": row["student_code"],
        "full_name": row["full_name"],
        "email": row["email"],
        "level": row["level"],
        "status": row["status"],
        "dob": row["dob"],
        "phone": mask_phone(row["phone_last4"]),
        "created_at": row["created_at"],
    }
    if include_admin:
        data["national_id"] = mask_national_id(decrypt(row["national_id_enc"]))
        data["deleted_at"] = row["deleted_at"]
    return data


def user_json(user) -> dict:
    return {"id": user["id"], "email": user["email"], "role": user["role"],
            "name": user["full_name"], "mfa_enabled": bool(user["mfa_enabled"]),
            "student_id": user["student_id"]}


def audit_json(row) -> dict:
    return {"id": row["id"], "ts": row["ts"], "actor": row["actor"], "role": row["role"],
            "action": row["action"], "target": row["target"], "result": row["result"],
            "ip": row["ip"], "request_id": row["request_id"]}


def _finish_login(user, ip) -> Response:
    sid, _csrf = rotate_session(user["id"], ip, request.headers.get("User-Agent", ""),
                                request.cookies.get(config.Config.SESSION_COOKIE_NAME))
    execute("UPDATE users SET failed_attempts = 0, last_login_at = "
            "strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?", (user["id"],))
    payload, status = ok({"user": user_json(user), "mfa_required": False})
    return set_session_cookie(payload, sid)


# ------------------------------------------------------------------------ auth
@api_bp.post("/auth/register")
def register():
    ip = client_ip()
    enforce_rate(f"register_ip:{ip}", "login_ip")
    payload = body()
    allowed = {"full_name", "email", "password", "role", "student_code"}
    for problem in validators.reject_unknown_keys(payload, allowed):
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       {"body": problem})
    role = str(payload.get("role") or "student").lower()
    if role != "student":
        raise ApiError("VALIDATION_ERROR", 400, "Self-registration is for students only.",
                       {"role": "role must be student"})
    errors = {}
    name, err = validators.validate_name(payload.get("full_name"))
    if err:
        errors["full_name"] = err
    email, err = validators.validate_email(payload.get("email"))
    if err:
        errors["email"] = err
    password, err = validators.validate_password(payload.get("password"))
    if err:
        errors["password"] = err
    code, err = validators.validate_student_code(payload.get("student_code"))
    if err:
        errors["student_code"] = err
    if errors:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.", errors)
    student = query("SELECT * FROM students WHERE student_code = ? AND deleted_at IS NULL",
                    (code,), one=True)
    if student is None:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       {"student_code": "no student record matches this code"})
    if find_user_by_email(email):
        raise ApiError("CONFLICT", 409, "An account with this email already exists.")
    user_id = execute(
        """INSERT INTO users (email, password_hash, full_name, role, student_id)
           VALUES (?, ?, ?, 'student', ?)""",
        (email, hash_password(password), name, student["id"]))
    user = {"id": user_id, "email": email, "role": "student", "full_name": name,
            "mfa_enabled": 0, "student_id": student["id"]}
    log_event(actor=email, role="student", action="register", target="/api/v1/auth/register",
              result="OK", ip=ip, detail=f"linked student {code}")
    return ok({"user": user_json(user)}, status=201)


@api_bp.post("/auth/login")
def login():
    ip = client_ip()
    payload = body()
    email = str(payload.get("email") or "").strip()
    password = str(payload.get("password") or "")
    enforce_rate(f"login_ip:{ip}", "login_ip")
    enforce_rate(f"login_account:{email.lower()}", "login_account")

    user = find_user_by_email(email)
    if user is None or not verify_password(password, user["password_hash"]):
        if user:
            execute("UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?",
                    (user["id"],))
            if user["failed_attempts"] + 1 >= 10:
                execute("UPDATE users SET is_active = 0 WHERE id = ?", (user["id"],))
                log_event(actor=email, role=user["role"], action="login:lockout",
                          target="/api/v1/auth/login", result="BLOCKED", ip=ip,
                          detail="ten consecutive failures, account locked")
                raise ApiError("RATE_LIMITED", 423,
                               "This account is locked. Contact an administrator.")
        log_event(actor=email or "unknown", role=(user or {}).get("role", "none"),
                  action="login", target="/api/v1/auth/login", result="FAIL", ip=ip,
                  detail="invalid credentials")
        raise ApiError("INVALID_CREDENTIALS", 401)

    if user["mfa_enabled"]:
        challenge_id = issue_challenge(user["id"])
        log_event(actor=email, role=user["role"], action="login:password",
                  target="/api/v1/auth/login", result="OK", ip=ip,
                  detail="mfa challenge issued")
        return ok({"mfa_required": True, "challenge_id": challenge_id})

    log_event(actor=email, role=user["role"], action="login",
              target="/api/v1/auth/login", result="OK", ip=ip)
    return _finish_login(user, ip)


@api_bp.post("/auth/mfa/verify")
def mfa_verify():
    ip = client_ip()
    payload = body()
    challenge_id = str(payload.get("challenge_id") or "")
    code = str(payload.get("code") or "")
    enforce_rate(f"mfa:{challenge_id or ip}", "mfa")
    row = challenge_user(challenge_id)
    if row is None:
        raise ApiError("UNAUTHENTICATED", 401, "The challenge is unknown or has expired.")
    if not totp_verify(totp_secret_for(row), code):
        attempts = bump_challenge_attempts(challenge_id)
        log_event(actor=row["email"], role=row["role"], action="login:mfa",
                  target="/api/v1/auth/mfa/verify", result="FAIL", ip=ip,
                  detail=f"invalid TOTP code (attempt {attempts})")
        raise ApiError("UNAUTHENTICATED", 401, "The code is not valid.")
    consume_challenge(challenge_id)
    user = {"id": row["user_id"], "email": row["email"], "role": row["role"],
            "full_name": row["full_name"], "mfa_enabled": 1,
            "student_id": row["student_id"]}
    log_event(actor=row["email"], role=row["role"], action="login:mfa",
              target="/api/v1/auth/mfa/verify", result="OK", ip=ip)
    return _finish_login(user, ip)


@api_bp.post("/auth/logout")
def logout():
    user = current_user()
    sid = request.cookies.get(config.Config.SESSION_COOKIE_NAME)
    destroy_session(sid)
    if user:
        log_event(actor=user["email"], role=user["role"], action="logout",
                  target="/api/v1/auth/logout", result="OK", ip=client_ip())
    response = clear_session_cookie(Response(status=204))
    return response


@api_bp.get("/auth/me")
@require_role("admin", "doctor", "student")
def me():
    return ok({"user": user_json(current_user())})


@api_bp.post("/auth/password")
@require_role("admin", "doctor", "student")
def change_password():
    user = current_user()
    payload = body()
    current = str(payload.get("current_password") or "")
    new_password, err = validators.validate_password(payload.get("new_password"))
    if err:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       {"new_password": err})
    if not verify_password(current, user["password_hash"]):
        log_event(actor=user["email"], role=user["role"], action="password:change",
                  target="/api/v1/auth/password", result="FAIL", ip=client_ip())
        raise ApiError("UNAUTHENTICATED", 401, "The current password is not correct.")
    execute("UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(new_password), user["id"]))
    log_event(actor=user["email"], role=user["role"], action="password:change",
              target="/api/v1/auth/password", result="OK", ip=client_ip())
    return Response(status=204)


# -------------------------------------------------------------------- students
STUDENT_WHERE = (
    "FROM students WHERE deleted_at IS NULL "
    "AND (? = '' OR full_name LIKE ? OR student_code LIKE ? OR email LIKE ?) "
    "AND (? = 0 OR level = ?) "
    "AND (? = '' OR status = ?)"
)
STUDENT_COUNT_SQL = "SELECT COUNT(*) " + STUDENT_WHERE
STUDENT_LIST_SQL = {column: "SELECT * " + STUDENT_WHERE + " ORDER BY " + column +
                    " LIMIT ? OFFSET ?" for column in sorted(validators.SORT_FIELDS)}


@api_bp.get("/students")
@require_role("admin", "doctor")
def list_students():
    q_raw = request.args.get("q")
    q, truncated = validators.validate_search_query(q_raw)
    page, per_page = validators.validate_pagination(request.args.get("page", 1),
                                                    request.args.get("per_page", 20))
    level = request.args.get("level", "").strip()
    status = request.args.get("status", "").strip()
    sort = request.args.get("sort", "student_code").strip()
    if sort not in STUDENT_LIST_SQL:
        sort = "student_code"

    level_value = 0
    if level:
        level_value, err = validators.validate_int_range("level", level, 1, 4)
        if err:
            raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                           {"level": err})
    status_value = ""
    if status:
        status_value, err = validators.validate_status(status)
        if err:
            raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                           {"status": err})

    like = f"%{q}%"
    filters = (q, like, like, like, level_value, level_value, status_value, status_value)
    total = scalar(STUDENT_COUNT_SQL, filters)
    offset = (page - 1) * per_page            # computed after validation only
    rows = query(STUDENT_LIST_SQL[sort], filters + (per_page, offset))
    meta = pagination_meta(page, per_page, total)
    if truncated:
        meta["query_truncated"] = True
        meta["query_limit"] = config.MAX_QUERY_LEN
    return ok({"items": [student_json(r) for r in rows]}, meta)


@api_bp.post("/students")
@require_role("admin")
def create_student():
    payload = body()
    clean, errors = validators.validate_student(payload)
    if errors:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       dict(errors))
    exists = query("SELECT id FROM students WHERE student_code = ?",
                   (clean["student_code"],), one=True)
    if exists:
        raise ApiError("CONFLICT", 409, "A student with this code already exists.")
    try:
        student_id = execute(
            """INSERT INTO students
               (student_code, full_name, email, level, status, dob,
                phone_enc, phone_last4, national_id_enc)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (clean["student_code"], clean["full_name"], clean["email"], clean["level"],
             clean.get("status") or "active", clean.get("dob"),
             encrypt(clean.get("phone")) if clean.get("phone") else None,
             (clean.get("phone") or "")[-4:] or None,
             encrypt(clean.get("national_id")) if clean.get("national_id") else None))
    except sqlite3.IntegrityError:
        raise ApiError("CONFLICT", 409, "A student with this code already exists.")
    log_event(actor=current_user()["email"], role="admin", action="student:create",
              target=f"/api/v1/students/{student_id}", result="OK", ip=client_ip())
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    return ok({"student": student_json(row, include_admin=True)}, status=201)


@api_bp.get("/students/<sid>")
@require_self_or("admin", "doctor", id_arg="sid")
def get_student(sid):
    student_id = parse_id(sid)
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    if row is None:
        raise ApiError("NOT_FOUND", 404)
    user = current_user()
    if row["deleted_at"] and user["role"] != "admin":
        raise ApiError("NOT_FOUND", 404)
    return ok({"student": student_json(row, include_admin=(user["role"] == "admin"))})


@api_bp.patch("/students/<sid>")
@require_self_or("admin", id_arg="sid")
def patch_student(sid):
    student_id = parse_id(sid)
    user = current_user()
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    if row is None or (row["deleted_at"] and user["role"] != "admin"):
        raise ApiError("NOT_FOUND", 404)
    payload = body()
    allowed = validators.STUDENT_ALLOWED if user["role"] == "admin" \
        else validators.STUDENT_SELF_ALLOWED
    clean, errors = validators.validate_student(payload, partial=True, allowed=allowed)
    if errors:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       dict(errors))
    if not clean:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       {"body": "no updatable field was supplied"})

    sets, args = [], []
    for field, value in clean.items():
        if field == "phone":
            sets.append("phone_enc = ?")
            args.append(encrypt(value) if value else None)
            sets.append("phone_last4 = ?")
            args.append(value[-4:] if value else None)
        elif field == "national_id":
            sets.append("national_id_enc = ?")
            args.append(encrypt(value) if value else None)
        else:
            sets.append(f"{field} = ?")
            args.append(value)
    sets.append("updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')")
    args.append(student_id)
    execute(f"UPDATE students SET {', '.join(sets)} WHERE id = ?", tuple(args))
    log_event(actor=user["email"], role=user["role"], action="student:update",
              target=f"/api/v1/students/{student_id}", result="OK", ip=client_ip())
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    return ok({"student": student_json(row, include_admin=(user["role"] == "admin"))})


@api_bp.delete("/students/<sid>")
@require_role("admin")
def delete_student(sid):
    student_id = parse_id(sid)
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    if row is None:
        raise ApiError("NOT_FOUND", 404)
    execute("UPDATE students SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'), "
            "status = 'graduated' WHERE id = ?", (student_id,))
    log_event(actor=current_user()["email"], role="admin", action="student:delete",
              target=f"/api/v1/students/{student_id}", result="OK", ip=client_ip(),
              detail=f"soft delete of {row['student_code']}")
    return Response(status=204)


@api_bp.get("/students/<sid>/courses")
@require_self_or("admin", "doctor", id_arg="sid")
def student_courses(sid):
    student_id = parse_id(sid)
    rows = query(
        """SELECT c.id, c.code, c.title, c.credits, g.score
           FROM enrollments e JOIN courses c ON c.id = e.course_id
           LEFT JOIN grades g ON g.student_id = e.student_id AND g.course_id = c.id
           WHERE e.student_id = ? ORDER BY c.code""", (student_id,))
    return ok({"items": [dict(r) for r in rows]})


@api_bp.post("/students/<sid>/grades")
@require_role("admin", "doctor")
def create_grade(sid):
    student_id = parse_id(sid)
    if query("SELECT id FROM students WHERE id = ?", (student_id,), one=True) is None:
        raise ApiError("NOT_FOUND", 404)
    payload = body()
    clean, errors = validators.validate_grade(payload, require_course=True)
    if errors:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       dict(errors))
    if query("SELECT id FROM courses WHERE id = ?", (clean["course_id"],), one=True) is None:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       {"course_id": "course does not exist"})
    execute("INSERT OR IGNORE INTO enrollments (student_id, course_id) VALUES (?, ?)",
            (student_id, clean["course_id"]))
    existing = query("SELECT id FROM grades WHERE student_id = ? AND course_id = ?",
                     (student_id, clean["course_id"]), one=True)
    if existing:
        execute("UPDATE grades SET score = ?, graded_by = ?, "
                "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?",
                (clean["score"], current_user()["id"], existing["id"]))
        grade_id = existing["id"]
    else:
        grade_id = execute(
            "INSERT INTO grades (student_id, course_id, score, graded_by) VALUES (?, ?, ?, ?)",
            (student_id, clean["course_id"], clean["score"], current_user()["id"]))
    log_event(actor=current_user()["email"], role=current_user()["role"],
              action="grade:create", target=f"/api/v1/grades/{grade_id}", result="OK",
              ip=client_ip())
    row = query("SELECT * FROM grades WHERE id = ?", (grade_id,), one=True)
    return ok({"grade": dict(row)}, status=201)


@api_bp.patch("/grades/<gid>")
@require_role("admin", "doctor")
def patch_grade(gid):
    grade_id = parse_id(gid)
    payload = body()
    clean, errors = validators.validate_grade(payload, require_course=False)
    if errors:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       dict(errors))
    row = query("SELECT * FROM grades WHERE id = ?", (grade_id,), one=True)
    if row is None:
        raise ApiError("NOT_FOUND", 404)
    execute("UPDATE grades SET score = ?, graded_by = ?, "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?",
            (clean["score"], current_user()["id"], grade_id))
    log_event(actor=current_user()["email"], role=current_user()["role"],
              action="grade:update", target=f"/api/v1/grades/{grade_id}", result="OK",
              ip=client_ip())
    row = query("SELECT * FROM grades WHERE id = ?", (grade_id,), one=True)
    return ok({"grade": dict(row)})


# --------------------------------------------------------------------- courses
@api_bp.get("/courses")
@require_role("admin", "doctor", "student")
def list_courses():
    rows = query("""SELECT c.*, u.full_name AS doctor_name,
                           (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS enrolled
                    FROM courses c LEFT JOIN users u ON u.id = c.doctor_id
                    ORDER BY c.code""")
    return ok({"items": [dict(r) for r in rows]})


@api_bp.post("/courses")
@require_role("admin")
def create_course():
    payload = body()
    clean, errors = validators.validate_course(payload)
    if errors:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       dict(errors))
    if query("SELECT id FROM courses WHERE code = ?", (clean["code"],), one=True):
        raise ApiError("CONFLICT", 409, "A course with this code already exists.")
    course_id = execute("INSERT INTO courses (code, title, doctor_id, credits) VALUES (?, ?, ?, ?)",
                        (clean["code"], clean["title"], clean.get("doctor_id"),
                         clean.get("credits", 3)))
    log_event(actor=current_user()["email"], role="admin", action="course:create",
              target=f"/api/v1/courses/{course_id}", result="OK", ip=client_ip())
    row = query("SELECT * FROM courses WHERE id = ?", (course_id,), one=True)
    return ok({"course": dict(row)}, status=201)


# ------------------------------------------------------------------ dashboards
@api_bp.get("/dashboard/admin")
@require_role("admin")
def admin_dashboard():
    counters = {
        "students": scalar("SELECT COUNT(*) FROM students WHERE deleted_at IS NULL"),
        "active_courses": scalar("SELECT COUNT(*) FROM courses WHERE is_active = 1"),
        "active_sessions": scalar(
            "SELECT COUNT(*) FROM sessions WHERE revoked = 0 AND expires_at > "
            "strftime('%Y-%m-%dT%H:%M:%fZ','now')"),
        "blocked_attempts": scalar(
            "SELECT COUNT(*) FROM audit_events WHERE result IN ('DENIED','BLOCKED') "
            "AND ts >= strftime('%Y-%m-%dT%H:%M:%fZ','now','-7 days')"),
    }
    today = datetime.now(timezone.utc).date()
    counts = {r["d"]: r["c"] for r in query(
        """SELECT substr(ts, 1, 10) AS d, COUNT(*) AS c FROM audit_events
           WHERE ts >= ? GROUP BY d""", ((today - timedelta(days=13)).isoformat(),))}
    series = [{"date": (today - timedelta(days=13 - i)).isoformat(),
               "events": counts.get((today - timedelta(days=13 - i)).isoformat(), 0)}
              for i in range(14)]
    recent = query("SELECT * FROM audit_events ORDER BY id DESC LIMIT 10")
    return ok({"counters": counters, "series": series,
               "recent": [audit_json(r) for r in recent]})


@api_bp.get("/dashboard/student")
@require_role("student")
def student_dashboard():
    user = current_user()
    if not user["student_id"]:
        raise ApiError("NOT_FOUND", 404, "This account is not linked to a student record.")
    row = query("SELECT * FROM students WHERE id = ?", (user["student_id"],), one=True)
    if row is None:
        raise ApiError("NOT_FOUND", 404)
    courses = query(
        """SELECT c.code, c.title, c.credits, g.score
           FROM enrollments e JOIN courses c ON c.id = e.course_id
           LEFT JOIN grades g ON g.student_id = e.student_id AND g.course_id = c.id
           WHERE e.student_id = ? ORDER BY c.code""", (user["student_id"],))
    documents = query(
        """SELECT id, original_name, doc_type, size_bytes, created_at FROM documents
           WHERE student_id = ? AND deleted_at IS NULL ORDER BY id DESC""",
        (user["student_id"],))
    signins = query(
        """SELECT ts, ip, result FROM audit_events
           WHERE actor = ? AND action LIKE 'login%' ORDER BY id DESC LIMIT 5""",
        (user["email"],))
    return ok({"profile": student_json(row),
               "courses": [dict(r) for r in courses],
               "documents": [dict(r) for r in documents],
               "signins": [dict(r) for r in signins]})


# ------------------------------------------------------------------- documents
@api_bp.post("/students/<sid>/documents")
@require_self_or("admin", id_arg="sid")
def upload_document(sid):
    student_id = parse_id(sid)
    user = current_user()
    enforce_rate(f"upload:{user['id']}", "upload")
    if query("SELECT id FROM students WHERE id = ?", (student_id,), one=True) is None:
        raise ApiError("NOT_FOUND", 404)
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       {"file": "a file is required"})
    doc_type = (request.form.get("doc_type") or "").strip()
    if not validators.DOC_TYPE_RE.match(doc_type):
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       {"doc_type": "doc_type must be transcript, id_card, certificate, "
                                    "medical or other"})
    display_name, err = validators.validate_filename(upload.filename)
    if err:
        display_name = "upload." + (upload.filename.rsplit(".", 1)[-1] or "bin")
    saved = save_upload(upload.stream, upload.filename, doc_type)
    doc_id = execute(
        """INSERT INTO documents
           (student_id, original_name, stored_name, doc_type, mime_type, size_bytes,
            sha256, uploaded_by)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (student_id, display_name, saved["stored_name"], doc_type, saved["mime_type"],
         saved["size_bytes"], saved["sha256"], user["id"]))
    log_event(actor=user["email"], role=user["role"], action="document:upload",
              target=f"/api/v1/documents/{doc_id}", result="OK", ip=client_ip(),
              detail=f"{saved['size_bytes']} bytes sha256={saved['sha256'][:16]}")
    return ok({"file": {"id": doc_id, "name": display_name, "size": saved["size_bytes"],
                        "sha256": saved["sha256"], "doc_type": doc_type}}, status=201)


@api_bp.get("/students/<sid>/documents")
@require_self_or("admin", "doctor", id_arg="sid")
def list_documents(sid):
    student_id = parse_id(sid)
    rows = query(
        """SELECT id, original_name, doc_type, mime_type, size_bytes, sha256, created_at
           FROM documents WHERE student_id = ? AND deleted_at IS NULL ORDER BY id DESC""",
        (student_id,))
    return ok({"items": [dict(r) for r in rows]})


def _document_for_user(doc_id: str):
    document_id = parse_id(doc_id)
    row = query("SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL",
                (document_id,), one=True)
    if row is None:
        raise ApiError("NOT_FOUND", 404)
    user = current_user()
    if user["role"] == "student" and str(user["student_id"]) != str(row["student_id"]):
        from ..security.rbac import deny
        deny(user, f"document:{request.endpoint}", f"/api/v1/documents/{document_id}",
             reason="document belongs to another student")
    return row


@api_bp.get("/documents/<doc_id>/download")
@require_role("admin", "doctor", "student")
def download_document(doc_id):
    row = _document_for_user(doc_id)
    path = resolve_download(row["stored_name"])
    log_event(actor=current_user()["email"], role=current_user()["role"],
              action="document:download", target=f"/api/v1/documents/{row['id']}/download",
              result="OK", ip=client_ip())
    return send_file(path, mimetype=row["mime_type"], as_attachment=True,
                     download_name=row["original_name"])


@api_bp.delete("/documents/<doc_id>")
@require_role("admin", "student")
def delete_document(doc_id):
    row = _document_for_user(doc_id)
    execute("UPDATE documents SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') "
            "WHERE id = ?", (row["id"],))
    delete_stored(row["stored_name"])
    log_event(actor=current_user()["email"], role=current_user()["role"],
              action="document:delete", target=f"/api/v1/documents/{row['id']}",
              result="OK", ip=client_ip())
    return Response(status=204)


# ----------------------------------------------------------------- import/export
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_cell(value: str) -> str:
    """A spreadsheet must never treat imported text as a formula."""
    text = "" if value is None else str(value)
    if text.startswith(FORMULA_PREFIXES):
        return "'" + text
    return text


@api_bp.post("/imports/students")
@require_role("admin")
def import_students():
    user = current_user()
    enforce_rate(f"import:{user['id']}", "import")
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       {"file": "a CSV file is required"})
    raw = upload.stream.read(config.MAX_CSV_BYTES + 1)
    if len(raw) > config.MAX_CSV_BYTES:
        raise ApiError("PAYLOAD_TOO_LARGE", 413,
                       f"CSV files must be {config.MAX_CSV_BYTES // (1024 * 1024)} MB or smaller.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ApiError("VALIDATION_ERROR", 400, "The CSV file must be UTF-8 text.")
    reader = csv.reader(io.StringIO(text))
    rows = [row for row in reader if any(cell.strip() for cell in row)]
    if not rows:
        raise ApiError("VALIDATION_ERROR", 400, "The CSV file is empty.")
    header = [cell.strip().lower() for cell in rows[0]]
    required = {"student_code", "full_name", "email", "level"}
    if not required.issubset(set(header)):
        raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                       {"header": "the CSV needs the columns student_code, full_name, "
                                  "email, level"})
    if len(rows) - 1 > config.MAX_CSV_ROWS:
        raise ApiError("VALIDATION_ERROR", 400,
                       f"At most {config.MAX_CSV_ROWS} rows can be imported at once.")
    imported, rejected = 0, []
    for index, row in enumerate(rows[1:], start=2):
        record = dict(zip(header, row))
        clean, errors = validators.validate_student({
            "student_code": record.get("student_code", ""),
            "full_name": record.get("full_name", ""),
            "email": record.get("email", ""),
            "level": record.get("level", ""),
            "status": record.get("status") or "active",
        })
        if errors:
            rejected.append({"row": index, "reason": "; ".join(sorted(set(errors.values())))})
            continue
        if query("SELECT id FROM students WHERE student_code = ?",
                 (clean["student_code"],), one=True):
            rejected.append({"row": index, "reason": "student code already exists"})
            continue
        execute("""INSERT INTO students (student_code, full_name, email, level, status)
                   VALUES (?, ?, ?, ?, ?)""",
                (clean["student_code"], clean["full_name"], clean["email"],
                 clean["level"], clean.get("status") or "active"))
        imported += 1
    execute("""INSERT INTO import_jobs (ts, actor, filename, imported, rejected)
               VALUES (strftime('%Y-%m-%dT%H:%M:%fZ','now'), ?, ?, ?, ?)""",
            (user["email"], sanitize_cell(upload.filename)[:120], imported, len(rejected)))
    log_event(actor=user["email"], role="admin", action="import:students",
              target="/api/v1/imports/students", result="OK", ip=client_ip(),
              detail=f"imported={imported} rejected={len(rejected)}")
    return ok({"imported": imported, "rejected": rejected[:50],
               "rejected_total": len(rejected)})


@api_bp.get("/exports/students.csv")
@require_role("admin")
def export_students():
    user = current_user()
    enforce_rate(f"export:{user['id']}", "export")
    rows = query("""SELECT student_code, full_name, email, level, status
                    FROM students WHERE deleted_at IS NULL ORDER BY student_code""")
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["student_code", "full_name", "email", "level", "status"])
    for row in rows:
        writer.writerow([sanitize_cell(row["student_code"]), sanitize_cell(row["full_name"]),
                         sanitize_cell(row["email"]), row["level"], row["status"]])
    log_event(actor=user["email"], role="admin", action="export:students",
              target="/api/v1/exports/students.csv", result="OK", ip=client_ip(),
              detail=f"{len(rows)} rows")
    response = Response(buffer.getvalue(), mimetype="text/csv")
    response.headers["Content-Disposition"] = "attachment; filename=students.csv"
    return response


# ------------------------------------------------------------------------ audit
AUDIT_WHERE = (
    "FROM audit_events WHERE (? = '' OR action LIKE ?) "
    "AND (? = '' OR result = ?) "
    "AND (? = '' OR ts >= ?) "
    "AND (? = '' OR ts <= ?)"
)
AUDIT_COUNT_SQL = "SELECT COUNT(*) " + AUDIT_WHERE
AUDIT_LIST_SQL = "SELECT * " + AUDIT_WHERE + " ORDER BY id DESC LIMIT ? OFFSET ?"


@api_bp.get("/audit-events")
@require_role("admin")
def audit_events():
    page, per_page = validators.validate_pagination(request.args.get("page", 1),
                                                    request.args.get("per_page", 50))
    action = validators.validate_search_query(request.args.get("action", ""))[0]
    result = request.args.get("result", "").strip().upper()
    if result not in ("OK", "DENIED", "FAIL", "BLOCKED", ""):
        result = ""
    date_from = request.args.get("from", "").strip()
    date_to = request.args.get("to", "").strip()
    for label, value in (("from", date_from), ("to", date_to)):
        if value:
            try:
                datetime.strptime(value, "%Y-%m-%d")
            except ValueError:
                raise ApiError("VALIDATION_ERROR", 400, "The request contains invalid data.",
                               {label: "date must be YYYY-MM-DD"})
    filters = (action, f"%{action}%", result, result,
               date_from, date_from, date_to, date_to + "T23:59:59.999Z" if date_to else "")
    total = scalar(AUDIT_COUNT_SQL, filters)
    rows = query(AUDIT_LIST_SQL, filters + (per_page, (page - 1) * per_page))
    return ok({"items": [audit_json(r) for r in rows]},
              pagination_meta(page, per_page, total))


# --------------------------------------------------------------------- integrity
@api_bp.get("/integrity")
@require_role("admin")
def integrity_status():
    report = verify_integrity()
    if not report["ok"]:
        log_event(actor=current_user()["email"], role="admin", action="integrity:verify",
                  target="/api/v1/integrity", result="BLOCKED", ip=client_ip(),
                  detail=f"changed={report['changed']} missing={report['missing']}")
        raise ApiError("INTEGRITY_MISMATCH", 409,
                       "A protected file failed its integrity check.",
                       {"changed": report["changed"], "missing": report["missing"]})
    return ok(report)


# ------------------------------------------------------------- fault injection
@api_bp.post("/_test/fault")
@require_role("admin")
def fault_injection():
    """Test harness only: proves that an unexpected exception becomes a clean 500."""
    if __import__("os").environ.get("SSMS_FAULT_INJECTION") != "1":
        raise ApiError("NOT_FOUND", 404)
    if request.args.get("kind") == "db":
        raise sqlite3.OperationalError("no such table: secret_students_cache")
    raise RuntimeError("deliberate fault injection for test TC-01")
