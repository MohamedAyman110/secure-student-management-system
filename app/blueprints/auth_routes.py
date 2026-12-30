"""Browser sign-in, registration, TOTP challenge and sign-out."""
from flask import (Blueprint, make_response, redirect, render_template, request,
                   url_for)

from ..security.audit import log_event
from ..security.auth import (challenge_user, consume_challenge, create_session,
                             current_user, destroy_session, find_user_by_email,
                             issue_challenge, bump_challenge_attempts,
                             rotate_session, set_session_cookie, clear_session_cookie,
                             totp_secret_for, totp_verify, verify_password)
from ..security.errors import ApiError
from ..security.limits import client_ip, enforce_rate
from ..security import validators
from ..db import execute, query

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if current_user():
            return redirect(url_for("index"))
        return render_template("auth/login.html", next=request.args.get("next", ""))

    email = (request.form.get("email") or "").strip()
    password = request.form.get("password") or ""
    ip = client_ip()
    enforce_rate(f"login_ip:{ip}", "login_ip")
    enforce_rate(f"login_account:{email.lower()}", "login_account")

    user = find_user_by_email(email)
    if user is None or not verify_password(password, user["password_hash"]):
        if user:
            execute("UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?",
                    (user["id"],))
        log_event(actor=email or "unknown", role=(user or {}).get("role", "none"),
                  action="login", target="/login", result="FAIL", ip=ip,
                  detail="invalid credentials")
        return render_template("auth/login.html", error="Email or password is incorrect.",
                               next=request.form.get("next", "")), 401

    if user["mfa_enabled"]:
        challenge_id = issue_challenge(user["id"])
        log_event(actor=user["email"], role=user["role"], action="login:password",
                  target="/login", result="OK", ip=ip, detail="mfa challenge issued")
        return redirect(url_for("auth.mfa", challenge=challenge_id))

    sid, _csrf = rotate_session(user["id"], ip, request.headers.get("User-Agent", ""),
                                request.cookies.get("sid"))
    execute("UPDATE users SET failed_attempts = 0, last_login_at = "
            "strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?", (user["id"],))
    log_event(actor=user["email"], role=user["role"], action="login",
              target="/login", result="OK", ip=ip)
    target = request.form.get("next") or url_for("index")
    if not target.startswith("/"):
        target = url_for("index")
    response = make_response(redirect(target))
    return set_session_cookie(response, sid)


@auth_bp.route("/mfa", methods=["GET", "POST"])
def mfa():
    challenge_id = request.values.get("challenge", "")
    row = challenge_user(challenge_id) if challenge_id else None
    if row is None:
        return redirect(url_for("auth.login"))
    if request.method == "GET":
        return render_template("auth/mfa.html", challenge=challenge_id)

    ip = client_ip()
    enforce_rate(f"mfa:{challenge_id}", "mfa")
    code = (request.form.get("code") or "").strip()
    secret = totp_secret_for(row)
    if not totp_verify(secret, code):
        attempts = bump_challenge_attempts(challenge_id)
        log_event(actor=row["email"], role=row["role"], action="login:mfa",
                  target="/mfa", result="FAIL", ip=ip,
                  detail=f"invalid TOTP code (attempt {attempts})")
        return render_template("auth/mfa.html", challenge=challenge_id,
                               error="That code is not valid."), 401

    consume_challenge(challenge_id)
    sid, _csrf = rotate_session(row["user_id"], ip,
                                request.headers.get("User-Agent", ""),
                                request.cookies.get("sid"))
    execute("UPDATE users SET failed_attempts = 0, last_login_at = "
            "strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?", (row["user_id"],))
    log_event(actor=row["email"], role=row["role"], action="login:mfa",
              target="/mfa", result="OK", ip=ip)
    response = make_response(redirect(url_for("index")))
    return set_session_cookie(response, sid)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("auth/register.html")

    ip = client_ip()
    enforce_rate(f"register_ip:{ip}", "login_ip")
    form = {
        "full_name": request.form.get("full_name", ""),
        "email": request.form.get("email", ""),
        "student_code": request.form.get("student_code", ""),
        "password": request.form.get("password", ""),
    }
    errors = {}
    name, err = validators.validate_name(form["full_name"])
    if err:
        errors["full_name"] = err
    email, err = validators.validate_email(form["email"])
    if err:
        errors["email"] = err
    code, err = validators.validate_student_code(form["student_code"])
    if err:
        errors["student_code"] = err
    password, err = validators.validate_password(form["password"])
    if err:
        errors["password"] = err
    if request.form.get("password") != request.form.get("confirm_password"):
        errors["confirm_password"] = "the two passwords do not match"

    student = None
    if code:
        student = query("SELECT * FROM students WHERE student_code = ? AND deleted_at IS NULL",
                        (code,), one=True)
        if student is None:
            errors["student_code"] = "no student record matches this code"
    if email and find_user_by_email(email):
        errors["email"] = "an account with this email already exists"

    if errors:
        return render_template("auth/register.html", errors=errors, form=form), 400

    from ..security.auth import hash_password
    user_id = execute(
        """INSERT INTO users (email, password_hash, full_name, role, student_id)
           VALUES (?, ?, ?, 'student', ?)""",
        (email, hash_password(password), name, student["id"]))
    log_event(actor=email, role="student", action="register", target="/register",
              result="OK", ip=ip, detail=f"user {user_id} linked to student {code}")
    return redirect(url_for("auth.login"))


@auth_bp.route("/logout", methods=["POST"])
def logout():
    user = current_user()
    sid = request.cookies.get("sid")
    destroy_session(sid)
    log_event(actor=(user or {}).get("email", "anonymous"),
              role=(user or {}).get("role", "none"), action="logout",
              target="/logout", result="OK", ip=client_ip())
    response = make_response(redirect(url_for("auth.login")))
    return clear_session_cookie(response)
