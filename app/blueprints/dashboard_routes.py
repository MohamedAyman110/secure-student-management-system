"""Admin, doctor and student dashboards plus the student profile page."""
from datetime import datetime, timedelta, timezone

from flask import Blueprint, redirect, render_template, request, url_for

from ..db import execute, query, scalar
from ..security import validators
from ..security.audit import log_event
from ..security.auth import current_user
from ..security.crypto import encrypt, mask_phone
from ..security.limits import client_ip
from ..security.rbac import require_role

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.get("/admin")
@require_role("admin")
def admin_page():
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
        "SELECT substr(ts,1,10) AS d, COUNT(*) AS c FROM audit_events "
        "WHERE ts >= ? GROUP BY d", ((today - timedelta(days=13)).isoformat(),))}
    series = []
    for i in range(14):
        day = (today - timedelta(days=13 - i)).isoformat()
        series.append({"date": day, "events": counts.get(day, 0)})
    peak = max([s["events"] for s in series] + [1])
    recent = query("SELECT * FROM audit_events ORDER BY id DESC LIMIT 10")
    return render_template("admin/dashboard.html", counters=counters, series=series,
                           peak=peak, recent=recent)


@dashboard_bp.get("/doctor")
@require_role("doctor")
def doctor_page():
    user = current_user()
    courses = query(
        """SELECT c.*, (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id)
                  AS enrolled FROM courses c WHERE c.doctor_id = ? OR c.doctor_id IS NULL
           ORDER BY c.code""", (user["id"],))
    recent = query(
        """SELECT g.id, g.score, g.updated_at, s.full_name, s.student_code, c.code AS course
           FROM grades g JOIN students s ON s.id = g.student_id
           JOIN courses c ON c.id = g.course_id
           WHERE g.graded_by = ? ORDER BY g.updated_at DESC LIMIT 10""", (user["id"],))
    return render_template("admin/doctor.html", courses=courses, recent=recent)


@dashboard_bp.get("/dashboard")
@require_role("student")
def student_page():
    user = current_user()
    if not user["student_id"]:
        return redirect(url_for("dashboard.profile_page"))
    row = query("SELECT * FROM students WHERE id = ?", (user["student_id"],), one=True)
    courses = query(
        """SELECT c.code, c.title, c.credits, g.score
           FROM enrollments e JOIN courses c ON c.id = e.course_id
           LEFT JOIN grades g ON g.student_id = e.student_id AND g.course_id = c.id
           WHERE e.student_id = ? ORDER BY c.code""", (user["student_id"],))
    documents = query(
        """SELECT * FROM documents WHERE student_id = ? AND deleted_at IS NULL
           ORDER BY id DESC""", (user["student_id"],))
    signins = query(
        """SELECT ts, ip, result FROM audit_events WHERE actor = ? AND action LIKE 'login%'
           ORDER BY id DESC LIMIT 5""", (user["email"],))
    return render_template("student/dashboard.html", student=row, courses=courses,
                           documents=documents, signins=signins,
                           phone=mask_phone(row["phone_last4"]))


@dashboard_bp.route("/profile", methods=["GET", "POST"])
@require_role("student")
def profile_page():
    user = current_user()
    row = query("SELECT * FROM students WHERE id = ?", (user["student_id"],), one=True)
    if row is None:
        return render_template("student/profile.html", student=None, errors={}, form={})
    if request.method == "GET":
        return render_template("student/profile.html", student=row, errors={},
                               form={"full_name": row["full_name"], "email": row["email"],
                                     "dob": row["dob"] or ""},
                               phone=mask_phone(row["phone_last4"]))

    form = {"full_name": request.form.get("full_name", ""),
            "email": request.form.get("email", ""),
            "dob": request.form.get("dob", ""),
            "phone": request.form.get("phone", "")}
    payload = {k: v for k, v in form.items() if v}
    clean, errors = validators.validate_student(payload, partial=True,
                                               allowed=validators.STUDENT_SELF_ALLOWED)
    if errors:
        return render_template("student/profile.html", student=row, errors=errors,
                               form=form, phone=mask_phone(row["phone_last4"])), 400

    sets, args = [], []
    for field, value in clean.items():
        if field == "phone":
            sets.append("phone_enc = ?")
            args.append(encrypt(value) if value else None)
            sets.append("phone_last4 = ?")
            args.append(value[-4:] if value else None)
        else:
            sets.append(f"{field} = ?")
            args.append(value)
    if sets:
        sets.append("updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')")
        args.append(row["id"])
        execute(f"UPDATE students SET {', '.join(sets)} WHERE id = ?", tuple(args))
        log_event(actor=user["email"], role="student", action="student:self_update",
                  target=f"/profile", result="OK", ip=client_ip())
    return redirect(url_for("dashboard.profile_page"))
