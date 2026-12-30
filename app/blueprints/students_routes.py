"""Admin screens for students and courses: list, search, create, edit, delete."""
from flask import Blueprint, redirect, render_template, request, url_for

from ..db import execute, query, scalar
from ..security import validators
from ..security.audit import log_event
from ..security.errors import ApiError
from ..security.auth import current_user
from ..security.crypto import encrypt, mask_national_id, mask_phone
from ..security.limits import client_ip
from ..security.rbac import require_role

students_bp = Blueprint("students", __name__)


@students_bp.get("/admin/students")
@require_role("admin", "doctor")
def list_page():
    q, truncated = validators.validate_search_query(request.args.get("q"))
    page, per_page = validators.validate_pagination(request.args.get("page", 1),
                                                    request.args.get("per_page", 20))
    level = request.args.get("level", "").strip()
    status = request.args.get("status", "").strip()
    where, args = ["deleted_at IS NULL"], []
    if q:
        where.append("(full_name LIKE ? OR student_code LIKE ? OR email LIKE ?)")
        args += [f"%{q}%"] * 3
    if level.isdigit():
        where.append("level = ?")
        args.append(int(level))
    if status in ("active", "suspended", "graduated"):
        where.append("status = ?")
        args.append(status)
    clause = " AND ".join(where)
    total = scalar(f"SELECT COUNT(*) FROM students WHERE {clause}", tuple(args))
    rows = query(f"SELECT * FROM students WHERE {clause} ORDER BY student_code "
                 "LIMIT ? OFFSET ?", tuple(args) + (per_page, (page - 1) * per_page))
    pages = max(1, (total + per_page - 1) // per_page)
    return render_template("admin/students.html", students=rows, q=q, level=level,
                           status=status, page=page, per_page=per_page, total=total,
                           pages=pages, truncated=truncated,
                           mask_phone=mask_phone, mask_national_id=mask_national_id)


def _form_payload():
    return {key: request.form.get(key, "") for key in
            ("student_code", "full_name", "email", "level", "status", "dob", "phone",
             "national_id")}


@students_bp.route("/admin/students/new", methods=["GET", "POST"])
@require_role("admin")
def new_page():
    if request.method == "GET":
        return render_template("admin/student_form.html", mode="new", errors={}, form={})
    payload = _form_payload()
    payload = {k: v for k, v in payload.items() if v not in ("", None)}
    clean, errors = validators.validate_student(payload)
    if errors:
        return render_template("admin/student_form.html", mode="new", errors=errors,
                               form=payload), 400
    if query("SELECT id FROM students WHERE student_code = ?",
             (clean["student_code"],), one=True):
        return render_template("admin/student_form.html", mode="new",
                               errors={"student_code": "this student code already exists"},
                               form=payload), 409
    student_id = execute(
        """INSERT INTO students (student_code, full_name, email, level, status, dob,
                                 phone_enc, phone_last4, national_id_enc)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (clean["student_code"], clean["full_name"], clean["email"], clean["level"],
         clean.get("status") or "active", clean.get("dob"),
         encrypt(clean.get("phone")) if clean.get("phone") else None,
         (clean.get("phone") or "")[-4:] or None,
         encrypt(clean.get("national_id")) if clean.get("national_id") else None))
    log_event(actor=current_user()["email"], role="admin", action="student:create",
              target=f"/admin/students/{student_id}", result="OK", ip=client_ip())
    return redirect(url_for("students.list_page"))


@students_bp.route("/admin/students/<int:student_id>/edit", methods=["GET", "POST"])
@require_role("admin")
def edit_page(student_id: int):
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    if row is None:
        from ..security.errors import ApiError
        raise ApiError("NOT_FOUND", 404)
    if request.method == "GET":
        return render_template("admin/student_form.html", mode="edit", errors={},
                               form=dict(row), student=row,
                               phone=mask_phone(row["phone_last4"]))
    payload = {k: v for k, v in _form_payload().items() if v not in ("", None)}
    payload.pop("student_code", None)      # the code is immutable
    clean, errors = validators.validate_student(payload, partial=True)
    if errors:
        return render_template("admin/student_form.html", mode="edit", errors=errors,
                               form=payload, student=row,
                               phone=mask_phone(row["phone_last4"])), 400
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
    if sets:
        sets.append("updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')")
        args.append(student_id)
        execute(f"UPDATE students SET {', '.join(sets)} WHERE id = ?", tuple(args))
        log_event(actor=current_user()["email"], role="admin", action="student:update",
                  target=f"/admin/students/{student_id}", result="OK", ip=client_ip())
    return redirect(url_for("students.list_page"))


@students_bp.post("/admin/students/<int:student_id>/delete")
@require_role("admin")
def delete_page(student_id: int):
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    if row is None:
        from ..security.errors import ApiError
        raise ApiError("NOT_FOUND", 404)
    execute("UPDATE students SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'), "
            "status = 'graduated' WHERE id = ?", (student_id,))
    log_event(actor=current_user()["email"], role="admin", action="student:delete",
              target=f"/admin/students/{student_id}", result="OK", ip=client_ip(),
              detail=f"soft delete of {row['student_code']}")
    return redirect(url_for("students.list_page"))


@students_bp.post("/admin/courses/<int:course_id>/toggle")
@require_role("admin")
def course_toggle(course_id: int):
    """Flip a course between active and inactive. The row is never deleted, so grades survive."""
    row = query("SELECT * FROM courses WHERE id = ?", (course_id,), one=True)
    if row is None:
        raise ApiError("NOT_FOUND", 404, "The course does not exist.")
    execute("UPDATE courses SET is_active = ? WHERE id = ?", (0 if row["is_active"] else 1, course_id))
    log_event(actor=current_user()["email"], role="admin",
              action="course:deactivate" if row["is_active"] else "course:activate",
              target=f"/admin/courses/{course_id}", result="OK", ip=client_ip(),
              detail=row["code"])
    return redirect(url_for("students.courses_page"))


@students_bp.route("/admin/courses", methods=["GET", "POST"])
@require_role("admin")
def courses_page():
    errors, form = {}, {}
    if request.method == "POST":
        form = {"code": request.form.get("code", ""), "title": request.form.get("title", ""),
                "credits": request.form.get("credits", "3")}
        clean, errors = validators.validate_course(form)
        if errors:
            courses = query("SELECT * FROM courses ORDER BY code")
            return render_template("admin/courses.html", courses=courses, errors=errors,
                                   form=form), 400
        if query("SELECT id FROM courses WHERE code = ?", (clean["code"],), one=True):
            courses = query("SELECT * FROM courses ORDER BY code")
            return render_template("admin/courses.html", courses=courses,
                                   errors={"code": "this course code already exists"},
                                   form=form), 409
        execute("INSERT INTO courses (code, title, credits) VALUES (?, ?, ?)",
                (clean["code"], clean["title"], clean.get("credits", 3)))
        log_event(actor=current_user()["email"], role="admin", action="course:create",
                  target="/admin/courses", result="OK", ip=client_ip())
        return redirect(url_for("students.courses_page"))
    courses = query(
        """SELECT c.*, u.full_name AS doctor_name,
                  (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS enrolled
           FROM courses c LEFT JOIN users u ON u.id = c.doctor_id ORDER BY c.code""")
    return render_template("admin/courses.html", courses=courses, errors=errors, form=form)
