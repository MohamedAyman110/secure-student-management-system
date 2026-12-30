"""Grade entry for doctors and admins.

A three-step server-rendered flow, so it works with the CSP and without
JavaScript: choose a course, choose an enrolled student (search by name or
student code), enter the score. A grade that already exists is updated in
place and the form shows the current score before you change it.

The rules are the ones the rest of the application uses: the same role check,
the same CSRF token on the POST, the same validators, the same audit log. The
JSON endpoint POST /api/v1/students/<id>/grades keeps working unchanged.
"""
from flask import Blueprint, redirect, render_template, request, url_for

from ..db import execute, query
from ..security import validators
from ..security.audit import log_event
from ..security.auth import current_user
from ..security.limits import client_ip
from ..security.rbac import require_role

grades_bp = Blueprint("grades", __name__)

STUDENT_LIMIT = 40


def _courses_for(user):
    if user["role"] == "admin":
        return query("""SELECT c.*, (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id)
                               AS enrolled FROM courses c ORDER BY c.code""")
    # Same rule as the doctor dashboard: the courses assigned to this doctor, plus
    # courses nobody has been assigned yet (the seeded catalogue).
    return query("""SELECT c.*, (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id)
                           AS enrolled FROM courses c
                    WHERE c.doctor_id = ? OR c.doctor_id IS NULL ORDER BY c.code""",
                 (user["id"],))


def _may_grade(user, course) -> bool:
    if user["role"] == "admin":
        return True
    return course is not None and course["doctor_id"] in (user["id"], None)


def _course_students(course_id: int, q: str):
    where = ["e.course_id = ?", "s.deleted_at IS NULL"]
    args = [course_id]
    if q:
        where.append("(s.full_name LIKE ? OR s.student_code LIKE ?)")
        args += [f"%{q}%", f"%{q}%"]
    return query(f"""SELECT s.id, s.full_name, s.student_code, s.level, g.score, g.updated_at
                     FROM enrollments e JOIN students s ON s.id = e.student_id
                     LEFT JOIN grades g ON g.student_id = s.id AND g.course_id = e.course_id
                     WHERE {' AND '.join(where)}
                     ORDER BY s.full_name LIMIT {STUDENT_LIMIT}""", tuple(args))


def _student_card(course_id: int, student_id: int):
    return query("""SELECT s.id, s.full_name, s.student_code, s.level, g.score, g.updated_at
                    FROM students s
                    LEFT JOIN grades g ON g.student_id = s.id AND g.course_id = ?
                    WHERE s.id = ? AND s.deleted_at IS NULL""", (course_id, student_id), one=True)


@grades_bp.route("/grades/entry", methods=["GET", "POST"])
@require_role("admin", "doctor")
def entry_page():
    user = current_user()
    courses = _courses_for(user)
    errors = {}
    q, _truncated = validators.validate_search_query(request.values.get("q"))

    course = None
    raw_course = str(request.values.get("course_id") or "").strip()
    if raw_course:
        course_id, message = validators.validate_int_range("course_id", raw_course, 1, 10 ** 6)
        if message:
            errors["course_id"] = message
        else:
            course = query("SELECT * FROM courses WHERE id = ?", (course_id,), one=True)
            if course is None:
                errors["course_id"] = "course does not exist"
            elif not _may_grade(user, course):
                errors["course_id"] = "you do not teach this course"

    saved = None
    if request.method == "POST":
        if course is None:
            errors.setdefault("course_id", "choose one of your courses first")
        student_id, message = validators.validate_int_range(
            "student_id", request.form.get("student_id"), 1, 10 ** 9)
        if message:
            errors["student_id"] = "choose a student from the list"
        clean, grade_errors = validators.validate_grade(
            {"score": request.form.get("score"), "course_id": course["id"] if course else 0})
        errors.update(grade_errors)
        student = None
        if not errors:
            student = _student_card(course["id"], student_id)
            if student is None:
                errors["student_id"] = "student does not exist"
        if not errors:
            execute("INSERT OR IGNORE INTO enrollments (student_id, course_id) VALUES (?, ?)",
                    (student_id, course["id"]))
            existing = query("SELECT id FROM grades WHERE student_id = ? AND course_id = ?",
                             (student_id, course["id"]), one=True)
            if existing:
                execute("UPDATE grades SET score = ?, graded_by = ?, "
                        "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?",
                        (clean["score"], user["id"], existing["id"]))
                grade_id, action = existing["id"], "grade:update"
            else:
                grade_id = execute("INSERT INTO grades (student_id, course_id, score, graded_by) "
                                   "VALUES (?, ?, ?, ?)",
                                   (student_id, course["id"], clean["score"], user["id"]))
                action = "grade:create"
            log_event(actor=user["email"], role=user["role"], action=action,
                      target=f"/grades/{grade_id}", result="OK", ip=client_ip(),
                      detail=f"{course['code']} {student['student_code']} score={clean['score']}")
            return redirect(url_for("grades.entry_page", course_id=course["id"],
                                    q=student["student_code"], saved=student_id))
        keep = _student_card(course["id"], student_id) if (course and student_id) else None
        return render_template("grades/entry.html", courses=courses, course=course, q=q,
                               students=_course_students(course["id"], q) if course else [],
                               selected=keep, errors=errors, saved=None,
                               form_score=request.form.get("score", "")), 400

    selected_id, _ = validators.validate_int_range("student_id", request.values.get("student_id"),
                                                   1, 10 ** 9)
    saved_id, _ = validators.validate_int_range("saved", request.values.get("saved"), 1, 10 ** 9)
    selected = _student_card(course["id"], selected_id or saved_id or 0) if course else None
    return render_template("grades/entry.html", courses=courses, course=course, q=q,
                           students=_course_students(course["id"], q) if course else [],
                           selected=selected, errors=errors,
                           saved=selected if saved_id and selected and selected["id"] == saved_id else None,
                           form_score=request.values.get("score", ""))
