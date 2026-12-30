"""Student document screens: upload, list, protected download, delete."""
from flask import (Blueprint, abort, redirect, render_template, request, send_file,
                   url_for)

from .. import config
from ..db import execute, query
from ..security import validators
from ..security.audit import log_event
from ..security.auth import current_user
from ..security.errors import ApiError
from ..security.files import delete_stored, resolve_download, save_upload, storage_permissions
from ..security.limits import client_ip, enforce_rate
from ..security.rbac import deny, require_role

documents_bp = Blueprint("documents", __name__)


@documents_bp.route("/documents", methods=["GET", "POST"])
@require_role("student")
def my_documents():
    user = current_user()
    if request.method == "GET":
        rows = query("""SELECT * FROM documents WHERE student_id = ? AND deleted_at IS NULL
                        ORDER BY id DESC""", (user["student_id"],))
        return render_template("documents/index.html", documents=rows,
                               doc_types=config.DOC_TYPES, errors={},
                               permissions=storage_permissions())
    enforce_rate(f"upload:{user['id']}", "upload")
    upload = request.files.get("file")
    doc_type = (request.form.get("doc_type") or "").strip()
    errors = {}
    if upload is None or not upload.filename:
        errors["file"] = "choose a file to upload"
    if not validators.DOC_TYPE_RE.match(doc_type):
        errors["doc_type"] = "choose a document type"
    if errors:
        rows = query("""SELECT * FROM documents WHERE student_id = ? AND deleted_at IS NULL
                        ORDER BY id DESC""", (user["student_id"],))
        return render_template("documents/index.html", documents=rows,
                               doc_types=config.DOC_TYPES, errors=errors,
                               permissions=storage_permissions()), 400
    display_name, err = validators.validate_filename(upload.filename)
    if err:
        display_name = "upload." + (upload.filename.rsplit(".", 1)[-1] or "bin")
    saved = save_upload(upload.stream, upload.filename, doc_type)
    doc_id = execute(
        """INSERT INTO documents (student_id, original_name, stored_name, doc_type,
                                  mime_type, size_bytes, sha256, uploaded_by)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (user["student_id"], display_name, saved["stored_name"], doc_type,
         saved["mime_type"], saved["size_bytes"], saved["sha256"], user["id"]))
    log_event(actor=user["email"], role="student", action="document:upload",
              target=f"/documents/{doc_id}", result="OK", ip=client_ip(),
              detail=f"{saved['size_bytes']} bytes sha256={saved['sha256'][:16]}")
    return redirect(url_for("documents.my_documents"))


@documents_bp.get("/documents/<int:doc_id>/download")
@require_role("admin", "doctor", "student")
def download(doc_id: int):
    row = query("SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL",
                (doc_id,), one=True)
    if row is None:
        raise ApiError("NOT_FOUND", 404)
    user = current_user()
    if user["role"] == "student" and str(user["student_id"]) != str(row["student_id"]):
        deny(user, "document:download", f"/documents/{doc_id}",
             reason="document belongs to another student")
    path = resolve_download(row["stored_name"])
    log_event(actor=user["email"], role=user["role"], action="document:download",
              target=f"/documents/{doc_id}", result="OK", ip=client_ip())
    return send_file(path, mimetype=row["mime_type"], as_attachment=True,
                     download_name=row["original_name"])


@documents_bp.post("/documents/<int:doc_id>/delete")
@require_role("admin", "student")
def delete(doc_id: int):
    row = query("SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL",
                (doc_id,), one=True)
    if row is None:
        raise ApiError("NOT_FOUND", 404)
    user = current_user()
    if user["role"] == "student" and str(user["student_id"]) != str(row["student_id"]):
        deny(user, "document:delete", f"/documents/{doc_id}")
    execute("UPDATE documents SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') "
            "WHERE id = ?", (doc_id,))
    delete_stored(row["stored_name"])
    log_event(actor=user["email"], role=user["role"], action="document:delete",
              target=f"/documents/{doc_id}", result="OK", ip=client_ip())
    return redirect(request.referrer or url_for("documents.my_documents"))


@documents_bp.get("/admin/students/<int:student_id>/documents")
@require_role("admin")
def admin_documents(student_id: int):
    student = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    if student is None:
        raise ApiError("NOT_FOUND", 404)
    rows = query("""SELECT * FROM documents WHERE student_id = ? AND deleted_at IS NULL
                    ORDER BY id DESC""", (student_id,))
    return render_template("documents/admin_list.html", student=student, documents=rows,
                           permissions=storage_permissions())
