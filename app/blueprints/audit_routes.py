"""The audit log page: read-only stream of every recorded security event."""
from flask import Blueprint, render_template, request

from ..db import query, scalar
from ..security import validators
from ..security.rbac import require_role

audit_bp = Blueprint("audit", __name__)


@audit_bp.get("/admin/audit")
@require_role("admin")
def audit_page():
    page, per_page = validators.validate_pagination(request.args.get("page", 1),
                                                    request.args.get("per_page", 50))
    action = validators.validate_search_query(request.args.get("action"))[0]
    result = request.args.get("result", "").strip().upper()
    where, args = [], []
    if action:
        where.append("action LIKE ?")
        args.append(f"%{action}%")
    if result in ("OK", "DENIED", "FAIL", "BLOCKED"):
        where.append("result = ?")
        args.append(result)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = scalar(f"SELECT COUNT(*) FROM audit_events{clause}", tuple(args))
    rows = query(f"SELECT * FROM audit_events{clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                 tuple(args) + (per_page, (page - 1) * per_page))
    pages = max(1, (total + per_page - 1) // per_page)
    return render_template("admin/audit.html", events=rows, total=total, page=page,
                           pages=pages, action=action, result=result)
