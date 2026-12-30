"""CSV import screen (posts to the JSON API with a CSRF token) and export link."""
from flask import Blueprint, render_template

from .. import config
from ..security.rbac import require_role

imports_bp = Blueprint("imports", __name__)


@imports_bp.get("/admin/import")
@require_role("admin")
def import_page():
    return render_template("imports/index.html", max_csv_mb=config.MAX_CSV_BYTES // (1024 * 1024),
                           max_rows=config.MAX_CSV_ROWS)
