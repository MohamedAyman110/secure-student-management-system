"""Application factory: config, database, blueprints, headers, error handlers."""
import os
import uuid

from flask import Flask, g, redirect, request, url_for

from . import config, db


def create_app(test_config: dict | None = None) -> Flask:
    os.umask(0o077)                      # anything the app creates is private
    db.ensure_directories()

    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.config.from_object(config.Config)
    app.config["SECRET_KEY"] = config.Config.secret_key()
    if test_config:
        app.config.update(test_config)

    # ---- database, schema and demo data --------------------------------
    conn = db.connect()
    db.init_schema(conn)
    empty = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0] == 0
    conn.close()
    if empty:
        from .seed import seed
        seed(quiet=True)

    from .security import errors, headers, integrity
    if not integrity.MANIFEST_PATH.exists():
        integrity.build_manifest()

    db.init_app(app)
    headers.init_app(app)
    errors.register_error_handlers(app)

    # ---- blueprints ----------------------------------------------------
    from .blueprints.api import api_bp
    from .blueprints.audit_routes import audit_bp
    from .blueprints.auth_routes import auth_bp
    from .blueprints.dashboard_routes import dashboard_bp
    from .blueprints.documents_routes import documents_bp
    from .blueprints.grades_routes import grades_bp
    from .blueprints.imports_routes import imports_bp
    from .blueprints.lab_routes import lab_bp
    from .blueprints.students_routes import students_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(students_bp)
    app.register_blueprint(documents_bp)
    app.register_blueprint(grades_bp)
    app.register_blueprint(imports_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(lab_bp)
    app.register_blueprint(api_bp, url_prefix="/api/v1")

    # ---- per-request plumbing -----------------------------------------
    @app.before_request
    def _request_id():
        g.request_id = uuid.uuid4().hex

    @app.before_request
    def _csrf():
        from .security import csrf
        csrf.validate()

    @app.route("/")
    def index():
        from .security.auth import current_user
        user = current_user()
        if user is None:
            return redirect(url_for("auth.login"))
        if user["role"] == "admin":
            return redirect(url_for("dashboard.admin_page"))
        if user["role"] == "doctor":
            return redirect(url_for("dashboard.doctor_page"))
        return redirect(url_for("dashboard.student_page"))

    @app.context_processor
    def _inject_user():
        from .security.auth import current_user
        return {"nav_user": current_user()}

    @app.route("/healthz")
    def healthz():
        return {"status": "ok"}

    return app
