"""One error shape for the whole application.

Every failure returns {"error": {"code", "message", "fields"?}, "request_id"}.
Nothing internal (no traceback, no SQL, no file path, no table name) is ever
put in a response body; the detail goes to the internal log only.
"""
import sqlite3
import traceback

from flask import current_app, g, jsonify, make_response, render_template, request
from werkzeug.exceptions import HTTPException

HTTP_CODES = {
    400: "VALIDATION_ERROR",
    401: "UNAUTHENTICATED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    413: "PAYLOAD_TOO_LARGE",
    415: "UNSUPPORTED_MEDIA_TYPE",
    429: "RATE_LIMITED",
    500: "INTERNAL",
}

MESSAGES = {
    "VALIDATION_ERROR": "The request contains invalid data.",
    "MALFORMED_JSON": "The request body is not valid JSON.",
    "UNAUTHENTICATED": "Authentication is required.",
    "INVALID_CREDENTIALS": "Email or password is incorrect.",
    "FORBIDDEN": "You do not have permission to perform this action.",
    "CSRF_INVALID": "The security token is missing or invalid.",
    "NOT_FOUND": "The requested resource was not found.",
    "CONFLICT": "The request conflicts with existing data.",
    "PAYLOAD_TOO_LARGE": "The request is larger than the allowed limit.",
    "UNSUPPORTED_MEDIA_TYPE": "This file type is not accepted.",
    "RATE_LIMITED": "Too many requests. Try again later.",
    "INTEGRITY_MISMATCH": "A protected file failed its integrity check.",
    "INTERNAL": "An unexpected error occurred. Please try again.",
}


class ApiError(Exception):
    """Raised anywhere in the app; turned into the standard envelope."""

    def __init__(self, code: str, status: int = 400, message: str | None = None,
                 fields: dict | None = None, retry_after: int | None = None):
        super().__init__(code)
        self.code = code
        self.status = status
        self.message = message or MESSAGES.get(code, "Request failed.")
        self.fields = fields or None
        self.retry_after = retry_after


def wants_json() -> bool:
    path = request.path or ""
    if path.startswith("/api/") or path.startswith("/lab/fire"):
        return True
    if request.accept_mimetypes.best == "application/json":
        return True
    return False


def request_id() -> str:
    return getattr(g, "request_id", "-")


def envelope(code: str, message: str, fields: dict | None = None) -> dict:
    error = {"code": code, "message": message}
    if fields:
        error["fields"] = fields
    return {"error": error, "request_id": request_id()}


def ok(data=None, meta: dict | None = None, status: int = 200):
    body = {"data": data if data is not None else {}}
    if meta is not None:
        body["meta"] = meta
    return jsonify(body), status


def pagination_meta(page: int, per_page: int, total: int) -> dict:
    pages = (total + per_page - 1) // per_page if per_page else 0
    return {"page": page, "per_page": per_page, "total": total, "pages": pages}


def _render_error(code: str, status: int, message: str, fields=None):
    if wants_json():
        response = jsonify(envelope(code, message, fields))
        response.status_code = status
        return response
    try:
        page = render_template(f"errors/{status}.html", code=code, message=message,
                               request_id=request_id())
        return make_response(page, status)
    except Exception:  # a missing template must never mask the real status
        return make_response(f"{status} {code}: {message}", status)


def register_error_handlers(app) -> None:
    from .audit import log_event
    from .auth import current_user

    @app.errorhandler(ApiError)
    def handle_api_error(err: ApiError):
        response = _render_error(err.code, err.status, err.message, err.fields)
        if err.retry_after:
            response.headers["Retry-After"] = str(err.retry_after)
        return response

    @app.errorhandler(sqlite3.IntegrityError)
    def handle_integrity_error(err: sqlite3.IntegrityError):
        app.logger.warning("integrity error: %s", err.__class__.__name__)
        return _render_error("CONFLICT", 409, MESSAGES["CONFLICT"])

    @app.errorhandler(HTTPException)
    def handle_http_error(err: HTTPException):
        code = HTTP_CODES.get(err.code, "INTERNAL")
        return _render_error(code, err.code, MESSAGES.get(code, err.description))

    @app.errorhandler(Exception)
    def handle_unexpected(err: Exception):
        # Full detail to the internal log, generic message to the client.
        app.logger.error("unhandled exception: %s", err.__class__.__name__)
        app.logger.debug("%s", traceback.format_exc())
        try:
            user = current_user()
            log_event(actor=(user or {}).get("email", "anonymous"),
                      role=(user or {}).get("role", "none"),
                      action=f"exception:{request.endpoint or request.path}",
                      target=request.path, result="FAIL",
                      detail=f"{err.__class__.__name__}: {err}")
        except Exception:
            pass
        return _render_error("INTERNAL", 500, MESSAGES["INTERNAL"])
