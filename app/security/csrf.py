"""Anti-CSRF tokens bound to the server-side session row."""
import secrets

from flask import abort, request

from .auth import current_session, current_user
from .errors import ApiError

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Endpoints that exist before a session does, so they cannot carry a token.
EXEMPT_ENDPOINTS = {
    "auth.login", "auth.register", "auth.mfa", "static",
    "api.login", "api.register", "api.mfa_verify",
}


def token() -> str:
    session = current_session()
    if session:
        return session["csrf_token"]
    return ""


def new_token() -> str:
    return secrets.token_urlsafe(32)


def validate() -> None:
    if request.method in SAFE_METHODS:
        return
    if request.endpoint in EXEMPT_ENDPOINTS:
        return
    session = current_session()
    if session is None:
        # No session means no state change is possible; the route will 401.
        return
    supplied = (request.headers.get("X-CSRF-Token")
                or request.form.get("csrf_token")
                or "")
    if not supplied or not secrets.compare_digest(str(supplied), str(session["csrf_token"])):
        user = current_user() or {}
        from .audit import log_event
        from .limits import client_ip
        log_event(actor=user.get("email", "anonymous"), role=user.get("role", "none"),
                  action=f"csrf:{request.endpoint or request.path}",
                  target=request.path, result="DENIED", ip=client_ip(),
                  detail="missing or invalid CSRF token")
        raise ApiError("CSRF_INVALID", 403)
