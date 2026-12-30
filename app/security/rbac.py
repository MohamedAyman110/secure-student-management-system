"""Role-based access control with an audit trail on every denial."""
import functools

from flask import redirect, request, url_for

from .audit import log_event
from .auth import current_user
from .errors import ApiError, wants_json
from .limits import client_ip


def deny(user, action: str, target: str, reason: str = "role not permitted") -> None:
    """Record who was refused and which role, then raise 403."""
    log_event(actor=(user or {}).get("email", "anonymous"),
              role=(user or {}).get("role", "none"),
              action=action, target=target, result="DENIED",
              ip=client_ip(), detail=reason)
    raise ApiError("FORBIDDEN", 403)


def require_role(*roles):
    """Decorator for a page or endpoint limited to the listed roles."""
    allowed = set(roles)

    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                if wants_json():
                    raise ApiError("UNAUTHENTICATED", 401)
                return redirect(url_for("auth.login", next=request.path))
            if user["role"] not in allowed:
                deny(user, request.endpoint or request.path, request.path)
            return view(*args, **kwargs)
        return wrapper
    return decorator


def require_self_or(*roles, id_arg: str = "student_id"):
    """Allow the listed roles, plus a student reading their own student row."""
    allowed = set(roles)

    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                if wants_json():
                    raise ApiError("UNAUTHENTICATED", 401)
                return redirect(url_for("auth.login", next=request.path))
            if user["role"] in allowed:
                return view(*args, **kwargs)
            target_id = kwargs.get(id_arg)
            if user["role"] == "student" and target_id is not None \
                    and str(user["student_id"]) == str(target_id):
                return view(*args, **kwargs)
            deny(user, request.endpoint or request.path, request.path,
                 reason="not owner and role not permitted")
        return wrapper
    return decorator
