"""The single validation module. One rule per field, one error shape.

Every route, form and API endpoint calls these functions; nothing else defines
a field rule. Validation is allow-list only: a value passes when it matches the
pattern that describes what is valid, never when it avoids a list of bad
characters (encoding turns every blacklist into a bypass).
"""
import re
from datetime import date, datetime

from ..config import (
    MAX_BODY_KEYS, MAX_PAGE, MAX_PER_PAGE, MAX_QUERY_LEN,
    PASSWORD_MAX_LEN, PASSWORD_MIN_LEN,
)

# --------------------------------------------------------------- field rules
FIELD_LIMITS = {
    "full_name": 80,
    "email": 120,
    "student_code": 7,
    "phone": 15,
    "dob": 10,
    "course_code": 7,
    "course_title": 80,
    "search": MAX_QUERY_LEN,
    "filename": 120,
    "doc_type": 20,
    "password": PASSWORD_MAX_LEN,
}

# Letters (Latin or Arabic), spaces, hyphen, apostrophe and dot. Digits, angle
# brackets, semicolons and every other metacharacter are simply not in the set.
NAME_RE = re.compile(r"^[A-Za-z\u0600-\u06FF][A-Za-z\u0600-\u06FF .'\-]{1,79}$")
EMAIL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._%+\-]{0,62}[A-Za-z0-9])?"
    r"@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?)*"
    r"\.[A-Za-z]{2,24}$")
STUDENT_CODE_RE = re.compile(r"^[0-9]{7}$")
COURSE_CODE_RE = re.compile(r"^[A-Z]{2,4}[0-9]{3}$")
COURSE_TITLE_RE = re.compile(r"^[A-Za-z\u0600-\u06FF0-9][A-Za-z\u0600-\u06FF0-9 ,.&'\-()]{1,79}$")
FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-()]{0,119}$")
PHONE_RE = re.compile(r"^[0-9]{10,15}$")
DOB_RE = re.compile(r"^(19[5-9][0-9]|200[0-9]|201[0-9])-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$")
DOC_TYPE_RE = re.compile(r"^(transcript|id_card|certificate|medical|other)$")
SORT_FIELDS = {"student_code", "full_name", "level", "status", "created_at"}

PASSWORD_BLOCKLIST = {
    "password1234", "password12345", "123456789012", "qwertyuiop12",
    "administrator", "welcome12345", "letmein12345", "changeme1234",
}

STUDENT_ALLOWED = {"student_code", "full_name", "email", "level", "status",
                   "dob", "phone", "national_id"}
STUDENT_SELF_ALLOWED = {"full_name", "email", "phone", "dob"}


class ValidationFailure(dict):
    """field -> message map, ready for the 400 envelope's `fields` member."""


def _err(errors, field, message):
    errors[field] = message


def check_length(field: str, value: str) -> str | None:
    limit = FIELD_LIMITS.get(field)
    if limit is not None and len(value) > limit:
        return f"{field.replace('_', ' ')} must be at most {limit} characters"
    return None


def validate_name(value):
    if not isinstance(value, str):
        return None, "name must be text"
    value = value.strip()
    if not (2 <= len(value) <= FIELD_LIMITS["full_name"]):
        return None, "name must be between 2 and 80 characters"
    if not NAME_RE.match(value):
        return None, ("name may contain letters, spaces, hyphen, apostrophe and dot only")
    return value, None


def validate_email(value):
    if not isinstance(value, str):
        return None, "email must be text"
    value = value.strip()
    if len(value) > FIELD_LIMITS["email"]:
        return None, "email is too long"
    if not EMAIL_RE.match(value):
        return None, "email format is not valid"
    return value.lower(), None


def validate_student_code(value):
    value = "" if value is None else str(value).strip()
    if not STUDENT_CODE_RE.match(value):
        return None, "student code must be exactly 7 digits"
    return value, None


def validate_int_range(field, value, low, high):
    """Numeric input: reject bools, floats, blanks and anything outside range."""
    if isinstance(value, bool):
        return None, f"{field} must be a whole number"
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,6}", value.strip()):
        number = int(value.strip())
    else:
        return None, f"{field} must be a whole number"
    if number < low or number > high:
        return None, f"{field} must be between {low} and {high}"
    return number, None


def validate_level(value):
    return validate_int_range("level", value, 1, 4)


def validate_score(value):
    if isinstance(value, bool):
        return None, "score must be a number"
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None, "score must be a number"
    if number != number or number in (float("inf"), float("-inf")):
        return None, "score must be a number"
    if number < 0 or number > 100:
        return None, "score must be between 0 and 100"
    return round(number, 1), None


def validate_phone(value):
    value = "" if value is None else str(value).strip().replace(" ", "")
    if not PHONE_RE.match(value):
        return None, "phone must be 10 to 15 digits"
    return value, None


def validate_dob(value):
    value = "" if value is None else str(value).strip()
    if not DOB_RE.match(value):
        return None, "date of birth must be YYYY-MM-DD and not in the future"
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        return None, "date of birth is not a real date"
    if parsed >= date.today():
        return None, "date of birth must be in the past"
    return value, None


def validate_password(value):
    if not isinstance(value, str):
        return None, "password must be text"
    if len(value) < PASSWORD_MIN_LEN:
        return None, f"password must be at least {PASSWORD_MIN_LEN} characters"
    if len(value) > PASSWORD_MAX_LEN:
        return None, f"password must be at most {PASSWORD_MAX_LEN} characters"
    if value.lower() in PASSWORD_BLOCKLIST:
        return None, "password is too common"
    if not re.search(r"[A-Z]", value):
        return None, "password needs an uppercase letter"
    if not re.search(r"[a-z]", value):
        return None, "password needs a lowercase letter"
    if not re.search(r"[0-9]", value):
        return None, "password needs a digit"
    if not re.search(r"[^A-Za-z0-9]", value):
        return None, "password needs a symbol"
    return value, None


def validate_status(value):
    value = "" if value is None else str(value).strip().lower()
    if value not in ("active", "suspended", "graduated"):
        return None, "status must be active, suspended or graduated"
    return value, None


def validate_filename(name):
    """A filename is display metadata only; it is never used as a path."""
    if not isinstance(name, str):
        return None, "filename must be text"
    base = name.replace("\\", "/").split("/")[-1].strip()
    if not base or len(base) > FIELD_LIMITS["filename"]:
        return None, "filename is empty or too long"
    if not FILENAME_RE.match(base):
        return None, "filename may contain letters, digits, space, dot, underscore, hyphen and parentheses only"
    return base, None


def validate_search_query(raw):
    """Cap the search box at MAX_QUERY_LEN characters, and say when we capped."""
    if raw is None:
        return "", False
    if not isinstance(raw, str):
        raw = str(raw)
    raw = raw.replace("\x00", "").strip()
    truncated = len(raw) > MAX_QUERY_LEN
    return raw[:MAX_QUERY_LEN], truncated


def validate_pagination(page, per_page):
    """Clamp before any multiplication: negatives rejected, huge values capped."""
    page_n, err_p = validate_int_range("page", page, 1, MAX_PAGE)
    if err_p:
        page_n = 1
    per_n, err_pp = validate_int_range("per_page", per_page, 1, MAX_PER_PAGE)
    if err_pp:
        per_n = 20
    return page_n, per_n


def reject_unknown_keys(payload, allowed):
    """Mass-assignment guard: a field the schema does not name is an error."""
    if not isinstance(payload, dict):
        return ["body must be a JSON object"]
    if len(payload) > MAX_BODY_KEYS:
        return [f"body has more than {MAX_BODY_KEYS} fields"]
    extra = sorted(set(payload) - set(allowed))
    return [f"unknown field: {name}" for name in extra]


def validate_student(payload, partial=False, allowed=STUDENT_ALLOWED):
    """Validate a student create/patch payload. Returns (clean, errors)."""
    errors = ValidationFailure()
    clean = {}
    for problem in reject_unknown_keys(payload, allowed):
        errors["body"] = problem
    if errors:
        return clean, errors

    checks = {
        "student_code": validate_student_code,
        "full_name": validate_name,
        "email": validate_email,
        "level": validate_level,
        "status": validate_status,
        "dob": validate_dob,
        "phone": validate_phone,
    }
    required = [] if partial else ["student_code", "full_name", "email", "level"]
    for field in required:
        if payload.get(field) in (None, ""):
            errors[field] = f"{field.replace('_', ' ')} is required"

    for field, checker in checks.items():
        if field not in payload:
            continue
        raw = payload.get(field)
        if raw in (None, "") and field not in required:
            clean[field] = None
            continue
        if raw in (None, "") and field in required:
            continue
        value, message = checker(raw)
        if message:
            errors[field] = message
        else:
            clean[field] = value

    if "national_id" in payload and payload["national_id"] not in (None, ""):
        nid = str(payload["national_id"]).strip()
        if not re.fullmatch(r"[0-9]{14}", nid):
            errors["national_id"] = "national ID must be exactly 14 digits"
        else:
            clean["national_id"] = nid
    return clean, errors


def validate_course(payload):
    errors = ValidationFailure()
    clean = {}
    for problem in reject_unknown_keys(payload, {"code", "title", "doctor_id", "credits"}):
        errors["body"] = problem
    if errors:
        return clean, errors
    code = str(payload.get("code") or "").strip().upper()
    if not COURSE_CODE_RE.match(code):
        errors["code"] = "course code must be 2-4 letters then 3 digits, e.g. SEC304"
    else:
        clean["code"] = code
    title = str(payload.get("title") or "").strip()
    if not COURSE_TITLE_RE.match(title):
        errors["title"] = "title must be 2 to 80 characters, letters, digits and basic punctuation"
    else:
        clean["title"] = title
    if payload.get("doctor_id") is not None:
        doctor_id, message = validate_int_range("doctor_id", payload["doctor_id"], 1, 10 ** 6)
        if message:
            errors["doctor_id"] = message
        else:
            clean["doctor_id"] = doctor_id
    if payload.get("credits") is not None:
        credits, message = validate_int_range("credits", payload["credits"], 1, 6)
        if message:
            errors["credits"] = message
        else:
            clean["credits"] = credits
    return clean, errors


def validate_grade(payload, require_course=True):
    errors = ValidationFailure()
    clean = {}
    allowed = {"score", "course_id"} if require_course else {"score"}
    for problem in reject_unknown_keys(payload, allowed):
        errors["body"] = problem
    if errors:
        return clean, errors
    score, message = validate_score(payload.get("score"))
    if message:
        errors["score"] = message
    else:
        clean["score"] = score
    if require_course:
        course_id, message = validate_int_range("course_id", payload.get("course_id"), 1, 10 ** 6)
        if message:
            errors["course_id"] = message
        else:
            clean["course_id"] = course_id
    return clean, errors
