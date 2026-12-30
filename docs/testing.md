# Testing notes

## Suites

| Suite | Command | Covers |
|---|---|---|
| Application tests | `python -m pytest tests -q` | 37 tests: schema, validators, auth, RBAC, CSRF, uploads, headers, API envelope, the grade-entry page, the 27-vulnerability catalogue |
| The 24 assignment cases | `python tests/qa_evidence.py` | every case in `04_Security_Testing_Report`, with a screenshot each |
| Memory safety | `cd memory_safety && make asan` | buffer overflow and the hardened twin |
| Static analysis | `semgrep --config p/python --config p/security-audit app/ run.py` | SQL, eval, secrets, template issues |
| Dependencies | `pip-audit -r requirements.txt` | known CVEs |
| Dynamic analysis | OWASP ZAP quick scan | the public surface (login, register, static, headers) |
| Authenticated scan | `python tests/qa_dast.py` | 166 checks as anonymous, student and admin; writes `04_Security_Testing_Report/dast_results.json` |

## Why ZAP is unauthenticated

Signing in needs a TOTP code, so an automated ZAP session cannot log itself in
without a scripted authenticator. The scan therefore covers the public surface,
and the authenticated surface is covered by:

* the project's own scanner `tests/qa_dast.py`, which signs in as admin and as a
  student and probes for reflected XSS, SQL injection, missing CSRF tokens,
  missing headers, access-control bypasses and path traversal. It runs over
  HTTPS because the session cookie is `Secure`, and it reports 166 of 166 checks
  passing; the result file is regenerated on every run;
* cases TC-02, TC-19, TC-20 and TC-21, which exercise the same attacks against a
  live session and keep the request/response as evidence.

## Fault injection

`POST /api/v1/_test/fault` and `GET /lab/fault` raise a deliberate exception, and
are only reachable when `SSMS_FAULT_INJECTION=1` is set in the environment and
the caller is an admin. They exist so the 500 path can be tested without
inventing an outage. With the flag unset both routes return 404.
