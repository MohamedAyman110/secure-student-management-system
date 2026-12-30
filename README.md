# Secure Student Management System

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](#run-it-locally)
[![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask&logoColor=white)](#architecture)
[![Tests](https://img.shields.io/badge/pytest-37%20passed-2ea44f)](#tests-and-evidence)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> ## This application is deliberately vulnerable by design
>
> It is a teaching artefact for secure programming. The Security Lab fires 27 real attacks at the application that serves it, on purpose. **It must never be deployed to a public host, a shared server, or anywhere it could hold real student data.** Run it locally, on your own machine, and read every flaw in it as intentional.

A Flask and SQLite student records system with three roles, an append-only audit trail, and a Security Lab page that runs 27 attacks against the running app and shows, side by side, what the insecure version did and how the hardened code refuses the same input.

![Admin dashboard](docs/screenshots/dashboard.png)

## What it is

A project that takes one vulnerability per area, implements it, attacks it, fixes it, and keeps the test that proves the fix. The 27 flaws cover input validation, SQL and OS command injection, five memory-safety bugs, secrets and CI gates, password storage, brute force, session fixation, cookie flags, hardcoded keys, path traversal, uploads, file permissions, TOCTOU, XSS, CSRF, security headers, `eval()` and archive exhaustion. Every one carries a CWE class, a computed CVSS v3.1 score, the fix that closed it, and a test case that captures the evidence.

1,284 seeded students, 8 courses, three roles, and a real SQLite database. Nothing is mocked: the lab attacks the same process that is serving the page.

## Architecture

The application is a Flask app factory (`app/__init__.py`) over SQLite, with no external services and no ORM. Routes live in `app/blueprints/`: auth, dashboard, students, grades, courses, documents, CSV import/export, audit, the Security Lab, and a JSON API under `/api/v1`. Cross-cutting security lives in `app/security/`: `auth.py` (bcrypt, server-side sessions, TOTP), `csrf.py`, `crypto.py` (AES-256-GCM field encryption), `files.py` (magic-byte sniffing, exclusive create), `headers.py`, `limits.py` (sliding-window rate limits), `rbac.py`, `validators.py`, `audit.py` and `integrity.py`. The deliberate flaws and their secure twins live in `app/vulnerable/`: `catalog.py` is the 27-row catalogue, `fixtures.py` runs each attack for real, `insecure_demo.py` is the file the secret scanner is meant to find. Sessions are rows in the database, not signed cookies, so sign-out and expiry are immediate. The database is the only state the app keeps.

```mermaid
flowchart TD
    B["Browser"] --> F["Flask app factory<br/>app/__init__.py"]
    F --> BP["blueprints: auth, students, grades,<br/>documents, imports, audit, lab, api/v1"]
    F --> SEC["security: auth, csrf, rbac, validators,<br/>crypto, files, limits, headers, audit"]
    F --> VUL["vulnerable: catalog.py (the 27 entries),<br/>fixtures.py (the attacks)"]
    BP --> DB[("SQLite<br/>instance/app.db")]
    VUL --> DB
    DB --> LOG["audit_log<br/>append-only triggers"]
```

## The three roles

| Role | Account | Can do |
|---|---|---|
| Admin | `admin@ssms.edu` | Everything: students, courses, grades, documents, CSV import/export, the full audit log, the Security Lab. TOTP required. |
| Doctor | `doctor@ssms.edu` | Own courses and the students enrolled on them, grade entry for those students, their own documents. TOTP required. |
| Student | `student@ssms.edu` | Own dashboard, own grades, own documents, own profile. No MFA. Opening an admin URL returns 403 and writes an audit row. |

Authorisation is enforced on the server by `@require_role` in `app/security/rbac.py`; hiding a link in the template is never the control.

## Run it locally

```bash
git clone https://github.com/MohamedAyman110/secure-student-management-system.git ssms
cd ssms
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

Open <http://127.0.0.1:5000>. On first start the app creates `instance/app.db`, builds the schema, seeds 1,284 students, 8 courses and the three demo accounts, and writes the generated demo credentials to `instance/demo_accounts.txt` with mode `0600`.

**Demo accounts and the TOTP code.** Sign in with `admin@ssms.edu` or `doctor@ssms.edu`. Both are staff accounts, so after the password they ask for a six-digit TOTP code. The secret is generated at seed time and written to `instance/demo_accounts.txt`; get the current code from the app itself instead of an authenticator app:

```bash
python run.py demo-code admin
python run.py demo-code doctor
```

`student@ssms.edu` has MFA off and signs in with the password only. Passwords are in `instance/demo_accounts.txt`, and can be set before the first start with `SSMS_ADMIN_PASSWORD`, `SSMS_DOCTOR_PASSWORD` and `SSMS_STUDENT_PASSWORD`.

Other entry points:

```bash
python run.py --https      # self-signed TLS, needed by the DAST script
python run.py --reset      # wipe and re-seed the database
python -m pytest tests -q  # the test suite
```

Secrets are read from the environment when present (`SSMS_SECRET_KEY`, `SSMS_FIELD_KEY`); otherwise they are generated into `instance/` on first start. `.env.example` lists every variable and no values.

## The 27 vulnerabilities

Each row is implemented in the lab, attacked for real, and closed by code in the running application. `TC-25` onward is the test case that captures the two columns.

| ID | Vulnerability | Area | CWE | CVSS | Fix in the application | Test |
|---|---|---|---|---|---|---|
| V-01 | SQL injection through a string-built query | Input and injection | CWE-89 | 8.8 High | Every statement is a constant with ? placeholders; no SQL text is assembled from input. | TC-25 |
| V-02 | OS command injection through the shell | Input and injection | CWE-78 | 7.2 High | No shell: argv list built from an allow-listed host, so no metacharacter is ever parsed. | TC-26 |
| V-03 | Length-only input validation | Input and injection | CWE-20 | 5.4 Medium | An allow-list regex defines what a name may contain; anything else is rejected by field. | TC-27 |
| V-04 | Unbounded input length (resource exhaustion) | Input and injection | CWE-770 | 4.3 Medium | validate_search_query() cuts input at 100 characters before any query runs. | TC-07 |
| V-05 | Stack buffer overflow from an unbounded copy | Memory safety | CWE-121 | 8.4 High | Length checked before the copy and the copy bounded with snprintf; ASan proves both. | TC-28 |
| V-06 | Integer overflow in an allocation size | Memory safety | CWE-190 | 8.4 High | Range check, size_t arithmetic, SIZE_MAX guard; the same value the loop uses sizes the block. | TC-29 |
| V-07 | Use-after-free | Memory safety | CWE-416 | 8.4 High | The pointer is set to NULL at release and every later use is guarded. | TC-30 |
| V-08 | Double free | Memory safety | CWE-415 | 8.4 High | One release helper owns the block and clears the pointer; a second call is a no-op. | TC-31 |
| V-09 | Memory over-read (missing terminator) | Memory safety | CWE-125 | 6.2 Medium | The terminator is part of the buffer and the print uses an explicit precision. | TC-32 |
| V-10 | Arithmetic overflow in pagination | Memory safety | CWE-190 | 4.3 Medium | Both numbers are clamped before the multiplication, so the offset is bounded. | TC-08 |
| V-11 | Secret committed to the source tree | Secrets and pipelines | CWE-798 | 7.5 High | Secrets come from the environment or a 0600 file outside the repository; a scan gate blocks commits. | TC-33 |
| V-12 | Pipeline without security gates | Secrets and pipelines | CWE-1053 | 6.5 Medium | scripts/ci.py adds static checks, the secret scan and the tests; it fails the build. | TC-34 |
| V-13 | Passwords stored with MD5 | Authentication and sessions | CWE-916 | 7.5 High | bcrypt with a per-user salt and cost 12; verification is constant-time. | TC-35 |
| V-14 | No limit on password guessing | Authentication and sessions | CWE-307 | 7.5 High | Sliding-window limits per IP and per account, then a lockout after ten failures. | TC-36 |
| V-15 | Session fixation (id not rotated at login) | Authentication and sessions | CWE-384 | 8.1 High | Login destroys the presented session and issues a new 256-bit id; the old id is dead. | TC-37 |
| V-16 | Session cookie without HttpOnly/Secure/SameSite | Authentication and sessions | CWE-1004 | 7.1 High | HttpOnly, Secure and SameSite=Lax on every session cookie. | TC-38 |
| V-17 | Encryption key hardcoded in the source | Authentication and sessions | CWE-321 | 7.5 High | The key is generated at first start into a 0600 file or read from the environment. | TC-39 |
| V-18 | Path traversal in a file reference | Files and uploads | CWE-22 | 6.5 Medium | Names may not contain a separator or '..', and the resolved path must stay inside storage. | TC-40 |
| V-19 | Unrestricted file upload (type taken from the name) | Files and uploads | CWE-434 | 8.8 High | Magic bytes decide the type, the name is random, the file is 0600 outside the web root. | TC-41 |
| V-20 | World-writable storage directory | Files and uploads | CWE-732 | 7.1 High | Directories 0700, files 0600, umask 077 at start-up. | TC-42 |
| V-21 | Time-of-check to time-of-use race | Files and uploads | CWE-367 | 6.3 Medium | The file is created exclusively with O_CREAT|O_EXCL|O_NOFOLLOW, so there is no window. | TC-43 |
| V-22 | Reflected cross-site scripting | Web output and requests | CWE-79 | 6.1 Medium | Autoescape renders it as text and the CSP forbids inline handlers. | TC-44 |
| V-23 | Cross-site request forgery | Web output and requests | CWE-352 | 6.3 Medium | A per-session token is compared on every unsafe method, and a refusal is audited. | TC-45 |
| V-24 | Missing security headers and CSP | Web output and requests | CWE-693 | 5.4 Medium | CSP with a per-request nonce, HSTS, DENY, nosniff, Referrer-Policy, Permissions-Policy. | TC-46 |
| V-25 | Code injection through eval() | Code and resource limits | CWE-95 | 8.8 High | Untrusted data is parsed as a literal, never evaluated. | TC-47 |
| V-26 | Resource exhaustion from an unbounded archive | Code and resource limits | CWE-409 | 6.5 Medium | Declared size and row count are checked against the import limits before anything is read. | TC-48 |
| V-27 | CSV formula injection | Code and resource limits | CWE-1236 | 4.6 Medium | Cells starting with = + - @ are prefixed with an apostrophe on export. | TC-23 |

Full area notes, the attack payloads and the retest status are in [`docs/vulnerability-register.md`](docs/vulnerability-register.md).

### The lab, after a fired attack

The left column is what the string-built query actually returned from the running database; the right column is the parameterised query refusing the same payload.

![SQL injection fired in the Security Lab](docs/screenshots/security-lab-sql-injection-card.png)

## Security controls

- **Passwords**: bcrypt with cost 12 and a per-user salt, verified in constant time, never SHA-256 or MD5. Minimum 12 characters.
- **Sessions**: 256-bit random id, stored only as a SHA-256 digest, rotated at every login, `HttpOnly` + `Secure` + `SameSite=Lax`, 30-minute idle and 8-hour absolute expiry, revoked on sign-out.
- **CSRF**: a per-session token compared with `secrets.compare_digest` on every unsafe method; a refusal is audited and returns 403.
- **Authorisation**: `@require_role` on every route, checked server-side before the handler runs; a denial writes an audit row.
- **SQL**: every statement is a constant with `?` placeholders. No query text is assembled from input.
- **Input**: allow-list regexes per field, length ceilings per field, request size ceiling (8 MB), 25-key body limit against mass assignment.
- **Sensitive columns**: phone and national ID are AES-256-GCM encrypted with a key from `SSMS_FIELD_KEY` or a generated `instance/field.key` (mode `0600`); the UI only ever shows the last four digits.
- **Uploads**: type decided by magic bytes, not the filename; random stored name; `0600` inside a `0700` directory outside the web root; created with `O_CREAT|O_EXCL|O_NOFOLLOW`, so there is no TOCTOU window.
- **Audit log**: append-only table, enforced by SQLite triggers that reject `UPDATE` and `DELETE`, plus a rotating file log (5 MB, three backups).
- **Headers**: CSP with a per-request nonce, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`.
- **Rate limits**: sliding windows per IP and per account on login, MFA, API, uploads, imports and exports, with an account lockout after ten failures.
- **CSV**: import validates every row and caps size and row count; export prefixes cells starting with `= + - @` with an apostrophe.
- **Secrets**: nothing real is committed. `instance/`, `*.db`, `field.key`, `demo_accounts.txt`, `logs/` and `.env` are in `.gitignore`.

**About the planted secret.** `app/vulnerable/insecure_demo.py` contains values like `sk_test_EXAMPLE_NOT_A_REAL_KEY`. They are planted lab values that exist so the secret scan has something to find; the file says so, and none of them is a credential for anything. The real encryption key is generated at first start, never committed.

## Tests and evidence

| What | Command | Result |
|---|---|---|
| Application test suite | `python -m pytest tests -q` | **37 passed** |
| Assignment test cases, TC-01 to TC-48 | `python tests/qa_evidence.py` | **48 / 48 pass**, one screenshot per case |
| Authenticated DAST | `python tests/qa_dast.py` | **166 / 166 checks pass** |
| Memory safety, ASan | `cd memory_safety && make asan` | 5 programs, ASan transcripts in `memory_safety/asan_*.txt` |
| Pipeline gate | `python scripts/ci.py` | tests + secret scan + static checks + dependency audit |

The recorded runs behind the second and third rows are in [`docs/evidence/`](docs/evidence) (`evidence_results.json`, `dast_results.json`). Both were written by the harness against a local instance of this code.

![Audit log](docs/screenshots/audit-log.png)

More screenshots: [students](docs/screenshots/students.png), [grade entry](docs/screenshots/grade-entry.png), [the Security Lab](docs/screenshots/security-lab.png), [a fired SQL injection in context](docs/screenshots/security-lab-sql-injection.png).

## What I learned

Writing the attack before the fix changes how you read code. You stop looking for "bad input" and start looking for the exact place where a string stops being data. The twin-and-fix pattern made that concrete 27 times: the same payload against two implementations, one result each.

Two things I did not expect. The audit table with triggers that reject `UPDATE` and `DELETE` changed how the rest of the application deletes things, because a soft delete becomes the only option once the log is genuinely append-only. And the session work was harder than the crypto: rotating the id at login, storing only its digest, and expiring it on two clocks is more moving parts than bcrypt ever was.

## What I would do next

- Teach the static stage of `scripts/ci.py` about constant SQL fragments: it currently flags the constant `WHERE` clause in `api.py` (built by concatenating constant strings) as string-built SQL, 8 false positives on a clean tree.
- Package it with a WSGI server and a container so the demo does not run on Flask's development server.
- Replace the hand-rolled sliding-window limiter with Redis, so limits survive a restart and work across workers.
- Add property-based tests to the CSV importer and the validators, which are the two places where input shape varies most.
- Split the 27 lab entries from the application package, so the vulnerable code cannot be imported by a production build at all.

## Repository layout

```
app/                    the application package
  __init__.py           app factory: config, blueprints, headers, error handlers
  blueprints/           auth, dashboard, students, grades, documents, imports, audit, lab, api
  security/             auth, csrf, crypto, files, headers, limits, rbac, validators, audit, integrity
  vulnerable/           catalog.py (the 27), fixtures.py (the attacks), insecure_demo.py (planted secret)
  templates/ static/    Jinja templates and assets
  schema.sql seed.py    schema and deterministic demo data
docs/                   threat model, security requirements, API contract, register, screenshots
memory_safety/          five C programs, each with a vulnerable and a hardened twin, plus ASan output
scripts/ci.py           the pipeline gate
tests/                  pytest suite, evidence harness, DAST harness
run.py                  one command to start it
```

## Credit

Built as a group project: the code, tests and evidence harness are the group's own work.

## License

MIT, see [LICENSE](LICENSE). The application is deliberately vulnerable, so the licence covers the code as a teaching artefact: do not deploy it.
