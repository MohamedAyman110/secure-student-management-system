# STRIDE threat model

Five trust boundaries: browser/API, API/database, API/filesystem, admin/student,
application/libraries. Each row is a threat the design answers.

| # | Boundary | STRIDE | Threat | Control in this build | Test |
|---|---|---|---|---|---|
| 1 | browser/API | Spoofing | Stolen password used from another machine | bcrypt, TOTP second factor, session bound to a server-side row | TC-14, TC-15 |
| 2 | browser/API | Tampering | Forged request from another site | per-session CSRF token on every unsafe method, SameSite=Lax | TC-21 |
| 3 | browser/API | Repudiation | A user denies deleting a record | append-only `audit_events` with actor, role, IP, request id | TC-02 |
| 4 | browser/API | Information disclosure | Script injected through a form runs in another session | Jinja2 autoescape, CSP without `unsafe-inline`, allow-list input | TC-20 |
| 5 | browser/API | Denial of service | Login or search hammered | sliding-window rate limits, 100-character search cap, clamped pagination | TC-07, TC-08, TC-14 |
| 6 | API/database | Injection | SQL through a name field | every statement parameterised; no string-built SQL | TC-19, TC-10 |
| 7 | API/database | Information disclosure | Database dump exposes phone numbers | AES-256-GCM on `phone_enc` and `national_id_enc`; key outside the database | TC-13 |
| 8 | API/database | Tampering | A row deleted to hide a denial | triggers reject UPDATE and DELETE on `audit_events` | TC-02 |
| 9 | API/filesystem | Tampering | PHP file uploaded as a PDF and executed | magic-byte sniffing, non-executable storage outside the web root, 0600 | TC-16 |
| 10 | API/filesystem | Information disclosure | `../../etc/passwd` through a download | stored name has no separators; realpath containment | TC-17 |
| 11 | API/filesystem | Elevation | Two uploads race to overwrite a file | random stored name, `os.link` with O_EXCL, no check-then-use | TC-18 |
| 12 | admin/student | Elevation of privilege | Student calls an admin endpoint | `require_role` on every route, denial audited | TC-02 |
| 13 | admin/student | Information disclosure | Student reads another student's record or file | self-or-role check on the record id | TC-02 |
| 14 | app/libraries | Tampering | A dependency or source file is swapped | SHA-256 manifest of critical files, pip-audit in the process | TC-24, TC-12 |
| 15 | app/libraries | Information disclosure | Error pages leak paths and SQL | one error envelope, generic messages, detail only in the log | TC-01, TC-06 |
| 16 | app/libraries | Denial of service | Memory-safety bug in native code | bounds-checked C, ASan in the build | TC-09 |

## Attack surface

Public: `/login`, `/register`, `/healthz`, `/static/*`, `/api/v1/auth/*`.
Everything else requires a session, and every state-changing route requires a
role and a CSRF token. There is no route registered outside the app factory.
