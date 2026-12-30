# Security requirements (testable)

Each line is written so it can be tested. The test column points at the case in
the evidence set.

## Input validation and defensive programming
- R3.1 Every field is validated against an allow-list pattern, not a blocklist. (TC-04)
- R3.2 Every field has a maximum length declared once, in `validators.py`. (TC-04, TC-07)
- R3.3 Numeric fields are range-checked: level 1-4, score 0-100. (TC-05)
- R3.4 The server validates independently of the browser. (TC-05)
- R3.5 Every error returns code + message + request id, never a traceback. (TC-01, TC-06)

## Memory and resource safety
- R4.1 Search input is capped at 100 characters before any query. (TC-07)
- R4.2 `page` and `per_page` are clamped before multiplication; per_page <= 50. (TC-08)
- R4.3 No query loads the whole table; LIMIT/OFFSET do the slicing. (TC-08)
- R4.4 The C exercise refuses input that does not fit the buffer. (TC-09)

## Secure SDLC
- R5.1 SAST reports no SQL injection, eval or hardcoded secret. (TC-10)
- R5.2 DAST reports no High finding. (TC-11)
- R5.3 SCA reports no known CVE, or a documented exception. (TC-12)
- R5.4 Every finding has an owner and a status in the vulnerability register.

## Authentication and cryptography
- R6.1 Passwords are bcrypt cost 12 with a per-user salt. (TC-13)
- R6.2 Five failed logins a minute per IP return 429. (TC-14)
- R6.3 The session cookie is HttpOnly, Secure and SameSite=Lax. (TC-15)
- R6.4 The session id rotates at login and is revoked at logout. (TC-15)
- R6.5 Sensitive fields are encrypted at rest with AES-256-GCM. (TC-13)

## Files and OS
- R7.1 Uploads are typed by content, not by name or claimed type. (TC-16)
- R7.2 Uploads are capped at 5 MB while streaming. (TC-16)
- R7.3 Download references cannot escape the storage directory. (TC-17)
- R7.4 Stored files are 0600 inside a 0700 directory outside the web root. (TC-16)
- R7.5 Concurrent uploads cannot overwrite each other. (TC-18)

## Web security and API
- R8.1 All SQL is parameterised. (TC-19)
- R8.2 Output is escaped for the context; CSP forbids inline script. (TC-20)
- R8.3 Unsafe methods require a CSRF token. (TC-21)
- R8.4 Every response carries the header set. (TC-21)
- R8.5 Every endpoint declares its roles. (TC-02)

## Malware prevention and resource handling
- R9.1 CSV import is capped at 2 MB and 500 rows. (TC-22)
- R9.2 CSV cells that look like formulas are neutralised on export. (TC-23)
- R9.3 Critical files are covered by a SHA-256 manifest. (TC-24)
- R9.4 Dependencies are checked with pip-audit. (TC-24)
- R9.5 The security log rotates at 5 MB. (TC-03)
