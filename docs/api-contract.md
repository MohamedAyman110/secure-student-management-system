# API contract v1

Base path: `/api/v1`. JSON in, JSON out. Every response carries `X-Request-ID`.

## Success envelope

```json
{ "data": { }, "meta": { "page": 1, "per_page": 20, "total": 1284, "pages": 65 } }
```

## Error envelope

```json
{ "error": { "code": "VALIDATION_ERROR", "message": "...", "fields": { "email": "..." } },
  "request_id": "5f0c…" }
```

## Error codes

| HTTP | code | When |
|---|---|---|
| 400 | `VALIDATION_ERROR` | a field failed the allow-list, a number was out of range, an identifier was not a number |
| 400 | `MALFORMED_JSON` | the body is not JSON or not an object |
| 401 | `UNAUTHENTICATED` | no session, or the session expired |
| 401 | `INVALID_CREDENTIALS` | wrong email or password (never says which) |
| 403 | `FORBIDDEN` | the role may not do this; an audit row is written |
| 403 | `CSRF_INVALID` | unsafe method without a valid `X-CSRF-Token` |
| 404 | `NOT_FOUND` | no such record or route |
| 409 | `CONFLICT` | duplicate student code, duplicate course code, duplicate account |
| 409 | `INTEGRITY_MISMATCH` | a protected file failed its SHA-256 check |
| 413 | `PAYLOAD_TOO_LARGE` | request or file over the limit |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | the bytes do not match an accepted type |
| 423 | `RATE_LIMITED` | account locked after ten consecutive failures |
| 429 | `RATE_LIMITED` | window exhausted; `Retry-After` is set |
| 500 | `INTERNAL` | unexpected; detail is logged, never returned |

## Endpoints (25)

| Method | Path | Roles | Success |
|---|---|---|---|
| POST | `/auth/register` | public | 201 `{user}` |
| POST | `/auth/login` | public | 200 `{mfa_required, challenge_id}` or `{user}` + `Set-Cookie` |
| POST | `/auth/mfa/verify` | public + challenge | 200 `{user}` + `Set-Cookie` |
| POST | `/auth/logout` | any session | 204 |
| GET | `/auth/me` | any session | 200 `{user}` |
| POST | `/auth/password` | any session | 204 |
| GET | `/students` | admin, doctor | 200 `{items}` + meta |
| POST | `/students` | admin | 201 `{student}` |
| GET | `/students/{id}` | admin, doctor, self | 200 `{student}` |
| PATCH | `/students/{id}` | admin, self (limited fields) | 200 `{student}` |
| DELETE | `/students/{id}` | admin | 204 (soft delete) |
| GET | `/students/{id}/courses` | admin, doctor, self | 200 `{items}` |
| POST | `/students/{id}/grades` | admin, doctor | 201 `{grade}` |
| PATCH | `/grades/{id}` | admin, doctor | 200 `{grade}` |
| GET | `/courses` | any session | 200 `{items}` |
| POST | `/courses` | admin | 201 `{course}` |
| GET | `/dashboard/admin` | admin | 200 `{counters, series[14], recent[]}` |
| GET | `/dashboard/student` | student (self) | 200 `{profile, courses, documents, signins}` |
| POST | `/students/{id}/documents` | admin, self | 201 `{file}` |
| GET | `/students/{id}/documents` | admin, doctor, self | 200 `{items}` |
| GET | `/documents/{id}/download` | admin, doctor, self | 200 stream + `Content-Disposition` |
| DELETE | `/documents/{id}` | admin, self | 204 |
| POST | `/imports/students` | admin | 200 `{imported, rejected[]}` |
| GET | `/exports/students.csv` | admin | 200 `text/csv` |
| GET | `/audit-events` | admin | 200 `{items}` + meta |

Two support endpoints exist for testing and operations and are documented so they
are not a surprise: `GET /integrity` (admin, 409 on mismatch) and
`POST /_test/fault` (admin, only when `SSMS_FAULT_INJECTION=1`).

## Rate limits

| Scope | Limit | Window |
|---|---|---|
| login per IP | 5 | 60 s |
| login per account | 10 | 1 h |
| MFA challenge | 5 | 60 s |
| API per session | 60 | 60 s |
| uploads per user | 10 | 60 s |
| CSV import per admin | 3 | 60 s |
| CSV export per admin | 5 | 60 s |

## Security headers on every response

```
Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-<random>';
  style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';
  form-action 'self'; base-uri 'self'; object-src 'none'
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: geolocation=(), camera=(), microphone=()
```
