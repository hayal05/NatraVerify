# `POST /api/v1/otp/verify`

Checks a code the end user typed against a verification created by `POST /api/v1/otp/send`.

```
POST /api/v1/otp/verify
Authorization: Bearer evaas_live_...
Content-Type: application/json

{"verification_id": "ver_a1b2c3d4e5f6g7h8i9j0k1l2", "code": "123456"}
```

* `verification_id`: the id `/otp/send` returned. Only verifications of the key's own project are found.
* `code`: a JSON **string** of exactly six ASCII digits. Leading zeros matter (`"004200"`), nothing is trimmed.
* No other fields are accepted.

## Responses

| HTTP | `error.code` | Meaning |
|------|--------------|---------|
| 200 | (success body) | The code was right; the verification is now `verified`. |
| 400 | `invalid_code` | Wrong code. The error carries `attempts_remaining`; 0 means it is now locked. |
| 400 | `validation_error` | The body is not valid (nothing was read or counted). |
| 404 | `not_found` | No such verification for this project (also another project's id). |
| 409 | `already_verified` | The verification was already completed; a code works only once. |
| 409 | `not_sent` | No code was delivered (still `pending` or `failed`). Request a new code. |
| 410 | `expired` | The code has expired. Request a new code. |
| 429 | `too_many_attempts` | Locked after too many wrong codes. Request a new code. |

Authentication and transport errors (`missing_api_key` 401, `invalid_api_key` 401, `key_revoked` 401,
`project_disabled` 403, `unsupported_media_type` 415, `payload_too_large` 413) and `internal_error` 500
are the same as for every endpoint; see `app/api_errors.py`. A 500 changes nothing: retry the same call.

Success body:

```json
{"verification_id": "ver_...", "status": "verified", "verified_at": "2026-12-02T09:30:15Z"}
```

Error body (`attempts_remaining` only on `invalid_code`):

```json
{"error": {"code": "invalid_code", "message": "The code is not correct.", "attempts_remaining": 3}}
```

## Order of checks

1. API key (401/403). 2. Body (400). 3. Find the verification in the key's project, locked (404).
4. State: `verified` (409), `locked` (429), `expired` (410; a `sent` row at or after `expires_at` is stored as `expired`),
`pending` or `failed` (409 `not_sent`). 5. Compare the code in constant time; a miss adds one to the count,
and the miss that reaches the project's `otp_max_attempts` also locks the verification. 6. Success.

Only wrong codes on a live verification count as attempts. A locked, expired or finished verification
never compares the code, so even the right code is refused.
