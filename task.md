# EVaaS Task Breakdown

**Plan v2 (core first, small tests).** Goal: finish a working, deployed core (OTP + link verification through the customer's Gmail) with a small test suite. Everything that is not needed for the first real customer is parked in "Later" at the bottom.

Legend: [ ] todo, [x] done. Nothing is merged without approval.

Numbering: tasks are `N.M`; sub-tasks are `N.M.k`. A sub-task is one small, reviewable change (roughly one commit).

## Priority order for the remaining non-test work (added 2026-12-02)

Work top to bottom. Test, smoke and sign-off tasks (S.1, S.4, S.5, S.6, 4.5.2, 4.5.3, 1.G.3, 3.3.11, 4.1.11, 5.1.4, 5.3.4, 6.1.5, 6.2.3, 6.3.4) stay where they are below and are scheduled separately; each priority group below still carries its own tests under the test policy.

**P1: get a deployable app**
1. S.2 migration check (`db check`, upgrade/downgrade on an empty database)
2. S.3 first deploy to Render (`render.yaml`, start command, env vars, fail-fast validation, production redirect URI)

**P2: start the slow external item early**
3. 6.3.2 privacy policy, terms, Gmail access explanation, footer links (Google needs them)
4. 6.3.3 Google OAuth production verification (needs the deployed domain from S.3; takes calendar time)

**P3: harden before sharing the URL**
5. 6.1.1 `rate_limit_events` table and `check_and_increment`
6. 6.1.2 rate limits, `ProxyFix`, `429` with `Retry-After`
7. 6.1.3 session invalidation after password change
8. 6.1.4 security headers and `MAX_CONTENT_LENGTH`
9. 6.2.1 production logging (no secrets, request ids)

**P4: delivery reliability**
10. 5.1.1 `send_with_fallback`
11. 5.1.2 use it in OTP send, resend and link send
12. 5.1.3 mark `needs_reconnect` on `revoked`, show warnings

**P5: operator visibility and message basics**
13. 5.3.1 Delivery Logs page
14. 5.3.2 dashboard counters
15. 5.3.3 `flask cleanup`
16. 5.2.1 per-project display name and subject
17. 5.2.2 validation (length limits, no CR/LF)

**P6: docs and release**
18. 6.3.1 API docs
19. 6.2.2 uptime monitor and README notes
20. S.7 trim `status.md`, archive old text
21. 6.3.5 update `README.md` and `status.md`, tag release

---

## Test policy (applies to every task below)

- Per sub-task: one happy path, up to three failure cases, plus one test for any security rule it introduces (secret never logged or returned, project isolation, single use, lockout). About 5 tests at most.
- No permutation tables (16 `Accept` headers, 15 bad lines, 8 near-miss URLs) and no tests for static text or template wording.
- Mock Google everywhere. Use real PostgreSQL only where locking matters (OTP verify, link consume): one concurrency test each, already written.
- New tests go into the existing file for that feature. A new test file only for a new module.
- One end-to-end test (4.5.1) is the main safety net for the core flows.
- A task is done only when `pytest` is green on real PostgreSQL, not just when the file was written.
- The existing suite is not rewritten feature by feature; it is trimmed once, in S.6.

---

## Phase 1: Foundation

### 1.1 Project skeleton
- [x] Create repo layout: `app/`, `app/templates/`, `app/static/`, `migrations/`, `tests/`
- [x] App factory (`create_app`) and `wsgi.py` entry point
- [x] `config.py` reading `SECRET_KEY`, `DATABASE_URL`, etc. from env (no hardcoded secrets)
- [x] `requirements.txt` (Flask, SQLAlchemy, Flask-Migrate, psycopg, gunicorn, cryptography, Flask-WTF/CSRF)
- [x] `GET /health` endpoint (checks DB connectivity)
- [x] `.gitignore`, `.env.example`, `README.md` (run and test steps)
- [x] Test: app boots, `/health` returns 200

### 1.2 Database and migrations
- [x] Extension setup (SQLAlchemy + Flask-Migrate)
- [x] `users` model: id, email (unique, lowercase), password_hash, created_at, is_active
- [x] Initial migration
- [x] Handle Render's `postgres://` vs `postgresql://` URL prefix
- [x] Test: migrate up/down on a clean database

### 1.3 Registration, login, logout
- [x] Register form with email and password validation (min length, duplicate check)
- [x] Password hashing (werkzeug scrypt/pbkdf2)
- [x] Login with generic error messages (no account enumeration)
- [x] Logout (POST, CSRF-protected)
- [x] Secure session cookies (HttpOnly, Secure, SameSite=Lax) and session lifetime
- [x] `login_required` decorator
- [x] CSRF protection on all forms
- [x] Test: register, login, logout, wrong password, duplicate email

### 1.4 Password reset
- [x] `password_resets` table (hashed token, expiry, used flag)
- [x] "Forgot password" form and token generation (single-use, 1 hour)
- [x] Reset form and password update, invalidating active resets
- [x] System sender stub: interface for sending platform emails (wired to Gmail in Phase 3)
- [x] Test: valid token, expired token, reused token

### 1.5 Base dashboard layout
- [x] Base template: sidebar, top bar, responsive (mobile collapse)
- [x] Shared CSS (compact, professional) and minimal JS
- [x] Dashboard overview page with empty-state counters
- [x] Flash messages and error pages (404, 500)
- [x] Test: pages render, protected routes redirect when logged out

---

### 1.G Phase 1 gate (must pass before Phase 2)
- [x] 1.G.1 Run `python -m pytest -q` with `TEST_DATABASE_URL` set against real PostgreSQL; fix failures in `test_auth.py`, `test_password_reset.py`, `test_pages.py`, `test_migrations.py`
- [x] 1.G.2 Run `flask --app wsgi db check` (migration `5b8e1c4d7a20` matches the model); fix drift
- [ ] 1.G.3 Manual smoke test: register, log in, reset password (console mailer), log out, resize to mobile width

---

---

## Phase 2: Projects and API keys

### 2.1 Projects
- [x] 2.1.1 `Project` model: id, user_id (FK, cascade), name, description, status (`active`/`disabled`), created_at; settings columns with defaults (`otp_expiry_minutes`, `otp_max_attempts`, `link_expiry_minutes`)
- [x] 2.1.2 Migration for `projects` (index on user_id); `db check` clean; up/down test
- [x] 2.1.3 `get_owned_project_or_404(project_id)` helper: every project route uses it; returns 404 (not 403) for other users' projects
- [x] 2.1.4 Projects list page (`/projects`) with empty state; enable "Projects" in `nav_items`
- [x] 2.1.5 Create-project form (name required, length limits, description optional) with validation and flash message
- [x] 2.1.6 Project detail page shell (`/projects/<id>`) with tabs: API key, Senders, Settings, Usage (tabs for later phases show a placeholder)
- [x] 2.1.7 Settings tab: rename, edit description, edit OTP expiry / max attempts / link expiry with min and max bounds
- [x] 2.1.8 Disable / enable project (POST, CSRF); status badge on list and detail
- [x] 2.1.9 Delete project: confirmation page requiring the project name to be typed; cascades to child rows
- [x] 2.1.10 Wire dashboard "Projects" counter to real data
- [x] 2.1.11 Test: create, list, rename, disable/enable, delete; user B gets 404 on every project route of user A (view, edit, disable, delete)

### 2.2 API keys
- [x] 2.2.1 `ApiKey` model: id, project_id (FK, cascade), key_prefix, key_hash, status (`active`/`revoked`), created_at, revoked_at, last_used_at
- [x] 2.2.2 Migration for `api_keys` (unique index on key_hash, index on project_id); up/down test
- [x] 2.2.3 Key generator `app/api_keys.py`: format `evaas_live_<prefix>_<secret>`, `secrets` entropy, SHA-256 hash, returns plaintext once; unit tests for format, uniqueness, hash
- [x] 2.2.4 Generate-key route: stores only prefix and hash; plaintext shown once on the response page with `Cache-Control: no-store`, never flashed or put in the session
- [x] 2.2.5 Revoke route (POST, confirmation); idempotent
- [x] 2.2.6 Regenerate route: revokes the old key and creates the new one in one transaction
- [x] 2.2.7 API key tab/page: list prefixes, status, created, last used (never hashes); enable "API Keys" entry (under project or sidebar)
- [x] 2.2.8 Rule: one active key per project (or a small cap); decide and enforce
- [x] 2.2.9 Wire dashboard "Active API keys" counter
- [x] 2.2.10 Test: plaintext not in DB (scan row values), not in logs, not in later page loads; revoked key flagged; ownership enforced; regenerate leaves exactly one active key

### 2.3 API key authentication
- [x] 2.3.1 `/api/v1` blueprint registered and exempted from CSRF; JSON 404/405/500 already handled by `errors.py`
- [x] 2.3.2 Standard JSON error helper: `{"error": {"code", "message"}}` plus a documented code list (`missing_api_key`, `invalid_api_key`, `key_revoked`, `project_disabled`, `validation_error`, `rate_limited`, `not_found`, `internal_error`)
- [x] 2.3.3 `require_api_key` decorator: parse `Authorization: Bearer`, look up by prefix, constant-time compare of the hash (`hmac.compare_digest`), set `g.project` and `g.api_key`
- [x] 2.3.4 Reject revoked keys and disabled projects with consistent 401/403 responses that do not reveal which part failed beyond the code
- [x] 2.3.5 Update `last_used_at` (throttled, e.g. at most once per minute, so it is not a write per request)
- [x] 2.3.6 `GET /api/v1/project`: returns id, name, status, settings (no secrets)
- [x] 2.3.7 Test: missing header, malformed header, unknown key, revoked key, disabled project, valid key; `last_used_at` updated; CSRF does not block API POSTs

---

## Phase 3: Gmail OAuth

### 3.1 OAuth flow
- [x] 3.1.1 Config validation for `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`; "Connect" disabled with a clear message when unset
- [x] 3.1.2 `oauth_states` table (hashed state, user_id, project_id or system flag, slot, expires_at, used_at) and migration
- [x] 3.1.3 State create/validate helpers: random, 10-minute expiry, single use (consumed under row lock), bound to user, project and slot
- [x] 3.1.4 `GET /projects/<id>/senders/<slot>/connect` (POST preferred): ownership check, build Google auth URL (`gmail.send` + `openid email` scope, `access_type=offline`, `prompt=consent`, `state`)
- [x] 3.1.5 Callback route `/oauth/google/callback`: validate state and that the session user matches; handle `error=access_denied` (cancel) with a friendly flash
- [x] 3.1.6 Code exchange via `requests`/`httpx` with timeout (add dependency); require a refresh token in the response
- [x] 3.1.7 Fetch connected address (id_token or userinfo) and verify the `gmail.send` scope was actually granted
- [x] 3.1.8 Error handling: Google errors, network timeout, missing refresh token, wrong scope; none leak tokens into logs or flash messages
- [x] 3.1.9 Test (Google calls mocked): tampered, expired, reused and cross-user state rejected; cancel handled; successful exchange path

### 3.2 Encrypted token storage
- [x] 3.2.1 `app/crypto.py`: Fernet helper using `TOKEN_ENCRYPTION_KEY`; fail fast at startup in non-test mode if the key is missing or invalid; support key rotation (`MultiFernet`) if cheap
- [x] 3.2.2 `EmailSender` model: project_id (FK, cascade), slot, gmail_address, encrypted_refresh_token, status (`connected`/`needs_reconnect`/`error`), last_tested_at, last_error, created_at, updated_at
- [x] 3.2.3 Migration with unique constraint on (project_id, slot) and slot check constraint; up/down test
- [x] 3.2.4 Token accessor methods on the model (set/get via crypto); `__repr__` never includes tokens
- [x] 3.2.5 Save sender at the end of the callback (upsert for reconnect); replaces the old encrypted token
- [x] 3.2.6 Logging audit: no token in logs, exceptions or templates (add a test that greps captured logs and rendered HTML)
- [x] 3.2.7 Test: encrypt/decrypt round trip, wrong key fails cleanly, DB column contains no plaintext, duplicate slot rejected

### 3.3 Sender management
- [x] 3.3.1 Email Senders page: primary and backup cards (address, status, last tested, last error); enable "Email Senders" in `nav_items`; wire it into the project Senders tab
- [x] 3.3.2 Gmail client `app/gmail.py`: refresh-token to access-token exchange with timeout; map Google errors to `revoked` / `quota` / `temporary` / `permanent` (reused later by Task 5.1)
- [x] 3.3.3 Gmail send helper: build MIME (`email.message.EmailMessage`, header-injection safe), base64url, call `users.messages.send` with timeout; returns Gmail message id
- [x] 3.3.4 Test connection action: get access token, confirm profile address matches; store `last_tested_at` / `last_error`
- [x] 3.3.5 Optional "send test email to the owner" button
- [x] 3.3.6 Disconnect: revoke token at Google (best effort), delete stored token, set status; POST with confirmation
- [x] 3.3.7 Reconnect flow for `needs_reconnect` senders (reuses 3.1 with the same slot)
- [x] 3.3.8 Platform system sender: admin flag or `ADMIN_EMAILS` config, admin-only connect page, stored as a sender with `project_id` NULL (or a dedicated `system_sender` table)
- [x] 3.3.9 `gmail` backend in `app/mailer.py` using the system sender; set `SYSTEM_MAIL_BACKEND=gmail`; password reset keeps swallowing mail errors
- [x] 3.3.10 Test (mocked Google): connect, disconnect, reconnect, test-connection failure states, MIME headers safe from injection
- [ ] 3.3.11 Manual test with real Google accounts: connect primary and backup, send test email, disconnect, reconnect, receive a real password-reset email

---

## Phase 4: Verification engine (most important)

### 4.1 OTP send
- [x] 4.1.1 `Verification` model: id (`ver_` + random), project_id, type (`otp`/`link`), recipient, purpose, code_hash / token_hash, expires_at, attempts, max_attempts, status (`pending`/`sent`/`verified`/`failed`/`expired`/`locked`), resend_count, last_sent_at, sender_slot_used, created_at, verified_at; indexes on (project_id, created_at) and token_hash
- [x] 4.1.2 Migration; up/down test
- [x] 4.1.3 Request validation for `/otp/send`: email format and length, normalized lowercase, `purpose` allowlist or pattern, JSON content type required, unknown fields rejected
- [x] 4.1.4 OTP generator (`secrets.randbelow`, zero-padded 6 digits) and keyed hash (HMAC with `SECRET_KEY`-derived key, bound to verification id, since 6-digit codes are brute-forceable with a plain hash); unit tests
- [x] 4.1.5 `POST /api/v1/otp/send` core: create record with status `pending` and commit before sending
- [x] 4.1.6 Send via the project's primary sender with the default (plain) message; mark `sent` only after Gmail accepts, otherwise `failed` with a safe error code
- [x] 4.1.7 Handle "no connected sender" with a clear JSON error (`no_sender_connected`)
- [x] 4.1.8 Idempotency: `idempotency_keys` table (project_id, key, request hash, verification_id, created_at), unique on (project_id, key); same key + same body returns the original response, same key + different body returns 409; keys expire after 24h
- [x] 4.1.9 Response: `verification_id`, `status`, `expires_at` (never the code); no code in logs
- [x] 4.1.10 Test (Gmail mocked): record saved before send, status transitions on success and failure, idempotent retry sends one email, invalid input rejected, code never in response or DB
- [ ] 4.1.11 Test: real email arrives (manual, real Gmail)

### 4.2 OTP verify
- [x] 4.2.1 `POST /api/v1/otp/verify` request validation (`verification_id`, 6-digit `code`)
- [x] 4.2.2 Load verification scoped to the calling project (another project's id returns `not_found`)
- [x] 4.2.3 Row lock (`SELECT ... FOR UPDATE`) around the whole check-and-update
- [x] 4.2.4 State checks in order: already verified, locked, expired (mark `expired`), not yet sent
- [x] 4.2.5 Constant-time comparison (`hmac.compare_digest`); on mismatch increment `attempts`, commit, return `invalid_code` with attempts remaining
- [x] 4.2.6 Lock out at `max_attempts` (`locked`), later attempts return `too_many_attempts` without checking the code
- [x] 4.2.7 Success: mark `verified`, set `verified_at`, invalidate the code; single success only
- [x] 4.2.8 Document and fix the response codes and HTTP statuses (200 verified; 400 `invalid_code`; 410 `expired`; 429 `too_many_attempts`; 404 `not_found`; 409 `already_verified`)
- [x] 4.2.9 Test: correct, wrong, expired, too many attempts, already verified, wrong project
- [x] 4.2.10 Concurrency test on real PostgreSQL: N parallel verify calls with the correct code yield exactly one success; parallel wrong codes never exceed `max_attempts`

### 4.3 OTP resend
- [x] 4.3.1 Project settings for resend: cooldown seconds and max resend count (defaults, bounds); add to project Settings tab (migration if new columns)
- [x] 4.3.2 `POST /api/v1/otp/resend` validation and ownership scope; only for `pending/sent` OTP verifications, not verified or locked
- [x] 4.3.3 Enforce cooldown (`last_sent_at`) and `resend_count` max, return `cooldown_active` (with retry-after) or `resend_limit_reached`
- [x] 4.3.4 Under row lock: generate new code, replace hash, reset expiry and attempts, bump `resend_count`, then send; mark `sent` / `failed` as in 4.1
- [x] 4.3.5 Test: cooldown enforced, limit enforced, old code rejected after resend, new code works, resend after failure allowed

### 4.4 Verification links
- [x] 4.4.1 Request validation for `/links/send` (email, purpose, optional `redirect_url`)
- [x] 4.4.2 Token generation (`secrets.token_urlsafe(32)`), SHA-256 hash stored, link built from `APP_BASE_URL`
- [x] 4.4.3 `POST /api/v1/links/send`: record before send, send via primary sender, mark `sent` / `failed`, return verification id and status (never the token or link); idempotency header supported as in 4.1.8
- [x] 4.4.4 `GET /api/v1/links/verify/<token>`: hash lookup, atomic single-use consume under row lock, expiry check
- [x] 4.4.5 Result pages (valid, expired, used, invalid) with `no-store` and `no-referrer`; no distinction that helps token guessing beyond what the user needs
- [x] 4.4.6.1-3 (done earlier) Redirect decisions recorded; `redirect_allowlist` column and migration exist. They stay as they are. The rest of the redirect feature is parked: see Later L.1.
- [x] 4.4.7 Link click scanners (default taken: GET consumes; written up in `docs/link-scanners.md`). Corporate mail scanners open links with GET and would consume a one-time link before the person clicks. Default for launch: keep GET-consumes, document the risk in the API docs and recommend OTP for corporate mailboxes. Alternative (Later L.2): GET shows a confirm button that POSTs to consume.
- [x] 4.4.8 Valid, expired, reused, tampered, wrong-project link and concurrent clicks are already covered by `test_links_verify*.py`. Nothing new to write; they must be green in S.1.

### 4.5 End-to-end test (gate)
- [x] 4.5.1 (written, NOT yet run on PostgreSQL: `tests/test_e2e_core.py`) ONE pytest e2e test (Gmail mocked, real PostgreSQL) through the public API with a project API key: OTP send, wrong code, correct code, second verify refused, resend, lockout; link send, click, re-click.
- [ ] 4.5.2 Log review: run the e2e test and the manual smoke (S.3) with log capture and grep for codes, tokens, refresh tokens and full links
- [ ] 4.5.3 Record the result in `status.md` (three lines) and sign off before Phase 5

---

## Phase S: Stabilize (do this BEFORE 4.4.7 and everything after it)

Reason: thousands of lines of tests exist but the most important ones (real database, real Gmail) have not all been run. Find out what is broken before building more.

- [ ] S.1 Run the full suite against real PostgreSQL (`TEST_DATABASE_URL`); fix every failure, including the "NOT executed" `test_links_verify_pages.py`. Record pass/fail counts.
- [ ] S.2 `flask --app wsgi db check` clean; `flask db upgrade` then `downgrade base` on an empty database; delete the stray empty file `migrations/versions/d8f3a1c6e` (file deleted 2026-12-02; the rest of S.2 still to run)
- [ ] S.3 (code done 2026-12-02: `render.yaml`, `app/production_check.py`, README section; NOT tick until the service is actually deployed and the deploy log is clean) First deploy to Render (pulled forward from 6.2): `render.yaml`, start command with `flask db upgrade`, env vars (`SECRET_KEY`, `DATABASE_URL`, Google vars, `TOKEN_ENCRYPTION_KEY`, `APP_BASE_URL`, `SYSTEM_MAIL_BACKEND=gmail`, `ADMIN_EMAILS`) with fail-fast startup validation, production Google redirect URI. Register the admin account BEFORE sharing the URL (registration does not verify addresses, so whoever registers a listed admin address first owns it)
- [ ] S.4 Manual smoke on the deployed app with real accounts (replaces the open 1.G.3, 3.3.11 and 4.1.11): register, log in, reset password (real email arrives from the system sender), create project and API key, connect primary Gmail, test connection, send OTP and receive it, verify it, send a link and click it, disconnect and reconnect. Write what broke into `status.md`
- [ ] S.5 Fix what S.4 found, each fix with at most one regression test
- [ ] S.6 Trim the test suite once, keeping every security rule and the concurrency tests:
  - merge `test_otp_verify_*` (about 10 files) into `test_otp_verify.py`, and `test_otp_resend_*` (about 7 files) into `test_otp_resend.py`; keep success, wrong code, expired, locked, already verified, wrong project, validation (one case), concurrency
  - merge `test_links_verify.py`, `test_links_verify_rules.py` and `test_links_verify_pages.py` into one file; reduce `test_link_pages.py` (61 tests) to about 6 (one per page, JSON vs HTML, headers)
  - `test_migrations.py`: keep full up/down on an empty database and the head check; drop per-revision tests
  - keep as they are: token leak and token storage tests, crypto, project access, API auth matrix
  - target: roughly half the current line count, full suite runs in a couple of minutes
- [ ] S.7 Trim the docs: `status.md` becomes one page (what works, what is next, known gaps); move the old text to `docs/archive/status-2026-12.md`. `task.md` stays a plain checklist

---

## Phase 5: Delivery management (slim)

### 5.1 Fallback
- [ ] 5.1.1 `send_with_fallback(project, message)` using the error classes `app/gmail.py` already has (`revoked` / `quota` / `temporary` / `permanent`): primary first, backup exactly once on `revoked` / `quota` / `temporary`, no retry loops; permanent errors (bad recipient) stop and return `invalid_recipient`
- [ ] 5.1.2 Use it in OTP send, resend and link send; skip missing or `needs_reconnect` senders; none usable returns `no_sender_available`; record `sender_slot_used`
- [ ] 5.1.3 On `revoked` mark the sender `needs_reconnect`; show a warning on the dashboard and Senders page
- [ ] 5.1.4 Test (4 cases): primary fails and backup sends, both fail, invalid recipient does not fall back, revoked primary is flagged

### 5.2 Message basics (templates, minimal)
- [ ] 5.2.1 Per-project `email_display_name` and optional subject for OTP and link mails (columns on `Project`, fields in Settings); defaults stay as today. Plain text only
- [ ] 5.2.2 Validation: length limits, no CR/LF (header injection); test: CRLF rejected, defaults used when empty
- Parked: HTML templates, logo, brand colour, editor with preview (Later L.3)

### 5.3 Delivery log and counters (no new tables)
- [ ] 5.3.1 Delivery Logs page reads the existing `verifications` table: status, type, recipient, sender slot, time; filter by status and type, pagination, ownership enforced. Enable the nav entry
- [ ] 5.3.2 Dashboard counters (sent, verified, failed, last 7 days) computed from `verifications`
- [ ] 5.3.3 Cleanup command `flask cleanup` deleting verifications, idempotency keys and oauth states older than 30 days (free-tier database size); document how to schedule it
- [ ] 5.3.4 Test: page lists only the owner's rows and no code or token appears; cleanup removes old rows only
- Parked: `UsageRecord`, usage page, `GET /api/v1/usage` (Later L.4)

---

## Phase 6: Security and launch (slim)

### 6.1 Rate limiting and hardening
- [ ] 6.1.1 `rate_limit_events` table and `check_and_increment(key, limit, window)` (atomic in PostgreSQL, fails closed); cleanup folded into `flask cleanup`; test with a fake clock
- [ ] 6.1.2 Limits: per API key on `/api/v1`, per recipient on send and resend (stops mail bombing across keys), per IP on login, register, forgot-password and reset-password (`ProxyFix` with the right hop count for Render); `429 rate_limited` with `Retry-After`
- [ ] 6.1.3 Session invalidation after password change (`password_changed_at` in the session)
- [ ] 6.1.4 Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, HSTS in production) and `MAX_CONTENT_LENGTH`
- [ ] 6.1.5 Test: one test per limit (triggers, `Retry-After`, recovers); old session dies after password change; headers present on one HTML and one JSON response

### 6.2 Operations
- [ ] 6.2.1 Production logging: no secrets, request ids
- [ ] 6.2.2 Uptime monitor on `/health`; README notes on cold start (first request after sleep), client timeouts and retry guidance, and that Render Free databases expire (backup and restore note)
- [ ] 6.2.3 Redeploy check: restart, data persists, migrations idempotent

### 6.3 Docs, compliance and release
- [ ] 6.3.1 API docs (`/docs` page or a README section): auth, error format, each endpoint with a curl example, status lifecycles, rate limits, idempotency, and the link-scanner note from 4.4.7
- [ ] 6.3.2 Static pages needed for Google's review: privacy policy, terms, Gmail access explanation (why `gmail.send`, what is not accessed, how to revoke, Limited Use statement); footer links
- [ ] 6.3.3 Google OAuth production verification: consent screen, authorized domains, policy URLs, scope justification, demo video, submission (start early, it takes calendar time; until approved the app stays in testing mode with a limit on test users)
- [ ] 6.3.4 Run the MVP acceptance list below on the deployed app
- [ ] 6.3.5 Update `README.md` and `status.md`; tag release

### MVP acceptance list (written now; run in 6.3.4)
1. Register, log in, log out, reset password (email arrives)
2. Create a project and an API key
3. Connect a primary Gmail sender and pass the connection test
4. OTP send: email arrives; verify with the right code succeeds
5. Wrong code until `max_attempts`: locked, later attempts refused
6. Expired code returns `expired`
7. Resend honours the cooldown and the resend limit; the old code stops working
8. Link send, click verifies; second click shows "used"
9. Primary sender fails: the backup sends (revoke or break the primary)
10. Rate limit returns `429` with `Retry-After`
11. Another project's verification id returns `not_found`
12. No code, token, refresh token or full link appears in the logs

---

## Later (not before the first real customer)

- L.1 Redirect after link verification: sub-tasks 4.4.6.4 to 4.4.6.32 of the old plan (allowlist parsing, Settings UI, `redirect_url` on `Verification`, 302 with `status`). Build it only when a customer asks, and then as about 6 sub-tasks, not 29
- L.2 Link scanner protection: confirm page (GET shows a button, POST consumes) if corporate mailboxes become a real use case
- L.3 HTML email templates, logo, brand colour, template editor and preview
- L.4 Usage records, usage page, `GET /api/v1/usage`
- L.5 Strict Content-Security-Policy, shared request-validator audit module
- L.6 Email verification at registration (removes the admin takeover window for good)
