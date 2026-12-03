# NatraVerify: Email Verification as a Service

Flask + PostgreSQL service that sends OTP codes and verification links through customers' own Gmail accounts (Google OAuth, `gmail.send`). Targets Render Free.

Progress and plan: see `task.md` and `status.md`.

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # fill in values, then export them (or use your shell's dotenv)
export SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
export DATABASE_URL=postgresql://user:password@localhost:5432/natraverify
flask --app wsgi run        # or: gunicorn wsgi:app
curl localhost:5000/health  # {"database":"ok","status":"ok"}
```

`/health` returns 200 when the database is reachable and 503 otherwise.

Pages: `/register`, `/login`, `POST /logout`, `/forgot-password`, `/reset-password/<token>`, `/dashboard` (login required). For plain-http local development also `export SESSION_COOKIE_SECURE=0`, otherwise the browser will not keep the session cookie.

Password reset email goes out through the platform's Gmail sender when `SYSTEM_MAIL_BACKEND=gmail`: sign in as an admin (`ADMIN_EMAILS`), open `/admin/system-sender` and connect the Gmail account first. Until then (or with `disabled`) nothing is sent. For local development set `SYSTEM_MAIL_BACKEND=console` and the reset link is printed in the server output.

## Deploy to Render

`render.yaml` is a Blueprint: one free web service (`natraverify`) and one free PostgreSQL database. The start command runs `flask --app wsgi db upgrade` and then gunicorn (2 sync workers, 60 s timeout, no access log because the link token is in a URL path).

1. Pick the service name in `render.yaml` and note the address Render will give it (`https://<name>.onrender.com`). If Render adds a suffix because the name is taken, use the real address.
2. In the Google Cloud console add the authorized redirect URI `<address>/oauth/google/callback`.
3. Create the Blueprint in Render (New > Blueprint) and fill the prompted values: `APP_BASE_URL` (the address, no trailing slash), `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` (address + `/oauth/google/callback`), `ADMIN_EMAILS`, and `TOKEN_ENCRYPTION_KEY` (`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`; keep a copy, without it every stored Gmail token is unreadable). `SECRET_KEY` and `DATABASE_URL` are filled by Render.
4. **Register the admin account(s) before sharing the URL**, then sign in and connect the platform Gmail sender at `/admin/system-sender`.

With `APP_ENV=production` the app refuses to start, and the deploy log says which setting is wrong (names only, never values), if: `SECRET_KEY` is under 32 characters; `APP_BASE_URL` is missing or not https; Google settings are missing or invalid, or `GOOGLE_REDIRECT_URI` is not https or on another host than `APP_BASE_URL`; `SESSION_COOKIE_SECURE` is off; `SYSTEM_MAIL_BACKEND` is `console` or `memory`; or it is `gmail` with an empty `ADMIN_EMAILS`. `disabled` mail only logs a warning. `DATABASE_URL` and `TOKEN_ENCRYPTION_KEY` are always required.

Not done yet (see `task.md`): rate limits and `ProxyFix` (6.1), request-id logging (6.2.1), uptime monitor and cold-start notes (6.2.2).

## Database migrations

```bash
flask --app wsgi db upgrade          # apply migrations
flask --app wsgi db downgrade base   # roll everything back
flask --app wsgi db migrate -m "msg" # autogenerate after changing models (review the result!)
flask --app wsgi db check            # fails if models and migrations have drifted
```

## Test

```bash
python -m pytest -q                  # DB-backed tests are skipped without TEST_DATABASE_URL
export TEST_DATABASE_URL=postgresql://user:password@localhost:5432/postgres
python -m pytest -q                  # full suite against real PostgreSQL
```

`TEST_DATABASE_URL` must point to a server where the role can `CREATE DATABASE`; every test uses its own throwaway database and drops it afterwards.

## Environment variables

| Name | Purpose |
|---|---|
| `SECRET_KEY` | Flask session signing (required outside tests) |
| `DATABASE_URL` | PostgreSQL URL; Render's `postgres://` form is accepted |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` / `GOOGLE_REDIRECT_URI` | Google OAuth app (used from Phase 3) |
| `SESSION_COOKIE_SECURE` | Defaults to on; set `0` for local http only |
| `SESSION_LIFETIME_DAYS` | Login session length, default 7 |
| `TEST_DATABASE_URL` | Optional; PostgreSQL server used by DB-backed tests |
| `APP_BASE_URL` | Public base URL for emailed links (set in production; otherwise the request's host is used) |
| `SYSTEM_MAIL_BACKEND` | `disabled` (default), `console` (local dev) or `gmail` (sends through the system sender connected at `/admin/system-sender`) |
| `SITE_NAME` | Name shown on the public pages (default `NatraVerify`). Use the same name as the app name on the Google consent screen |
| `SUPPORT_EMAIL` | Contact address on the privacy policy and terms. Empty hides it and logs a production warning |
| `ADMIN_EMAILS` | Comma- or space-separated emails of the administrators who may connect the platform's own Gmail sender at `/admin/system-sender`. Empty (default) means nobody. **Register the admin account(s) before the service is public**: registration does not verify email addresses yet, so whoever registers a listed address first becomes its admin |
| `APP_ENV` | `production` (set by `render.yaml`) turns on the fail-fast checks described under Deploy to Render; default `development` |
| `TOKEN_ENCRYPTION_KEY` | Fernet key for encrypting OAuth refresh tokens; required outside tests (the app refuses to start without a valid one). Several keys separated by commas allow rotation: the first encrypts, all decrypt |
