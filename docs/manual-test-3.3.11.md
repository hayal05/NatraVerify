# Manual test 3.3.11: real Google accounts

Needs you: two real Gmail accounts (call them **A** = primary, **B** = backup) and a third
mailbox for the platform sender (**P**, can be A or a separate account). Run against a local
server with the real Google OAuth credentials, or the Render deploy.

## Setup
1. Google Cloud: OAuth client of type Web; consent screen in Testing mode with A, B and P added as test users.
2. Authorized redirect URI = `GOOGLE_REDIRECT_URI` = `<base>/oauth/google/callback` (https, or http on localhost).
3. Env: `SECRET_KEY`, `DATABASE_URL`, `TOKEN_ENCRYPTION_KEY` (`python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"`), the three `GOOGLE_*`, `APP_BASE_URL=<base>`, `ADMIN_EMAILS=<your EVaaS login email>`, `SYSTEM_MAIL_BACKEND=gmail`, and `SESSION_COOKIE_SECURE=0` only for plain-http localhost.
4. `flask --app wsgi db upgrade`, start the app, register your EVaaS account (the one in `ADMIN_EMAILS`) and create a project.
5. Before starting: also run the full pytest suite on PostgreSQL and `flask --app wsgi db check`.

## Steps (tick each; note anything unexpected)
| # | Do | Expect |
|---|---|---|
| 1 | Project > Senders > **Connect Gmail** (primary), sign in as A, accept | Back on the tab, "Gmail account connected."; card shows A's address, status Connected |
| 2 | Same for **backup** with B | Card shows B |
| 3 | Connect primary again but untick the "send email" permission | Refused with the missing-permission message; existing sender unchanged |
| 4 | **Test connection** on both | "The connection works."; Last tested set |
| 5 | **Send test email** on both | Mail arrives in your EVaaS account inbox, From "EVaaS <A or B>", subject "EVaaS test email" |
| 6 | At myaccount.google.com > Security > Third-party access, remove EVaaS for A; then **Test connection** on primary | Error text, status Needs reconnect, "Reconnect Gmail" button |
| 7 | **Reconnect Gmail** for primary with A | Status Connected, error cleared, test works |
| 8 | **Disconnect** backup (B) and confirm | Success flash; slot "Not connected"; EVaaS gone from B's third-party access list (note if still listed) |
| 9 | Connect B to backup again | Works |
| 10 | Connect the **same** account A to both slots, disconnect one | Flash says access at Google was not removed; the other slot still passes Test connection (checks the shared-grant assumption) |
| 11 | Sign in as admin > **Platform sender** (`/admin/system-sender`) > connect P | "connected" flash; card shows P |
| 12 | Sign out, **Forgot password** for your EVaaS email | Same neutral message as always; a reset email from P arrives (check spam too) |
| 13 | Open the link, set a new password, log in | Works; reusing the link fails |
| 14 | Remove EVaaS from P's third-party access, request another reset | No email; page text unchanged; admin page shows needs-reconnect after the failed attempt; reconnect P and request again: email arrives |
| 15 | Search server logs for the refresh token, access token, client secret, reset token, any full reset link | Nothing found (the request line of `/oauth/google/callback` may show `code=` and `state=`: note it, it is a known open item for 6.2.4) |

## Report back
Pass/fail per row, plus: did removing EVaaS in step 6 and 14 produce `needs_reconnect` as expected,
and did step 10 behave as described. Failures become new tasks; then tick 3.3.11 in `task.md`.
