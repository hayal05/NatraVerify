"""Run-time logging audit (Task 3.2.6): real PostgreSQL, Google mocked.

Runs successful and failing connections with every log level captured, then fetches every
page that could show a sender, and searches all of it for the token values, the stored
ciphertext and the encryption key. The static half is ``test_token_leak_static.py``.
"""
import logging

import pytest
import requests
import sqlalchemy as sa
from flask_migrate import upgrade
from oauth_helpers import (
    ACCESS, CODE, GOOD, ID_TOKEN, REFRESH, FakeResponse, GooglePost, TOKEN_BODY, add_project, callback,
    page_after, signed_in, start,
)

from app.extensions import db


# ---- dynamic: real flow, everything captured -----------------------------------------------


@pytest.fixture(autouse=True)
def google(monkeypatch):
    post = GooglePost()
    monkeypatch.setattr(requests, "post", post)
    return post


@pytest.fixture
def app(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, **GOOD)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def _all_project_pages(client, pid):
    pages = [client.get(u).get_data(as_text=True) for u in (
        "/dashboard", "/projects", f"/projects/{pid}", f"/projects/{pid}/delete",
        f"/projects/{pid}/api-key/regenerate", "/projects/999999",
    )]
    pages += [client.get(f"/projects/{pid}?tab={t}").get_data(as_text=True)
              for t in ("api-key", "senders", "settings", "usage", "bogus")]
    return pages


def test_nothing_secret_reaches_logs_stdout_or_any_page(app, google, caplog, capsys):
    logging.getLogger().setLevel(logging.DEBUG)
    caplog.set_level(logging.DEBUG)
    client = signed_in(app)
    pid = add_project(app)
    seen = []

    # A good connection, a reconnect, then every failure shape.
    resp = callback(client, state=start(client, pid), code=CODE)
    seen += [resp.headers["Location"], " ".join(resp.headers.getlist("Set-Cookie")), page_after(client, resp)]
    resp = callback(client, state=start(client, pid, "backup"), code=CODE)
    seen += [page_after(client, resp)]
    for result in (
        FakeResponse(200, {k: v for k, v in TOKEN_BODY.items() if k != "refresh_token"}),
        FakeResponse(200, {**TOKEN_BODY, "scope": "openid"}),
        FakeResponse(400, {"error": "invalid_grant", "error_description": f"bad {CODE} {REFRESH}"}),
        FakeResponse(500, {"access_token": ACCESS}),
        FakeResponse(200, {"access_token": ACCESS, "refresh_token": REFRESH, "id_token": "junk"}),
        requests.Timeout(f"timeout talking about {CODE}"),
    ):
        google.result = result
        resp = callback(client, state=start(client, pid), code=CODE)
        seen += [resp.headers["Location"], page_after(client, resp)]
    for params in ({"error": f"access_denied"}, {"error": f"weird-{REFRESH}"}, {"code": REFRESH}):
        resp = callback(client, state=start(client, pid), **params)
        seen += [page_after(client, resp)]

    seen += _all_project_pages(client, pid)
    with app.app_context():
        stored = [r[0] for r in db.session.execute(sa.text("SELECT encrypted_refresh_token FROM email_senders"))]
    assert len(stored) == 2

    captured = capsys.readouterr()
    haystack = "\n".join(seen + [caplog.text, captured.out, captured.err])
    secrets = {
        "authorization code": CODE, "refresh token": REFRESH, "access token": ACCESS, "id_token": ID_TOKEN,
        "client secret": GOOD["GOOGLE_CLIENT_SECRET"], "encryption key": GOOD["TOKEN_ENCRYPTION_KEY"],
    }
    secrets.update({f"stored ciphertext {i}": ct for i, ct in enumerate(stored)})
    leaked = [name for name, value in secrets.items() if value in haystack]
    assert not leaked, f"secrets found in logs or pages: {leaked}"
    assert len(caplog.records) > 0  # the capture really worked
