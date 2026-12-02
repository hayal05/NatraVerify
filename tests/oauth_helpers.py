"""Shared pieces for the end-to-end OAuth flow tests (Task 3.1.9)."""
import json
from urllib.parse import parse_qs, urlsplit

from cryptography.fernet import Fernet
from google_helpers import GOOD_SCOPE, make_id_token

from app.extensions import db
from app.google_config import CALLBACK_PATH
from app.models import OAuthState, Project, User

PASSWORD = "correct horse battery"
GOOD = {
    "TOKEN_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "GOOGLE_CLIENT_ID": "1234-abc.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "GOCSPX-super-secret-value",
    "GOOGLE_REDIRECT_URI": "https://evaas.onrender.com" + CALLBACK_PATH,
}
CODE = "4/0AX4XfWh-authorization-code-value"
REFRESH = "1//0g-refresh-token-value"
ACCESS = "ya29.access-token-value"
ADDRESS = "sender@gmail.com"
ID_TOKEN = make_id_token()
TOKEN_BODY = {
    "access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3599, "token_type": "Bearer",
    "scope": GOOD_SCOPE, "id_token": ID_TOKEN,
}
SECRETS = (CODE, REFRESH, ACCESS, ID_TOKEN, GOOD["GOOGLE_CLIENT_SECRET"], ADDRESS)


class FakeResponse:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self.content = json.dumps(body).encode()

    def json(self):
        return json.loads(self.content)


class GooglePost:
    """Replaces ``requests.post``: records calls, answers with ``result`` (or raises it)."""

    def __init__(self):
        self.result = FakeResponse(200, TOKEN_BODY)
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def signed_in(app, email="alice@example.com"):
    client = app.test_client()
    resp = client.post("/register", data={"email": email, "password": PASSWORD, "confirm_password": PASSWORD})
    assert resp.status_code == 302
    client.get("/dashboard")  # clears the one-time "Account created" flash
    return client


def add_project(app, email="alice@example.com", name="P"):
    with app.app_context():
        user = db.session.query(User).filter_by(email=email).one()
        project = Project(user_id=user.id, name=name)
        db.session.add(project)
        db.session.commit()
        return project.id


def connect(client, pid, slot="primary"):
    """Run the real Connect route; return (the Google URL's query as a dict, the response)."""
    resp = client.post(f"/projects/{pid}/senders/{slot}/connect")
    assert resp.status_code == 302
    return {k: v[0] for k, v in parse_qs(urlsplit(resp.headers["Location"]).query).items()}, resp


def start(client, pid, slot="primary"):
    return connect(client, pid, slot)[0]["state"]


def callback(client, **params):
    return client.get(CALLBACK_PATH, query_string=params)


def page_after(client, resp):
    return client.get(resp.headers["Location"]).get_data(as_text=True)


def states(app):
    with app.app_context():
        return [(s.id, s.used_at is not None) for s in db.session.query(OAuthState).order_by(OAuthState.id)]


def senders_tab(pid):
    return f"/projects/{pid}?tab=senders"


def assert_private(resp):
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Pragma"] == "no-cache"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
