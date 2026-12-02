"""Shared pieces for the OTP send tests (Tasks 4.1.5 and 4.1.6): a Google mock, an app with Google
and token encryption configured, and a project with a connected primary sender."""
import base64
from email import message_from_bytes

from api_helpers import make_key, make_project
from flask_migrate import upgrade
from oauth_helpers import ACCESS, GOOD, REFRESH, ADDRESS, FakeResponse

from app.extensions import db
from app.gmail import SEND_ENDPOINT
from app.google_oauth import TOKEN_ENDPOINT
from app.models import EmailSender

TOKEN_OK = {"access_token": ACCESS, "expires_in": 3599, "token_type": "Bearer",
            "scope": "openid https://www.googleapis.com/auth/gmail.send email"}


class Google:
    """Replaces ``requests.post``: answers the token endpoint and the Gmail send endpoint.

    Set ``token`` / ``send`` to a ``FakeResponse`` or to an exception to raise. ``on_token`` and
    ``on_send`` run while that call is "in flight" (before the answer), so a test can look at the
    database at exactly that moment.
    """

    def __init__(self):
        self.token = FakeResponse(200, TOKEN_OK)
        self.send = FakeResponse(200, {"id": "m1"})
        self.calls = []
        self.on_token = None
        self.on_send = None

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if url == TOKEN_ENDPOINT and self.on_token:
            self.on_token()
        if url == SEND_ENDPOINT and self.on_send:
            self.on_send()
        result = self.send if url == SEND_ENDPOINT else self.token
        if isinstance(result, Exception):
            raise result
        return result

    def sent(self):
        return [kw for url, kw in self.calls if url == SEND_ENDPOINT]

    def tokens(self):
        return [kw for url, kw in self.calls if url == TOKEN_ENDPOINT]


def make_otp_app(make_app, clean_db_url, **extra):
    """An app on a fresh, migrated database with Google and token encryption configured."""
    app = make_app(DATABASE_URL=clean_db_url, **{**GOOD, **extra})
    with app.app_context():
        upgrade()
    return app


def connect_sender(app, project_id, slot="primary", refresh=REFRESH, address=ADDRESS, status="connected"):
    with app.app_context():
        sender = EmailSender(project_id=project_id, slot=slot, gmail_address=address, status=status)
        sender.set_refresh_token(refresh)
        db.session.add(sender)
        db.session.commit()


def setup_project(app, email="owner@example.com", sender=True, **settings):
    """A project with an API key and (by default) a connected primary sender. Returns (id, key)."""
    with app.app_context():
        project = make_project(email=email)
        for name, value in settings.items():
            setattr(project, name, value)
        db.session.commit()
        gen, _ = make_key(project)
        project_id, key = project.id, gen.plaintext
    if sender:
        connect_sender(app, project_id)
    return project_id, key


def message_of(call):
    """The email a recorded Gmail send call carried, parsed."""
    return message_from_bytes(base64.urlsafe_b64decode(call["json"]["raw"] + "=="))


def body_text_of(call):
    """The plain-text body, with the CRLF line endings the SMTP policy writes turned back into LF."""
    return message_of(call).get_payload(decode=True).decode().replace("\r\n", "\n")
