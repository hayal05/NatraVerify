"""Senders tab: Connect is disabled, with a clear message, when Google is not set up (Task 3.1.1)."""
import re

from app.google_config import CALLBACK_PATH, SETTING_NAMES, USER_MESSAGE
from app.extensions import db
from app.models import Project, User

PASSWORD = "correct horse battery"
GOOD = {
    "GOOGLE_CLIENT_ID": "1234-abc.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "GOCSPX-super-secret-value",
    "GOOGLE_REDIRECT_URI": "https://evaas.onrender.com" + CALLBACK_PATH,
}
UNSET = {name: None for name in SETTING_NAMES}


def tab_html(app):
    client = app.test_client()
    client.post("/register", data={"email": "a@example.com", "password": PASSWORD, "confirm_password": PASSWORD})
    with app.app_context():
        user = db.session.query(User).one()
        project = Project(user_id=user.id, name="P")
        db.session.add(project)
        db.session.commit()
        pid = project.id
    resp = client.get(f"/projects/{pid}?tab=senders")
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def connect_buttons(html):
    return re.findall(r"<button[^>]*>\s*Connect Gmail\s*</button>", html)


def test_unconfigured_shows_the_message_and_disabled_buttons(make_app, clean_db_url):
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, **UNSET)
    with app.app_context():
        upgrade()
    html = tab_html(app)
    assert USER_MESSAGE in html
    buttons = connect_buttons(html)
    assert len(buttons) == 2 and all(" disabled" in b for b in buttons)
    assert 'id="sender-primary"' in html and 'id="sender-backup"' in html
    assert 'aria-describedby="sender-help"' in html and 'id="sender-help"' in html


def test_the_page_never_names_settings_or_values(make_app, clean_db_url):
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, GOOGLE_CLIENT_ID=None, GOOGLE_CLIENT_SECRET="hidden-secret-value",
                   GOOGLE_REDIRECT_URI="http://bad.example/x")
    with app.app_context():
        upgrade()
    html = tab_html(app)
    assert "GOOGLE_" not in html and "hidden-secret-value" not in html and "bad.example" not in html


def test_a_partly_configured_service_is_still_disabled(make_app, clean_db_url):
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, **{**GOOD, "GOOGLE_CLIENT_SECRET": ""})
    with app.app_context():
        upgrade()
    html = tab_html(app)
    assert USER_MESSAGE in html and all(" disabled" in b for b in connect_buttons(html))


def test_configured_hides_the_unavailable_message(make_app, clean_db_url):
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, **GOOD)
    with app.app_context():
        upgrade()
    html = tab_html(app)
    assert USER_MESSAGE not in html and "coming soon" not in html
    assert GOOD["GOOGLE_CLIENT_SECRET"] not in html and GOOD["GOOGLE_CLIENT_ID"] not in html


def test_unconfigured_has_no_connect_form_or_google_link(make_app, clean_db_url):
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, **UNSET)
    with app.app_context():
        upgrade()
    html = tab_html(app)
    assert "/connect" not in html and "accounts.google.com" not in html and "<form" not in html.split("sender-slots")[1]


def test_configured_shows_a_connect_form_per_slot_and_no_google_link(make_app, clean_db_url):
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, **GOOD)
    with app.app_context():
        upgrade()
    html = tab_html(app)
    forms = re.findall(r'<form method="post" action="(/projects/\d+/senders/(?:primary|backup)/connect)">', html)
    assert [f.rsplit("/", 2)[1] for f in forms] == ["primary", "backup"]
    assert html.count('name="csrf_token"') >= 2
    assert all(" disabled" not in b for b in connect_buttons(html)) and len(connect_buttons(html)) == 2
    assert "accounts.google.com" not in html  # the Google URL only exists after the POST
