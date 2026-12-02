"""Public pages (Task 6.3.2): open without signing in, and carry what Google's review looks for."""
import pytest

PAGES = ["/", "/privacy", "/terms", "/gmail-access"]


@pytest.mark.parametrize("path", PAGES)
def test_public_pages_open_without_signing_in(make_app, path):
    resp = make_app().test_client().get(path)
    assert resp.status_code == 200 and b"<h1" in resp.data


@pytest.mark.parametrize("path", PAGES + ["/login", "/register"])
def test_footer_links_to_the_three_policy_pages(make_app, path):
    html = make_app().test_client().get(path).get_data(as_text=True)
    for target in ("/privacy", "/terms", "/gmail-access"):
        assert f'href="{target}"' in html, (path, target)


def test_gmail_page_names_the_scope_and_the_limited_use_statement(make_app):
    html = make_app().test_client().get("/gmail-access").get_data(as_text=True)
    assert "gmail.send" in html
    assert "Google API Services User Data Policy" in html and "Limited Use" in html
    assert "myaccount.google.com/permissions" in html


def test_pages_use_the_configured_name_and_contact(make_app):
    app = make_app(SITE_NAME="NatraVerify", SUPPORT_EMAIL="help@natraverify.pro.et")
    client = app.test_client()
    for path in PAGES:
        html = client.get(path).get_data(as_text=True)
        assert "NatraVerify" in html and "mailto:help@natraverify.pro.et" in html, path


def test_no_contact_link_when_support_email_is_unset(make_app):
    html = make_app(SUPPORT_EMAIL="").test_client().get("/privacy").get_data(as_text=True)
    assert "mailto:" not in html


def test_pages_state_no_secret_values(make_app):
    client = make_app(SECRET_KEY="s3cret-value-for-test").test_client()
    for path in PAGES:
        assert "s3cret-value-for-test" not in client.get(path).get_data(as_text=True)
