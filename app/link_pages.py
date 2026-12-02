"""Result pages for a clicked verification link (Task 4.4.5).

``GET /api/v1/links/verify/<token>`` (``app/api.py``, Task 4.4.4) is opened by a person in a
browser, so it can answer with a small HTML page instead of JSON. This module holds everything
about those pages that needs no database: which pages exist, their fixed texts, which client
gets a page, and how a page is built.

Four pages, as the task lists them, plus one for our own faults:

* ``verified``  (200): the address is confirmed;
* ``used``      (409): the link was already used (``already_verified``);
* ``expired``   (410): the link ran out;
* ``invalid``   (404 or 409): no such link, a link of a disabled project or deactivated account
  (``not_found``), and a link whose mail never left (``not_sent``). The two share ONE page, so
  the text never tells a stranger more than "this link does not work": the person's next step
  (ask the website for a new link) is the same for both. The HTTP status still follows the JSON
  answer, which is what a program sees;
* ``error``     (500): something failed on our side; the row is unchanged and the link can be
  tried again.

Rules every page follows (the route adds the headers; ``tests/test_link_pages.py`` checks them):
``Cache-Control: no-store`` and ``Referrer-Policy: no-referrer`` (the token is in the URL, so the
page must not be cached and a click on anything must not send it on); no token, verification id,
recipient, purpose or project name anywhere in the text; no form, script, image or outgoing link
(nothing to click, so nothing can carry the token away); no session read (the template does not
extend ``base.html``, which shows flash messages from the signed-in user's cookie).

Who gets a page: only a client that asks for HTML at least as strongly as JSON, which is what
every browser does for a link. Programs (``curl``, an HTTP library, anything sending ``Accept:
application/json`` or no ``Accept`` at all) keep the JSON of 4.4.4, so nothing built on it
changes. ``wants_html`` is the whole rule. (Decision of Task 4.4.7: a GET consumes the link, even
from a mail scanner; see ``docs/link-scanners.md``.)
"""
from dataclasses import dataclass

from flask import make_response, render_template
from markupsafe import escape

PRIVATE_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


@dataclass(frozen=True)
class LinkPage:
    key: str  # ``verified``, ``used``, ``expired``, ``invalid`` or ``error``
    tone: str  # CSS suffix: ``ok``, ``warn`` or ``err``
    title: str  # the browser tab
    heading: str
    message: str
    hint: str  # the next step, one short sentence


VERIFIED = LinkPage(
    "verified", "ok", "Email verified", "Email verified",
    "Thank you. Your email address has been verified.", "You can close this page.")
USED = LinkPage(
    "used", "warn", "Link already used", "This link has already been used",
    "This verification link has already been used.",
    "If this was you, you can close this page. Otherwise go back to the website and ask for a new link.")
EXPIRED = LinkPage(
    "expired", "warn", "Link expired", "This link has expired",
    "This verification link is no longer valid because its time ran out.",
    "Go back to the website that sent it and ask for a new one.")
INVALID = LinkPage(
    "invalid", "err", "Link not valid", "This link is not valid",
    "This verification link does not work.",
    "Check that you opened the whole link, or go back to the website and ask for a new one.")
ERROR = LinkPage(
    "error", "err", "Something went wrong", "We could not verify your email",
    "Something went wrong on our side while checking this link.",
    "Please try opening the link again in a moment.")

# The answer code of ``links_verify`` (the ``code`` of its JSON, or ``verified`` for success) to its
# page. ``method_not_allowed`` (HEAD) is deliberately absent: it has no body to give.
LINK_PAGES = {
    "verified": VERIFIED,
    "already_verified": USED,
    "expired": EXPIRED,
    "not_found": INVALID,
    "not_sent": INVALID,
    "internal_error": ERROR,
}


def wants_html(accept_mimetypes):
    """True when the client prefers a page over JSON (Werkzeug's parsed ``Accept`` header).

    Ties go to JSON: ``*/*`` (curl, most HTTP libraries) and a missing header are JSON. A browser
    sends ``text/html`` at quality 1 and ``*/*`` at 0.8, so it gets the page. ``text/html;q=0``
    is a refusal and ``Accept: application/json`` asks for JSON; both stay JSON.
    """
    return accept_mimetypes.best_match(["application/json", "text/html"], default="application/json") == "text/html"


def page_response(code, status):
    """The page for ``code`` (a key of ``LINK_PAGES``) with HTTP ``status`` and the private headers.

    Falls back to a plain page if the template itself cannot be rendered, so a template fault never
    turns a verified link into a 500 after the row was already written.
    """
    page = LINK_PAGES[code]
    try:
        body = render_template("links/result.html", page=page)
    except Exception:  # noqa: BLE001 - the page must never be the thing that fails
        body = (f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                f"<meta name=\"robots\" content=\"noindex\"><title>{escape(page.title)}</title></head>"
                f"<body><h1>{escape(page.heading)}</h1><p>{escape(page.message)}</p>"
                f"<p>{escape(page.hint)}</p></body></html>")
    response = make_response(body, status)
    response.headers.update(PRIVATE_HEADERS)
    return response
