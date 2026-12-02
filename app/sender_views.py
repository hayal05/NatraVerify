"""What the Senders pages show about each sender slot (Task 3.3.1).

Only display fields are copied out of ``EmailSender``: the encrypted token is never read
into a page. ``last_error`` is shown as stored; code that writes it (3.3.4, Task 5.1)
must store a short safe code or message, never a raw Google response.
"""
from datetime import timezone

from sqlalchemy import select

from .extensions import db
from .models import (
    SENDER_STATUS_CONNECTED,
    SENDER_STATUS_ERROR,
    SENDER_STATUS_NEEDS_RECONNECT,
    EmailSender,
)

STATUS_LABELS = {
    SENDER_STATUS_CONNECTED: "Connected",
    SENDER_STATUS_NEEDS_RECONNECT: "Needs reconnect",
    SENDER_STATUS_ERROR: "Error",
}


def utc_text(moment):
    """A timestamp as ``YYYY-MM-DD HH:MM`` in UTC, or None."""
    if moment is None:
        return None
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M")


def _card(slot, label, hint, sender):
    card = {"slot": slot, "label": label, "hint": hint, "connected": sender is not None}
    if sender is None:
        card.update(status="not_connected", status_label="Not connected", address=None,
                    last_tested=None, last_error=None, needs_reconnect=False)
    else:
        card.update(
            # Task 3.3.7: the saved connection cannot send any more; reconnecting the same
            # slot (the normal Connect flow) is the fix, so the pages make it the main action.
            needs_reconnect=sender.status == SENDER_STATUS_NEEDS_RECONNECT,
            status=sender.status,
            status_label=STATUS_LABELS.get(sender.status, sender.status),
            address=sender.gmail_address,
            last_tested=utc_text(sender.last_tested_at),
            last_error=sender.last_error,
        )
    return card


def sender_cards(project_ids, slots):
    """``{project_id: [card, ...]}`` with one card per slot, in slot order, for each project.

    One query for all the projects. ``slots`` is ``(slot, label, hint)`` tuples.
    """
    by_key = {}
    if project_ids:
        for sender in db.session.scalars(select(EmailSender).where(EmailSender.project_id.in_(project_ids))):
            by_key[(sender.project_id, sender.slot)] = sender
    return {
        pid: [_card(slot, label, hint, by_key.get((pid, slot))) for slot, label, hint in slots]
        for pid in project_ids
    }


def system_card(sender):
    """The card for the platform's own sender (Task 3.3.8): ``sender`` is a ``SystemSender`` or None."""
    return _card("system", "Platform sender", "Used for emails EVaaS itself sends, such as password resets.", sender)
