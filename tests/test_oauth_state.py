"""OAuth state helpers (Task 3.1.3): random, 10-minute expiry, single use, bound to
user, project and slot. Runs on a real, migrated PostgreSQL database."""
import logging
import threading
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa
from flask_migrate import upgrade

from app.extensions import db
from app.models import OAuthState, Project, User
from app.oauth_state import (
    DEFAULT_LIFETIME_MINUTES,
    MAX_STATE_LENGTH,
    REASON_EXPIRED,
    REASON_INVALID,
    REASON_USED,
    REASON_WRONG_USER,
    ConsumedState,
    InvalidOAuthState,
    consume_state,
    create_state,
    hash_state,
)

T0 = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def app(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def make_user(email="a@example.com"):
    u = User(email=email, password_hash="x")
    db.session.add(u)
    db.session.commit()
    return u


def make_project(user, name="p"):
    p = Project(user_id=user.id, name=name)
    db.session.add(p)
    db.session.commit()
    return p


def refusal(value, user_id, **kw):
    with pytest.raises(InvalidOAuthState) as info:
        consume_state(value, user_id, **kw)
    return info.value.reason


# ---- create -------------------------------------------------------------------


def test_create_returns_a_long_random_url_safe_value(app):
    with app.app_context():
        u = make_user()
        p = make_project(u)
        values = {create_state(u.id, p.id, "primary") for _ in range(200)}
        assert len(values) == 200
        for v in values:
            assert len(v) == 43 and set(v) <= set(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            )


def test_create_uses_secrets_and_not_random(app, monkeypatch):
    import app.oauth_state as mod

    assert not hasattr(mod, "random")
    calls = []
    real = mod.secrets.token_urlsafe
    monkeypatch.setattr(mod.secrets, "token_urlsafe", lambda n: calls.append(n) or real(n))
    with app.app_context():
        u = make_user()
        create_state(u.id, make_project(u).id, "backup")
    assert calls == [32]


def test_create_stores_only_the_hash_and_the_binding(app):
    with app.app_context():
        u = make_user()
        p = make_project(u)
        value = create_state(u.id, p.id, "backup", now=T0)
        row = db.session.query(OAuthState).one()
        assert row.state_hash == hash_state(value) and row.state_hash != value
        assert (row.user_id, row.project_id, row.slot, row.is_system) == (u.id, p.id, "backup", False)
        assert row.used_at is None
        # the plaintext is nowhere in the table
        dump = " ".join(str(c) for r in db.session.execute(sa.text("SELECT * FROM oauth_states")) for c in r)
        assert value not in dump


def test_expiry_is_ten_minutes_by_default(app):
    assert DEFAULT_LIFETIME_MINUTES == 10
    with app.app_context():
        assert app.config["OAUTH_STATE_LIFETIME_MINUTES"] == 10
        u = make_user()
        create_state(u.id, make_project(u).id, "primary", now=T0)
        assert db.session.query(OAuthState).one().expires_at == T0 + timedelta(minutes=10)


def test_expiry_follows_the_setting(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, OAUTH_STATE_LIFETIME_MINUTES=3)
    with app.app_context():
        upgrade()
        u = make_user()
        create_state(u.id, make_project(u).id, "primary", now=T0)
        assert db.session.query(OAuthState).one().expires_at == T0 + timedelta(minutes=3)
        db.session.remove()
        db.engine.dispose()


def test_default_clock_is_utc_now(app):
    with app.app_context():
        u = make_user()
        before = datetime.now(timezone.utc)
        create_state(u.id, make_project(u).id, "primary")
        exp = db.session.query(OAuthState).one().expires_at
        assert before + timedelta(minutes=10) <= exp <= datetime.now(timezone.utc) + timedelta(minutes=10)


def test_system_state_has_no_project_or_slot(app):
    with app.app_context():
        u = make_user()
        value = create_state(u.id, system=True)
        row = db.session.query(OAuthState).one()
        assert (row.project_id, row.slot, row.is_system) == (None, None, True)
        assert consume_state(value, u.id) == ConsumedState(u.id, None, None, True)


@pytest.mark.parametrize("args, kwargs", [
    ((0, 1, "primary"), {}),
    ((-1, 1, "primary"), {}),
    ((True, 1, "primary"), {}),
    (("1", 1, "primary"), {}),
    ((None, 1, "primary"), {}),
    ((2**31, 1, "primary"), {}),
    ((1, None, "primary"), {}),
    ((1, 0, "primary"), {}),
    ((1, "1", "primary"), {}),
    ((1, 1, None), {}),
    ((1, 1, "third"), {}),
    ((1, 1, "PRIMARY"), {}),
    ((1, 1, "primary"), {"system": True}),
    ((1, None, "primary"), {"system": True}),
    ((1, 1, None), {"system": True}),
])
def test_invalid_targets_raise_and_store_nothing(app, args, kwargs):
    with app.app_context():
        u = make_user()
        make_project(u)
        with pytest.raises(ValueError):
            create_state(*args, **kwargs)
        assert db.session.query(OAuthState).count() == 0


def test_unknown_project_is_refused_by_the_database(app):
    with app.app_context():
        u = make_user()
        with pytest.raises(sa.exc.IntegrityError):
            create_state(u.id, 999, "primary")
        db.session.rollback()


# ---- consume ------------------------------------------------------------------


def test_consume_returns_the_binding_and_marks_the_state_used(app):
    with app.app_context():
        u = make_user()
        p = make_project(u)
        value = create_state(u.id, p.id, "backup", now=T0)
        result = consume_state(value, u.id, now=T0 + timedelta(minutes=1))
        assert result == ConsumedState(u.id, p.id, "backup", False)
        row = db.session.query(OAuthState).one()
        assert row.used_at == T0 + timedelta(minutes=1)


def test_a_state_works_only_once(app):
    with app.app_context():
        u = make_user()
        value = create_state(u.id, make_project(u).id, "primary", now=T0)
        consume_state(value, u.id, now=T0)
        assert refusal(value, u.id, now=T0) == REASON_USED
        assert refusal(value, u.id, now=T0 + timedelta(seconds=1)) == REASON_USED
        assert db.session.query(OAuthState).one().used_at == T0  # first use time kept


def test_expiry_boundary(app):
    with app.app_context():
        u = make_user()
        p = make_project(u)
        v1 = create_state(u.id, p.id, "primary", now=T0)
        v2 = create_state(u.id, p.id, "backup", now=T0)
        consume_state(v1, u.id, now=T0 + timedelta(minutes=10) - timedelta(microseconds=1))
        assert refusal(v2, u.id, now=T0 + timedelta(minutes=10)) == REASON_EXPIRED
        assert refusal(v2, u.id, now=T0 + timedelta(days=1)) == REASON_EXPIRED
        # an expired state is not marked used
        assert db.session.query(OAuthState).filter_by(state_hash=hash_state(v2)).one().used_at is None


def test_another_users_state_is_refused_and_not_burned(app):
    with app.app_context():
        alice, bob = make_user("a@example.com"), make_user("b@example.com")
        value = create_state(alice.id, make_project(alice).id, "primary", now=T0)
        assert refusal(value, bob.id, now=T0) == REASON_WRONG_USER
        assert db.session.query(OAuthState).one().used_at is None
        # the rightful owner can still finish the flow
        assert consume_state(value, alice.id, now=T0).user_id == alice.id


def test_a_state_cannot_be_used_for_another_slot_or_project(app):
    # The binding comes from the row, never from the callback request.
    with app.app_context():
        u = make_user()
        p1, p2 = make_project(u, "one"), make_project(u, "two")
        v = create_state(u.id, p1.id, "primary", now=T0)
        result = consume_state(v, u.id, now=T0)
        assert (result.project_id, result.slot) == (p1.id, "primary") and result.project_id != p2.id


@pytest.mark.parametrize("make_bad", [
    lambda v: v[:-1],
    lambda v: v + "A",
    lambda v: v[:5] + ("B" if v[5] != "B" else "C") + v[6:],
    lambda v: v.swapcase(),
    lambda v: v[::-1],
    lambda v: " " + v,
    lambda v: v + "\n",
    lambda v: hash_state(v),  # the stored digest is not a valid state
    lambda v: "",
    lambda v: "x" * 43,
    lambda v: "\ud800" + v,  # lone surrogate cannot be encoded
    lambda v: v + "\x00",
])
def test_tampered_or_unknown_values_are_refused(app, make_bad):
    with app.app_context():
        u = make_user()
        value = create_state(u.id, make_project(u).id, "primary", now=T0)
        assert refusal(make_bad(value), u.id, now=T0) == REASON_INVALID
        assert db.session.query(OAuthState).one().used_at is None
        assert consume_state(value, u.id, now=T0)  # the real one still works


@pytest.mark.parametrize("bad", [None, 0, 123, b"abc", ["a"], {"a": 1}])
def test_non_string_values_are_refused(app, bad):
    with app.app_context():
        u = make_user()
        assert refusal(bad, u.id) == REASON_INVALID


def test_oversized_values_never_reach_the_database(app):
    with app.app_context():
        u = make_user()
        statements = []

        def count(conn, cursor, statement, *a):
            statements.append(statement)

        sa.event.listen(db.engine, "before_cursor_execute", count)
        try:
            assert refusal("A" * (MAX_STATE_LENGTH + 1), u.id) == REASON_INVALID
            assert refusal("", u.id) == REASON_INVALID
            assert refusal(None, u.id) == REASON_INVALID
        finally:
            sa.event.remove(db.engine, "before_cursor_execute", count)
        assert statements == []


def test_state_of_a_deleted_project_or_user_is_refused(app):
    with app.app_context():
        u = make_user()
        p = make_project(u)
        v1 = create_state(u.id, p.id, "primary", now=T0)
        db.session.delete(p)
        db.session.commit()
        assert refusal(v1, u.id, now=T0) == REASON_INVALID
        v2 = create_state(u.id, system=True, now=T0)
        db.session.delete(db.session.get(User, u.id))
        db.session.commit()
        assert refusal(v2, u.id, now=T0) == REASON_INVALID


def test_the_exception_never_carries_the_value(app):
    with app.app_context():
        u = make_user()
        value = "secret-looking-value-" + "x" * 20
        with pytest.raises(InvalidOAuthState) as info:
            consume_state(value, u.id)
        assert value not in str(info.value) and value not in repr(info.value)
        assert str(info.value) == "Invalid OAuth state"


def test_nothing_is_logged(app, caplog):
    caplog.set_level(logging.DEBUG)
    with app.app_context():
        u = make_user()
        value = create_state(u.id, make_project(u).id, "primary")
        refusal(value + "x", u.id)
        consume_state(value, u.id)
        refusal(value, u.id)
    assert value not in caplog.text and hash_state(value) not in caplog.text


def test_consumed_state_repr_has_no_secret(app):
    with app.app_context():
        u = make_user()
        value = create_state(u.id, make_project(u).id, "primary")
        result = consume_state(value, u.id)
        assert value not in repr(result) and hash_state(value) not in repr(result)
        with pytest.raises(Exception):
            result.slot = "backup"  # frozen


def test_refusals_leave_no_row_locked(app):
    # After a refusal the session must be usable and the row free for another session.
    with app.app_context():
        u = make_user()
        value = create_state(u.id, make_project(u).id, "primary", now=T0)
        refusal(value, u.id, now=T0 + timedelta(hours=1))
        engine = sa.create_engine(app.config["DATABASE_URL"])
        with engine.begin() as other:
            other.execute(sa.text("SET LOCAL lock_timeout = '500ms'"))
            other.execute(sa.text("SELECT * FROM oauth_states FOR UPDATE")).all()
        engine.dispose()


def test_simultaneous_callbacks_consume_the_state_once(app):
    with app.app_context():
        u = make_user()
        value = create_state(u.id, make_project(u).id, "primary")
        user_id = u.id
    n = 8
    barrier = threading.Barrier(n)
    outcomes = []

    def worker():
        with app.app_context():
            barrier.wait()
            try:
                consume_state(value, user_id)
                outcomes.append("ok")
            except InvalidOAuthState as exc:
                outcomes.append(exc.reason)
            finally:
                db.session.remove()

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert sorted(outcomes) == ["ok"] + [REASON_USED] * (n - 1)
