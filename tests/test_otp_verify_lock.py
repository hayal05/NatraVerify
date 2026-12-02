"""Task 4.2.3: the verification row is locked (``SELECT ... FOR UPDATE``) for the whole check.

The lock is proved from a second database connection with ``FOR UPDATE NOWAIT``: it fails
while the request holds the row and succeeds once the request's transaction has ended.
Nothing here changes a row; the check-and-update itself is 4.2.4 to 4.2.7, and the real
parallel-call tests on correct and wrong codes are 4.2.10.
"""
import inspect
import threading
import time

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import OperationalError

from api_helpers import bearer, code_of
from otp_helpers import make_otp_app, setup_project
from test_otp_verify_lookup import add_verification, snapshot  # noqa: F401  (shared row helper)
from app import api, verifications
from app.extensions import db
from app.models import Verification, new_verification_id

URL = "/api/v1/otp/verify"
NOWAIT = sa.text("SELECT id FROM verifications WHERE id = :i FOR UPDATE NOWAIT")


# ---- No database --------------------------------------------------------------------------


def test_the_locked_read_is_a_for_update_on_a_fresh_read():
    """Static guard on the loader's source (the behaviour is proved on PostgreSQL below)."""
    src = inspect.getsource(verifications.get_project_otp_verification)
    assert "with_for_update()" in src and "populate_existing=True" in src and "SET LOCAL lock_timeout" in src
    assert "def get_project_otp_verification(project_id, verification_id, *, lock=False)" in src


def test_the_route_asks_for_the_lock_and_always_ends_the_transaction():
    src = inspect.getsource(api.otp_verify)
    assert "lock=True" in src
    assert src.rindex("finally:") < src.rindex("db.session.rollback()")


def test_the_lock_timeout_is_a_short_whole_number_of_milliseconds():
    assert isinstance(verifications.LOCK_TIMEOUT_MS, int) and 0 < verifications.LOCK_TIMEOUT_MS <= 10_000


# ---- Real database ------------------------------------------------------------------------


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def row_is_locked(vid):
    """True if another connection cannot lock the row right now."""
    with db.engine.connect() as other:
        try:
            other.execute(NOWAIT, {"i": vid})
            return False
        except OperationalError:
            return True
        finally:
            other.rollback()


def test_a_locked_read_holds_the_row_until_the_transaction_ends(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    with api_app.app_context():
        assert not row_is_locked(vid)
        found = verifications.get_project_otp_verification(pid, vid, lock=True)
        assert found is not None and found.id == vid
        assert row_is_locked(vid)
        db.session.rollback()
        assert not row_is_locked(vid)
        found = verifications.get_project_otp_verification(pid, vid, lock=True)
        assert row_is_locked(vid)
        db.session.commit()
        assert not row_is_locked(vid)


def test_a_plain_read_takes_no_lock(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    with api_app.app_context():
        assert verifications.get_project_otp_verification(pid, vid) is not None
        assert not row_is_locked(vid)
        db.session.rollback()


def test_only_the_one_row_is_locked(api_app):
    pid, _ = setup_project(api_app, sender=False)
    mine, other_row = add_verification(api_app, pid), add_verification(api_app, pid)
    with api_app.app_context():
        verifications.get_project_otp_verification(pid, mine, lock=True)
        assert row_is_locked(mine) and not row_is_locked(other_row)
        db.session.rollback()


def test_a_row_of_another_project_or_a_missing_id_is_not_locked(api_app):
    pid_a, _ = setup_project(api_app, email="a@example.com", sender=False)
    pid_b, _ = setup_project(api_app, email="b@example.com", sender=False)
    theirs = add_verification(api_app, pid_b)
    with api_app.app_context():
        assert verifications.get_project_otp_verification(pid_a, theirs, lock=True) is None
        assert not row_is_locked(theirs)
        assert verifications.get_project_otp_verification(pid_a, new_verification_id(), lock=True) is None
        db.session.rollback()


def test_the_locked_read_sees_the_database_not_the_session_memory(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    with api_app.app_context():
        cached = db.session.get(Verification, vid)
        assert cached.attempts == 0
        with db.engine.begin() as other:
            other.execute(sa.text("UPDATE verifications SET attempts = 3 WHERE id = :i"), {"i": vid})
        fresh = verifications.get_project_otp_verification(pid, vid, lock=True)
        assert fresh is cached and fresh.attempts == 3  # same object, refreshed
        db.session.rollback()


def test_the_lock_timeout_applies_to_the_transaction_only(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    with api_app.app_context():
        verifications.get_project_otp_verification(pid, vid, lock=True)
        assert db.session.scalar(sa.text("SHOW lock_timeout")) == f"{verifications.LOCK_TIMEOUT_MS // 1000}s"
        db.session.rollback()
        assert db.session.scalar(sa.text("SHOW lock_timeout")) == "0"
        db.session.rollback()


def test_the_route_holds_the_lock_while_it_works_and_releases_it_after(api_app, monkeypatch):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    seen = []
    real = verifications.get_project_otp_verification

    def spy(*args, **kwargs):
        row = real(*args, **kwargs)
        seen.append((kwargs.get("lock"), row_is_locked(vid)))  # probed from another connection, mid-request
        return row

    monkeypatch.setattr(api, "get_project_otp_verification", spy)
    resp = api_app.test_client().post(URL, json={"verification_id": vid, "code": "123456"}, headers=bearer(key))
    assert resp.status_code == 200
    assert seen == [(True, True)]
    with api_app.app_context():
        assert not row_is_locked(vid)  # released when the request ended


@pytest.mark.parametrize("outcome", ["found", "missing", "foreign"])
def test_every_answer_releases_the_lock(api_app, outcome):
    pid, key = setup_project(api_app, sender=False)
    pid_b, _ = setup_project(api_app, email="b@example.com", sender=False)
    vid = {"found": lambda: add_verification(api_app, pid), "missing": new_verification_id,
           "foreign": lambda: add_verification(api_app, pid_b)}[outcome]()
    api_app.test_client().post(URL, json={"verification_id": vid, "code": "123456"}, headers=bearer(key))
    with api_app.app_context():
        for (row,) in db.session.execute(sa.text("SELECT id FROM verifications")).all():
            assert not row_is_locked(row)
        assert db.session.scalar(sa.text(
            "SELECT count(*) FROM pg_stat_activity WHERE state = 'idle in transaction' "
            "AND datname = current_database()")) == 0


def test_a_request_that_cannot_get_the_lock_fails_fast_and_changes_nothing(api_app, monkeypatch):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    monkeypatch.setattr(verifications, "LOCK_TIMEOUT_MS", 200)
    before = snapshot(api_app)
    with api_app.app_context():
        holder = db.engine.connect()
        holder.execute(sa.text("SELECT id FROM verifications WHERE id = :i FOR UPDATE"), {"i": vid})
        try:
            started = time.monotonic()
            resp = api_app.test_client().post(URL, json={"verification_id": vid, "code": "123456"}, headers=bearer(key))
            waited = time.monotonic() - started
        finally:
            holder.rollback()
            holder.close()
    assert resp.status_code == 500 and code_of(resp) == "internal_error"
    assert 0.15 <= waited < 3
    assert snapshot(api_app) == before
    # and once the holder is gone the same request works
    resp = api_app.test_client().post(URL, json={"verification_id": vid, "code": "123456"}, headers=bearer(key))
    assert resp.status_code == 200


def test_a_request_waits_for_the_holder_and_then_proceeds(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    holder = None
    with api_app.app_context():
        holder = db.engine.connect()
        holder.execute(sa.text("SELECT id FROM verifications WHERE id = :i FOR UPDATE"), {"i": vid})
    results = []

    def call():
        results.append(api_app.test_client().post(URL, json={"verification_id": vid, "code": "123456"},
                                                  headers=bearer(key)).status_code)

    t = threading.Thread(target=call)
    t.start()
    time.sleep(0.5)
    assert t.is_alive() and results == []  # blocked on the lock, not answered, not failed
    holder.rollback()
    holder.close()
    t.join(10)
    assert results == [200]


def test_parallel_requests_for_one_row_are_serialised_without_errors(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    results, barrier = [], threading.Barrier(8)

    def call():
        barrier.wait()
        results.append(api_app.test_client().post(URL, json={"verification_id": vid, "code": "123456"},
                                                  headers=bearer(key)).status_code)

    threads = [threading.Thread(target=call) for _ in range(8)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert sorted(results) == [200] + [409] * 7  # one success; no deadlock, no timeout, no 500
