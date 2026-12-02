"""Task 4.2.10: parallel ``/otp/verify`` calls on real PostgreSQL.

Threads share one process but each request has its own database connection, which is what the
row lock (``SELECT ... FOR UPDATE``, 4.2.3) cares about. A barrier releases them together.
Checked: N correct calls give exactly one success; parallel wrong codes never take ``attempts``
past ``max_attempts``; a mix of right and wrong codes never produces a second success or a
success after the lock-out.
"""
import threading
from collections import Counter

import pytest
import sqlalchemy as sa

from api_helpers import bearer
from otp_helpers import make_otp_app, setup_project
from app.extensions import db
from test_otp_verify_lookup import add_verification

URL = "/api/v1/otp/verify"
N = 20


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="test-only")
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def warm_up(app, key):
    """One ordinary call first, so ``last_used_at`` is fresh and the burst below does not all try to
    write it at once. Without this, every request of a burst larger than the connection pool
    (5 + 10) holds one connection and waits for a second one inside ``touch_last_used``: a pool
    deadlock that ends in ``TimeoutError`` after 30 s (see status.md, Open items). That is a
    different problem from the one this file tests, so it is kept out of it."""
    assert app.test_client().get("/api/v1/project", headers=bearer(key)).status_code == 200


def run_parallel(app, key, vid, codes):
    """Send one request per code at the same moment. Returns [(status, error code or None, remaining)]."""
    warm_up(app, key)
    results, barrier = [None] * len(codes), threading.Barrier(len(codes))

    def call(i, code):
        client = app.test_client()
        barrier.wait()
        try:
            resp = client.post(URL, json={"verification_id": vid, "code": code}, headers=bearer(key))
            body = resp.get_json()
            err = body.get("error", {})
            results[i] = (resp.status_code, err.get("code"), err.get("attempts_remaining"))
        except BaseException as exc:  # shown in the failure message instead of a bare timeout
            results[i] = ("exception", type(exc).__name__, str(exc)[:200])

    threads = [threading.Thread(target=call, args=(i, c)) for i, c in enumerate(codes)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert all(r is not None for r in results), "a request did not finish (deadlock or timeout)"
    return results


def row(app, vid):
    with app.app_context():
        return db.session.execute(sa.text(
            "SELECT status, attempts, max_attempts, verified_at, code_hash FROM verifications WHERE id = :i"),
            {"i": vid}).one()


def test_n_parallel_correct_calls_give_exactly_one_success(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid, status="sent")
    results = run_parallel(api_app, key, vid, ["123456"] * N)
    assert Counter(r[0] for r in results) == {200: 1, 409: N - 1}
    assert {r[1] for r in results if r[0] == 409} == {"already_verified"}
    r = row(api_app, vid)
    assert r.status == "verified" and r.verified_at is not None and r.code_hash is None and r.attempts == 0


def test_parallel_wrong_codes_never_exceed_max_attempts(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid, status="sent", max_attempts=5)
    results = run_parallel(api_app, key, vid, ["000000"] * N)
    misses = [r for r in results if r[1] == "invalid_code"]
    refused = [r for r in results if r[1] == "too_many_attempts"]
    assert len(misses) == 5 and len(refused) == N - 5, Counter(r[1] for r in results)
    assert sorted(r[2] for r in misses) == [0, 1, 2, 3, 4]  # each remaining count handed out once
    assert {r[0] for r in misses} == {400} and {r[0] for r in refused} == {429}
    r = row(api_app, vid)
    assert r.attempts == 5 and r.status == "locked"


def test_parallel_wrong_codes_with_different_limits(api_app):
    for limit in (1, 2, 3):
        pid, key = setup_project(api_app, email=f"l{limit}@example.com", sender=False)
        vid = add_verification(api_app, pid, status="sent", max_attempts=limit)
        results = run_parallel(api_app, key, vid, ["000000"] * 8)
        assert sum(1 for r in results if r[1] == "invalid_code") == limit
        r = row(api_app, vid)
        assert r.attempts == limit and r.status == "locked"


def test_a_mix_of_right_and_wrong_codes_is_consistent(api_app):
    """Whatever the order, at most one success; a success is never after the lock-out."""
    for round_ in range(5):
        pid, key = setup_project(api_app, email=f"m{round_}@example.com", sender=False)
        vid = add_verification(api_app, pid, status="sent", max_attempts=3)
        codes = ["123456", "000000"] * 6
        results = run_parallel(api_app, key, vid, codes)
        successes = [r for r in results if r[0] == 200]
        assert len(successes) <= 1
        r = row(api_app, vid)
        assert r.attempts <= r.max_attempts
        if successes:
            assert r.status == "verified" and r.attempts <= 2  # locked would need 3 misses before it
        else:
            assert r.status == "locked" and r.attempts == 3  # the right code was always behind 3 misses
        # every answer is one of the documented ones
        assert {r[1] for r in results} <= {None, "invalid_code", "already_verified", "too_many_attempts"}


def test_parallel_calls_on_different_rows_do_not_block_each_other(api_app):
    pid, key = setup_project(api_app, sender=False)
    ids = [add_verification(api_app, pid, status="sent") for _ in range(10)]
    warm_up(api_app, key)
    results, barrier = [], threading.Barrier(len(ids))

    def call(vid):
        client = api_app.test_client()
        barrier.wait()
        results.append(client.post(URL, json={"verification_id": vid, "code": "123456"},
                                   headers=bearer(key)).status_code)

    threads = [threading.Thread(target=call, args=(v,)) for v in ids]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert results == [200] * len(ids) or sorted(results) == [200] * len(ids)


def test_no_connection_or_lock_is_left_behind(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid, status="sent", max_attempts=5)
    run_parallel(api_app, key, vid, ["123456", "000000"] * 5)
    with api_app.app_context():
        with db.engine.connect() as other:
            assert other.execute(sa.text(
                "SELECT id FROM verifications WHERE id = :i FOR UPDATE NOWAIT"), {"i": vid}).scalar() == vid
            idle = other.execute(sa.text(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                "AND state = 'idle in transaction' AND pid <> pg_backend_pid()")).scalar()
    assert idle == 0
