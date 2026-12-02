"""Migrate up/down on a clean, real PostgreSQL database."""
import pytest
import sqlalchemy as sa
from flask_migrate import downgrade, upgrade

from app.extensions import db


def _inspect():
    return sa.inspect(db.engine)


def test_upgrade_creates_users_table(pg_app):
    with pg_app.app_context():
        assert "users" not in _inspect().get_table_names()
        upgrade()
        insp = _inspect()
        assert "users" in insp.get_table_names()
        cols = {c["name"]: c for c in insp.get_columns("users")}
        assert set(cols) == {"id", "email", "password_hash", "created_at", "is_active"}
        assert not cols["email"]["nullable"] and not cols["password_hash"]["nullable"]
        uniques = [u["column_names"] for u in insp.get_unique_constraints("users")]
        assert ["email"] in uniques


def test_downgrade_removes_users_table(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert "users" not in _inspect().get_table_names()


def test_up_down_up_roundtrip(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        upgrade()
        assert "users" in _inspect().get_table_names()


def test_models_match_migrations(pg_app):
    """No drift: autogenerate against the migrated schema finds nothing to change."""
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    with pg_app.app_context():
        upgrade()
        with db.engine.connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn), db.metadata)
        assert diff == []


def test_password_resets_table_up_and_down(pg_app):
    with pg_app.app_context():
        upgrade()
        insp = _inspect()
        assert "password_resets" in insp.get_table_names()
        cols = {c["name"]: c for c in insp.get_columns("password_resets")}
        assert set(cols) == {"id", "user_id", "token_hash", "created_at", "expires_at", "used_at"}
        assert not cols["token_hash"]["nullable"] and cols["used_at"]["nullable"]
        assert ["token_hash"] in [u["column_names"] for u in insp.get_unique_constraints("password_resets")]
        fk = insp.get_foreign_keys("password_resets")[0]
        assert fk["referred_table"] == "users" and fk["options"].get("ondelete") == "CASCADE"

        downgrade(revision="29d01b3078af")  # back to users only
        insp = _inspect()
        assert "password_resets" not in insp.get_table_names()
        assert "users" in insp.get_table_names()


def test_projects_table_up_and_down(pg_app):
    with pg_app.app_context():
        upgrade()
        insp = _inspect()
        assert "projects" in insp.get_table_names()
        cols = {c["name"]: c for c in insp.get_columns("projects")}
        assert set(cols) == {
            "id", "user_id", "name", "description", "status", "created_at",
            "otp_expiry_minutes", "otp_max_attempts", "link_expiry_minutes",
            "otp_resend_cooldown_seconds", "otp_max_resends", "redirect_allowlist",
        }
        assert not cols["name"]["nullable"] and not cols["user_id"]["nullable"]
        assert cols["description"]["nullable"]
        fk = insp.get_foreign_keys("projects")[0]
        assert fk["referred_table"] == "users" and fk["options"].get("ondelete") == "CASCADE"
        assert ["user_id"] in [i["column_names"] for i in insp.get_indexes("projects")]
        checks = {c["name"] for c in insp.get_check_constraints("projects")}
        assert checks == {
            "ck_projects_status_valid", "ck_projects_otp_expiry_positive",
            "ck_projects_otp_attempts_positive", "ck_projects_link_expiry_positive",
            "ck_projects_otp_resend_cooldown_positive", "ck_projects_otp_max_resends_not_negative",
        }

        # Server defaults and constraints work on the migrated schema, not just create_all.
        db.session.execute(db.text("INSERT INTO users (email, password_hash) VALUES ('a@example.com', 'x')"))
        db.session.execute(db.text("INSERT INTO projects (user_id, name) VALUES (1, 'p')"))
        row = db.session.execute(db.text(
            "SELECT status, otp_expiry_minutes, otp_max_attempts, link_expiry_minutes, "
            "otp_resend_cooldown_seconds, otp_max_resends FROM projects"
        )).one()
        assert tuple(row) == ("active", 10, 5, 60, 60, 3)
        db.session.execute(db.text("DELETE FROM users"))
        assert db.session.execute(db.text("SELECT count(*) FROM projects")).scalar() == 0  # cascade
        db.session.commit()

        downgrade(revision="5b8e1c4d7a20")  # back to password_resets
        insp = _inspect()
        assert "projects" not in insp.get_table_names()
        assert {"users", "password_resets"} <= set(insp.get_table_names())


def test_full_roundtrip_with_projects(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert not set(_inspect().get_table_names()) - {"alembic_version"}
        upgrade()
        assert "projects" in _inspect().get_table_names()


GOOD_HASH = "a" * 64


def test_api_keys_table_up_and_down(pg_app):
    with pg_app.app_context():
        upgrade()
        insp = _inspect()
        assert "api_keys" in insp.get_table_names()
        cols = {c["name"]: c for c in insp.get_columns("api_keys")}
        assert set(cols) == {
            "id", "project_id", "key_prefix", "key_hash", "status",
            "created_at", "revoked_at", "last_used_at",
        }
        for name in ("project_id", "key_prefix", "key_hash", "status", "created_at"):
            assert not cols[name]["nullable"], name
        assert cols["revoked_at"]["nullable"] and cols["last_used_at"]["nullable"]

        fk = insp.get_foreign_keys("api_keys")[0]
        assert fk["referred_table"] == "projects" and fk["options"].get("ondelete") == "CASCADE"
        assert ["key_hash"] in [u["column_names"] for u in insp.get_unique_constraints("api_keys")]
        index_names = {i["name"] for i in insp.get_indexes("api_keys")}
        assert {"ix_api_keys_project_id", "ix_api_keys_key_prefix"} <= index_names
        checks = {c["name"] for c in insp.get_check_constraints("api_keys")}
        assert checks == {
            "ck_api_keys_status_valid", "ck_api_keys_key_hash_format",
            "ck_api_keys_key_prefix_not_empty", "ck_api_keys_revoked_at_matches_status",
        }

        # Defaults and constraints work on the migrated schema, not just create_all.
        db.session.execute(db.text("INSERT INTO users (email, password_hash) VALUES ('a@example.com', 'x')"))
        db.session.execute(db.text("INSERT INTO projects (user_id, name) VALUES (1, 'p')"))
        db.session.execute(db.text(
            "INSERT INTO api_keys (project_id, key_prefix, key_hash) VALUES (1, 'abc', :h)"
        ), {"h": GOOD_HASH})
        row = db.session.execute(db.text(
            "SELECT status, created_at IS NOT NULL, revoked_at, last_used_at FROM api_keys"
        )).one()
        assert tuple(row) == ("active", True, None, None)
        db.session.commit()

        bad_inserts = [
            "INSERT INTO api_keys (project_id, key_prefix, key_hash) VALUES (1, 'x', 'evaas_live_plain_key')",
            f"INSERT INTO api_keys (project_id, key_prefix, key_hash) VALUES (1, 'x', '{GOOD_HASH}')",  # duplicate
            f"INSERT INTO api_keys (project_id, key_prefix, key_hash, status) VALUES (1, 'x', '{'b' * 64}', 'revoked')",
            f"INSERT INTO api_keys (project_id, key_prefix, key_hash) VALUES (1, '', '{'c' * 64}')",
            f"INSERT INTO api_keys (project_id, key_prefix, key_hash) VALUES (99, 'x', '{'d' * 64}')",
        ]
        for sql in bad_inserts:
            try:
                db.session.execute(db.text(sql))
            except sa.exc.IntegrityError:
                db.session.rollback()
            else:
                raise AssertionError(f"database accepted: {sql}")

        # Deleting the project removes its keys (cascade).
        db.session.execute(db.text("DELETE FROM projects"))
        assert db.session.execute(db.text("SELECT count(*) FROM api_keys")).scalar() == 0
        db.session.commit()

        downgrade(revision="7c3a9e2f4b61")  # back to projects
        insp = _inspect()
        assert "api_keys" not in insp.get_table_names()
        assert {"users", "password_resets", "projects"} <= set(insp.get_table_names())


def test_deleting_a_user_cascades_through_projects_to_api_keys_when_migrated(pg_app):
    with pg_app.app_context():
        upgrade()
        db.session.execute(db.text("INSERT INTO users (email, password_hash) VALUES ('a@example.com', 'x')"))
        db.session.execute(db.text("INSERT INTO projects (user_id, name) VALUES (1, 'p')"))
        db.session.execute(db.text(
            "INSERT INTO api_keys (project_id, key_prefix, key_hash) VALUES (1, 'abc', :h)"
        ), {"h": GOOD_HASH})
        db.session.execute(db.text("DELETE FROM users"))
        for table in ("projects", "api_keys"):
            assert db.session.execute(db.text(f"SELECT count(*) FROM {table}")).scalar() == 0
        db.session.commit()


def test_full_roundtrip_with_api_keys(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert not set(_inspect().get_table_names()) - {"alembic_version"}
        upgrade()
        assert "api_keys" in _inspect().get_table_names()


def test_migration_head_is_the_redirect_allowlist_revision(pg_app):
    with pg_app.app_context():
        upgrade()
        version = db.session.execute(db.text("SELECT version_num FROM alembic_version")).scalar()
        assert version == "8e2d5b7a1c46"


def _hash(n):
    return f"{n:064x}"


def _seed_project(project_id):
    db.session.execute(db.text(
        "INSERT INTO users (email, password_hash) VALUES (:e, 'x') ON CONFLICT DO NOTHING"
    ), {"e": "a@example.com"})
    db.session.execute(db.text("INSERT INTO projects (id, user_id, name) VALUES (:i, 1, 'p')"), {"i": project_id})


def test_one_active_key_index_exists_and_enforces_the_rule(pg_app):
    with pg_app.app_context():
        upgrade()
        idx = {i["name"]: i for i in _inspect().get_indexes("api_keys")}
        index = idx["uq_api_keys_one_active_per_project"]
        assert index["unique"] and index["column_names"] == ["project_id"]
        assert "active" in str(index["dialect_options"]["postgresql_where"])

        _seed_project(1)
        _seed_project(2)
        ins = "INSERT INTO api_keys (project_id, key_prefix, key_hash, status, revoked_at) VALUES (:p, 'x', :h, :s, {r})"
        active = ins.format(r="NULL")
        revoked = ins.format(r="now()")
        db.session.execute(db.text(active), {"p": 1, "h": _hash(1), "s": "active"})
        # any number of revoked keys, and an active key in another project, are fine
        db.session.execute(db.text(revoked), {"p": 1, "h": _hash(2), "s": "revoked"})
        db.session.execute(db.text(revoked), {"p": 1, "h": _hash(3), "s": "revoked"})
        db.session.execute(db.text(active), {"p": 2, "h": _hash(4), "s": "active"})
        db.session.commit()
        # a second active key in the same project is rejected
        try:
            db.session.execute(db.text(active), {"p": 1, "h": _hash(5), "s": "active"})
        except sa.exc.IntegrityError:
            db.session.rollback()
        else:
            raise AssertionError("database accepted a second active key")
        db.session.execute(db.text("UPDATE api_keys SET status = 'revoked', revoked_at = now() WHERE project_id = 1 AND status = 'active'"))
        db.session.execute(db.text(active), {"p": 1, "h": _hash(5), "s": "active"})  # now allowed
        db.session.commit()


def test_upgrade_keeps_only_the_newest_active_key_of_each_project(pg_app):
    with pg_app.app_context():
        upgrade(revision="9d4f6b2a8c13")  # before the rule: several active keys can exist
        _seed_project(1)
        _seed_project(2)
        rows = [(1, 1, "active"), (1, 2, "active"), (1, 3, "active"), (1, 4, "revoked"), (2, 5, "active")]
        for project_id, n, status in rows:
            db.session.execute(db.text(
                "INSERT INTO api_keys (project_id, key_prefix, key_hash, status, revoked_at) "
                "VALUES (:p, 'x', :h, :s, CASE WHEN CAST(:s AS varchar) = 'revoked' THEN now() END)"
            ), {"p": project_id, "h": _hash(n), "s": status})
        db.session.commit()
        upgrade()
        result = db.session.execute(db.text(
            "SELECT key_hash, status, revoked_at IS NOT NULL FROM api_keys ORDER BY id"
        )).all()
        assert [(h, s, r) for h, s, r in result] == [
            (_hash(1), "revoked", True),
            (_hash(2), "revoked", True),
            (_hash(3), "active", False),  # newest active key of project 1 survives
            (_hash(4), "revoked", True),
            (_hash(5), "active", False),  # project 2's only key is untouched
        ]


def test_downgrade_removes_the_index_but_keeps_the_table_and_rows(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_project(1)
        db.session.execute(db.text("INSERT INTO api_keys (project_id, key_prefix, key_hash) VALUES (1, 'x', :h)"), {"h": _hash(1)})
        db.session.commit()
        downgrade(revision="9d4f6b2a8c13")
        insp = _inspect()
        assert "api_keys" in insp.get_table_names()
        assert "uq_api_keys_one_active_per_project" not in {i["name"] for i in insp.get_indexes("api_keys")}
        assert db.session.execute(db.text("SELECT count(*) FROM api_keys")).scalar() == 1
        upgrade()  # and back up
        assert "uq_api_keys_one_active_per_project" in {i["name"] for i in _inspect().get_indexes("api_keys")}


# ---- oauth_states (Task 3.1.2) ------------------------------------------------


def _seed_user_project():
    db.session.execute(db.text("INSERT INTO users (id, email, password_hash) VALUES (1, 'a@example.com', 'x')"))
    db.session.execute(db.text("INSERT INTO projects (id, user_id, name) VALUES (1, 1, 'p')"))
    db.session.commit()


def _insert_state(n, project="1", slot="'primary'", system="false", user="1"):
    db.session.execute(db.text(
        "INSERT INTO oauth_states (state_hash, user_id, project_id, slot, is_system, expires_at) "
        f"VALUES (:h, {user}, {project}, {slot}, {system}, now() + interval '10 minutes')"
    ), {"h": _hash(n)})
    db.session.commit()


def _rejected(fn):
    try:
        fn()
    except sa.exc.IntegrityError:
        db.session.rollback()
        return True
    db.session.rollback()
    return False


def test_oauth_states_table_shape_after_upgrade(pg_app):
    with pg_app.app_context():
        upgrade()
        insp = _inspect()
        assert "oauth_states" in insp.get_table_names()
        cols = {c["name"]: c for c in insp.get_columns("oauth_states")}
        assert set(cols) == {
            "id", "state_hash", "user_id", "project_id", "slot", "is_system",
            "created_at", "expires_at", "used_at",
        }
        not_null = {n for n, c in cols.items() if not c["nullable"]}
        assert not_null == {"id", "state_hash", "user_id", "is_system", "created_at", "expires_at"}
        assert ["state_hash"] in [u["column_names"] for u in insp.get_unique_constraints("oauth_states")]
        indexed = {tuple(i["column_names"]) for i in insp.get_indexes("oauth_states")}
        assert {("user_id",), ("project_id",), ("expires_at",)} <= indexed
        assert {c["name"] for c in insp.get_check_constraints("oauth_states")} == {
            "ck_oauth_states_state_hash_format", "ck_oauth_states_slot_valid", "ck_oauth_states_target_valid",
        }
        fks = {fk["constrained_columns"][0]: fk["options"].get("ondelete") for fk in insp.get_foreign_keys("oauth_states")}
        assert fks == {"user_id": "CASCADE", "project_id": "CASCADE"}


def test_oauth_states_constraints_on_the_migrated_schema(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        _insert_state(1)  # project slot
        _insert_state(2, project="NULL", slot="NULL", system="true")  # system sender
        row = db.session.execute(db.text("SELECT is_system, used_at, created_at FROM oauth_states WHERE state_hash = :h"), {"h": _hash(1)}).one()
        assert row[0] is False and row[1] is None and row[2] is not None
        assert _rejected(lambda: _insert_state(1))  # duplicate hash
        assert _rejected(lambda: db.session.execute(db.text(
            "INSERT INTO oauth_states (state_hash, user_id, project_id, slot, expires_at) VALUES ('Zz-raw_state_value', 1, 1, 'primary', now())")))
        assert _rejected(lambda: _insert_state(3, slot="'third'"))  # unknown slot
        assert _rejected(lambda: _insert_state(4, slot="NULL"))  # project without slot
        assert _rejected(lambda: _insert_state(5, project="NULL"))  # slot without project, not system
        assert _rejected(lambda: _insert_state(6, system="true"))  # system with a project and slot
        assert _rejected(lambda: _insert_state(7, project="NULL", slot="'primary'", system="true"))  # system with a slot
        assert _rejected(lambda: _insert_state(8, project="999"))  # unknown project
        assert _rejected(lambda: _insert_state(9, user="999"))  # unknown user
        assert db.session.execute(db.text("SELECT count(*) FROM oauth_states")).scalar() == 2


def test_oauth_states_cascade_from_project_and_user(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        _insert_state(1)
        _insert_state(2, project="NULL", slot="NULL", system="true")
        db.session.execute(db.text("DELETE FROM projects WHERE id = 1"))
        db.session.commit()
        hashes = [r[0] for r in db.session.execute(db.text("SELECT state_hash FROM oauth_states"))]
        assert hashes == [_hash(2)]  # the project's state is gone, the system one stays
        db.session.execute(db.text("DELETE FROM users WHERE id = 1"))
        db.session.commit()
        assert db.session.execute(db.text("SELECT count(*) FROM oauth_states")).scalar() == 0


def test_downgrade_drops_oauth_states_and_keeps_api_keys(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="b3e7d1f94a52")
        names = _inspect().get_table_names()
        assert "oauth_states" not in names and "api_keys" in names
        upgrade()
        assert "oauth_states" in _inspect().get_table_names()


def test_full_roundtrip_with_oauth_states(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert not set(_inspect().get_table_names()) - {"alembic_version"}
        upgrade()
        assert "oauth_states" in _inspect().get_table_names()


def _insert_sender(slot="'primary'", address="'a@gmail.com'", token="'ct'", status=None, project="1"):
    cols, vals = "project_id, slot, gmail_address, encrypted_refresh_token", f"{project}, {slot}, {address}, {token}"
    if status:
        cols, vals = cols + ", status", vals + f", {status}"
    db.session.execute(db.text(f"INSERT INTO email_senders ({cols}) VALUES ({vals})"))


def test_email_senders_table_shape_after_upgrade(pg_app):
    with pg_app.app_context():
        upgrade()
        insp = _inspect()
        assert "email_senders" in insp.get_table_names()
        cols = {c["name"]: c for c in insp.get_columns("email_senders")}
        assert set(cols) == {
            "id", "project_id", "slot", "gmail_address", "encrypted_refresh_token", "status",
            "last_tested_at", "last_error", "created_at", "updated_at",
        }
        not_null = {n for n, c in cols.items() if not c["nullable"]}
        assert not_null == {"id", "project_id", "slot", "gmail_address", "encrypted_refresh_token",
                            "status", "created_at", "updated_at"}
        assert ["project_id", "slot"] in [u["column_names"] for u in insp.get_unique_constraints("email_senders")]
        assert ("project_id",) in {tuple(i["column_names"]) for i in insp.get_indexes("email_senders")}
        assert {c["name"] for c in insp.get_check_constraints("email_senders")} == {
            "ck_email_senders_slot_valid", "ck_email_senders_status_valid",
            "ck_email_senders_gmail_address_lowercase", "ck_email_senders_gmail_address_not_empty",
            "ck_email_senders_encrypted_token_not_empty",
        }
        fks = {fk["constrained_columns"][0]: fk["options"].get("ondelete") for fk in insp.get_foreign_keys("email_senders")}
        assert fks == {"project_id": "CASCADE"}


def test_email_senders_constraints_on_the_migrated_schema(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        _insert_sender()
        _insert_sender(slot="'backup'")
        db.session.commit()  # _rejected() rolls back, which would discard uncommitted rows
        row = db.session.execute(db.text("SELECT status, created_at, updated_at, last_error FROM email_senders LIMIT 1")).one()
        assert row[0] == "connected" and row[1] is not None and row[2] is not None and row[3] is None
        assert _rejected(lambda: _insert_sender())  # duplicate (project, slot)
        assert _rejected(lambda: _insert_sender(slot="'third'"))
        assert _rejected(lambda: _insert_sender(status="'disabled'"))
        assert _rejected(lambda: _insert_sender(slot="'x'", address="'A@Gmail.com'"))
        assert _rejected(lambda: _insert_sender(slot="'x'", address="''"))
        assert _rejected(lambda: _insert_sender(slot="'x'", token="''"))
        assert _rejected(lambda: _insert_sender(slot="'x'", token="NULL"))
        assert _rejected(lambda: _insert_sender(slot="'x'", project="999"))
        assert db.session.execute(db.text("SELECT count(*) FROM email_senders")).scalar() == 2


def test_email_senders_cascade_from_project_and_user(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        db.session.execute(db.text("INSERT INTO projects (id, user_id, name) VALUES (2, 1, 'q')"))
        _insert_sender()
        _insert_sender(slot="'backup'", project="2")
        db.session.execute(db.text("DELETE FROM projects WHERE id = 1"))
        db.session.commit()
        assert db.session.execute(db.text("SELECT count(*) FROM email_senders")).scalar() == 1
        db.session.execute(db.text("DELETE FROM users WHERE id = 1"))
        db.session.commit()
        assert db.session.execute(db.text("SELECT count(*) FROM email_senders")).scalar() == 0


def test_downgrade_drops_email_senders_and_keeps_oauth_states(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="e4a1c8d2f7b3")
        names = _inspect().get_table_names()
        assert "email_senders" not in names and "oauth_states" in names
        upgrade()
        assert "email_senders" in _inspect().get_table_names()


def test_full_roundtrip_with_email_senders(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert not set(_inspect().get_table_names()) - {"alembic_version"}
        upgrade()
        assert "email_senders" in _inspect().get_table_names()


def _insert_system_sender(sender_id=1, address="'a@gmail.com'", token="'ct'", status=None, by="NULL"):
    cols, vals = "id, gmail_address, encrypted_refresh_token, connected_by", f"{sender_id}, {address}, {token}, {by}"
    if status:
        cols, vals = cols + ", status", vals + f", {status}"
    db.session.execute(db.text(f"INSERT INTO system_senders ({cols}) VALUES ({vals})"))
    db.session.commit()


def test_system_senders_table_shape_after_upgrade(pg_app):
    with pg_app.app_context():
        upgrade()
        insp = _inspect()
        assert "system_senders" in insp.get_table_names()
        cols = {c["name"]: c for c in insp.get_columns("system_senders")}
        assert set(cols) == {
            "id", "gmail_address", "encrypted_refresh_token", "status", "last_tested_at", "last_error",
            "connected_by", "created_at", "updated_at",
        }
        not_null = {n for n, c in cols.items() if not c["nullable"]}
        assert not_null == {"id", "gmail_address", "encrypted_refresh_token", "status", "created_at", "updated_at"}
        assert (("connected_by",)) in {tuple(i["column_names"]) for i in insp.get_indexes("system_senders")}


def test_system_senders_constraints_on_the_migrated_schema(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        _insert_system_sender(1, by="1")
        status = db.session.execute(db.text("SELECT status FROM system_senders")).scalar()
        assert status == "connected"  # the default
        assert _rejected(lambda: _insert_system_sender(1))  # one row only: the id is taken
        assert _rejected(lambda: _insert_system_sender(2))  # and no other id is allowed
        db.session.execute(db.text("DELETE FROM system_senders"))
        db.session.commit()
        assert _rejected(lambda: _insert_system_sender(0))
        assert _rejected(lambda: _insert_system_sender(1, address="'A@Gmail.com'"))  # lower case only
        assert _rejected(lambda: _insert_system_sender(1, address="''"))
        assert _rejected(lambda: _insert_system_sender(1, token="''"))
        assert _rejected(lambda: _insert_system_sender(1, status="'unknown'"))
        assert _rejected(lambda: _insert_system_sender(1, by="999"))  # unknown user
        for good in ("connected", "needs_reconnect", "error"):
            db.session.execute(db.text("DELETE FROM system_senders"))
            _insert_system_sender(1, status=f"'{good}'")
        assert db.session.execute(db.text("SELECT count(*) FROM system_senders")).scalar() == 1


def test_system_senders_survive_deleting_the_admin_account_and_projects(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        _insert_system_sender(1, by="1")
        db.session.execute(db.text("DELETE FROM projects WHERE id = 1"))
        db.session.commit()
        assert db.session.execute(db.text("SELECT connected_by FROM system_senders")).scalar() == 1
        db.session.execute(db.text("DELETE FROM users WHERE id = 1"))
        db.session.commit()
        row = db.session.execute(db.text("SELECT id, connected_by FROM system_senders")).one()
        assert tuple(row) == (1, None)  # the sender stays; only the "who" is forgotten


def test_downgrade_drops_system_senders_and_keeps_email_senders(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="f6c2a9b1d845")
        names = _inspect().get_table_names()
        assert "system_senders" not in names and "email_senders" in names
        upgrade()
        assert "system_senders" in _inspect().get_table_names()


def test_full_roundtrip_with_system_senders(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert not set(_inspect().get_table_names()) - {"alembic_version"}
        upgrade()
        assert "system_senders" in _inspect().get_table_names()


# ---- verifications (Task 4.1.2) ----

def _insert_verification(n, type_="'otp'", code=None, token=None, **extra):
    cols = {
        "id": "'ver_" + f"{n:024d}'", "project_id": "1", "type": type_,
        "recipient": "'bob@example.com'", "purpose": "'signup'", "expires_at": "now() + interval '10 minutes'",
        "code_hash": f"'{code}'" if code else ("'" + _hash(n) + "'" if type_ == "'otp'" else "null"),
        "token_hash": f"'{token}'" if token else ("'" + _hash(n) + "'" if type_ == "'link'" else "null"),
    }
    cols.update(extra)
    db.session.execute(db.text(
        f"INSERT INTO verifications ({', '.join(cols)}) VALUES ({', '.join(cols.values())})"))
    db.session.commit()


def test_verifications_table_shape_after_upgrade(pg_app):
    with pg_app.app_context():
        upgrade()
        insp = _inspect()
        assert "verifications" in insp.get_table_names()
        cols = {c["name"]: c for c in insp.get_columns("verifications")}
        assert set(cols) == {
            "id", "project_id", "type", "recipient", "purpose", "code_hash", "token_hash", "expires_at",
            "attempts", "max_attempts", "status", "resend_count", "last_sent_at", "sender_slot_used",
            "created_at", "verified_at",
        }
        not_null = {n for n, c in cols.items() if not c["nullable"]}
        assert not_null == {"id", "project_id", "type", "recipient", "purpose", "expires_at", "attempts",
                            "max_attempts", "status", "resend_count", "created_at"}
        indexes = {i["name"]: tuple(i["column_names"]) for i in insp.get_indexes("verifications")}
        assert indexes["ix_verifications_project_id_created_at"] == ("project_id", "created_at")
        assert indexes["ix_verifications_token_hash"] == ("token_hash",)
        fk, = insp.get_foreign_keys("verifications")
        assert fk["referred_table"] == "projects" and fk["options"].get("ondelete") == "CASCADE"


def test_verifications_defaults_and_constraints_on_the_migrated_schema(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        _insert_verification(1)
        row = db.session.execute(db.text(
            "SELECT status, attempts, max_attempts, resend_count, created_at IS NOT NULL FROM verifications")).one()
        assert tuple(row) == ("pending", 0, 5, 0, True)
        _insert_verification(2, type_="'link'")
        bad = [
            dict(n=3, id="'ver_short'"), dict(n=3, id="'VER_" + "a" * 24 + "'"), dict(n=3, type_="'sms'"),
            dict(n=3, status="'done'"), dict(n=3, recipient="''"), dict(n=3, recipient="'A@B.com'"),
            dict(n=3, purpose="''"), dict(n=3, code="plain-123456"), dict(n=3, code=_hash(10).upper()),
            dict(n=3, token=_hash(9)), dict(n=3, type_="'link'", code=_hash(9)),
            dict(n=3, attempts="-1"), dict(n=3, max_attempts="0"), dict(n=3, attempts="6", max_attempts="5"),
            dict(n=3, resend_count="-1"), dict(n=3, sender_slot_used="'third'"), dict(n=3, status="'verified'"),
            dict(n=3, verified_at="now()"), dict(n=3, project_id="999"),
        ]
        for kw in bad:
            n = kw.pop("n")
            assert _rejected(lambda: _insert_verification(n, **kw)), kw
        _insert_verification(4, status="'verified'", verified_at="now()", sender_slot_used="'backup'")
        _insert_verification(5, status="'locked'", attempts="5", code_hash="null")
        assert _rejected(lambda: _insert_verification(2))  # primary key (ids derive from n, so n=2 repeats)


def test_verifications_cascade_from_project_and_user(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        _insert_verification(1)
        db.session.execute(db.text("DELETE FROM projects WHERE id = 1"))
        db.session.commit()
        assert db.session.execute(db.text("SELECT count(*) FROM verifications")).scalar() == 0
        db.session.execute(db.text("INSERT INTO projects (id, user_id, name) VALUES (2, 1, 'p2')"))
        _insert_verification(2, project_id="2")
        db.session.execute(db.text("DELETE FROM users WHERE id = 1"))
        db.session.commit()
        assert db.session.execute(db.text("SELECT count(*) FROM verifications")).scalar() == 0


def test_downgrade_drops_verifications_and_keeps_system_senders(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="a7d3f9c25b18")
        names = _inspect().get_table_names()
        assert "verifications" not in names and "system_senders" in names
        upgrade()
        assert "verifications" in _inspect().get_table_names()


def test_full_roundtrip_with_verifications(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert not set(_inspect().get_table_names()) - {"alembic_version"}
        upgrade()
        assert "verifications" in _inspect().get_table_names()


# ---- idempotency_keys (Task 4.1.8) ----

def _insert_idempotency_key(n, key=None, project="1", request_hash=None, verification=None):
    db.session.execute(db.text(
        "INSERT INTO idempotency_keys (project_id, key, request_hash, verification_id) "
        f"VALUES ({project}, :k, :h, :v)"
    ), {"k": key if key is not None else f"key-{n}", "h": request_hash if request_hash is not None else _hash(n),
        "v": verification})
    db.session.commit()


def test_idempotency_keys_table_shape_after_upgrade(pg_app):
    with pg_app.app_context():
        upgrade()
        insp = _inspect()
        assert "idempotency_keys" in insp.get_table_names()
        cols = {c["name"]: c for c in insp.get_columns("idempotency_keys")}
        assert set(cols) == {"id", "project_id", "key", "request_hash", "verification_id", "created_at"}
        assert {n for n, c in cols.items() if not c["nullable"]} == {
            "id", "project_id", "key", "request_hash", "created_at"}
        # The unique constraint is backed by a unique index of the same name.
        assert {i["name"]: (tuple(i["column_names"]), bool(i["unique"])) for i in insp.get_indexes("idempotency_keys")} == {
            "ix_idempotency_keys_created_at": (("created_at",), False),
            "uq_idempotency_keys_project_id_key": (("project_id", "key"), True)}
        uniques = {u["name"]: tuple(u["column_names"]) for u in insp.get_unique_constraints("idempotency_keys")}
        assert uniques == {"uq_idempotency_keys_project_id_key": ("project_id", "key")}
        fks = {fk["referred_table"]: fk for fk in insp.get_foreign_keys("idempotency_keys")}
        assert set(fks) == {"projects", "verifications"}
        assert all(fk["options"].get("ondelete") == "CASCADE" for fk in fks.values())


def test_idempotency_keys_constraints_on_the_migrated_schema(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        _insert_idempotency_key(1)
        row = db.session.execute(db.text("SELECT verification_id, created_at IS NOT NULL FROM idempotency_keys")).one()
        assert tuple(row) == (None, True)
        db.session.execute(db.text("INSERT INTO projects (id, user_id, name) VALUES (2, 1, 'p2')"))
        db.session.commit()
        _insert_idempotency_key(2, key="key-1", project="2")  # the same key in another project is fine
        assert _rejected(lambda: _insert_idempotency_key(3, key="key-1"))  # not twice in one project
        bad = [
            dict(n=4, key=""), dict(n=4, key="a b"), dict(n=4, key="é"),
            dict(n=4, key="a\tb"), dict(n=4, request_hash="plain"), dict(n=4, request_hash=_hash(10).upper()),
            dict(n=4, request_hash=_hash(4)[:-1]), dict(n=4, project="999"),
            dict(n=4, verification="ver_" + "z" * 24),
        ]
        for kw in bad:
            n = kw.pop("n")
            assert _rejected(lambda: _insert_idempotency_key(n, **kw)), kw
        with pytest.raises(sa.exc.DataError):  # 256 characters: the column itself refuses it
            _insert_idempotency_key(4, key="x" * 256)
        db.session.rollback()
        _insert_idempotency_key(5, key="x" * 255)
        _insert_idempotency_key(6, key="".join(chr(c) for c in range(0x21, 0x7F)))


def test_idempotency_keys_cascade_from_project_user_and_verification(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        count = lambda: db.session.execute(db.text("SELECT count(*) FROM idempotency_keys")).scalar()
        _insert_verification(1)
        _insert_idempotency_key(1, verification="ver_" + f"{1:024d}")
        db.session.execute(db.text("DELETE FROM verifications WHERE id = :i"), {"i": "ver_" + f"{1:024d}"})
        db.session.commit()
        assert count() == 0
        _insert_idempotency_key(2)
        db.session.execute(db.text("DELETE FROM projects WHERE id = 1"))
        db.session.commit()
        assert count() == 0
        db.session.execute(db.text("INSERT INTO projects (id, user_id, name) VALUES (2, 1, 'p2')"))
        _insert_idempotency_key(3, project="2")
        db.session.execute(db.text("DELETE FROM users WHERE id = 1"))
        db.session.commit()
        assert count() == 0


def test_downgrade_drops_idempotency_keys_and_keeps_verifications(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_user_project()
        _insert_verification(1)
        downgrade(revision="c5e8b2a7d914")
        tables = set(_inspect().get_table_names())
        assert "idempotency_keys" not in tables and "verifications" in tables
        assert db.session.execute(db.text("SELECT count(*) FROM verifications")).scalar() == 1


def test_full_roundtrip_with_idempotency_keys(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert not set(_inspect().get_table_names()) - {"alembic_version"}
        upgrade()
        assert "idempotency_keys" in _inspect().get_table_names()


# ---- OTP resend settings on projects (Task 4.3.1) -----------------------------


def test_resend_columns_shape_after_upgrade(pg_app):
    with pg_app.app_context():
        upgrade()
        cols = {c["name"]: c for c in _inspect().get_columns("projects")}
        for name, default in (("otp_resend_cooldown_seconds", "60"), ("otp_max_resends", "3")):
            assert name in cols and not cols[name]["nullable"]
            assert str(cols[name]["default"]).strip("()'") == default
            assert str(cols[name]["type"]) == "INTEGER"


def test_upgrade_gives_existing_projects_the_resend_defaults(pg_app):
    with pg_app.app_context():
        upgrade(revision="d2b6f4a9c371")  # before the resend settings exist
        _seed_project(1)
        _seed_project(2)
        db.session.commit()
        upgrade()
        rows = db.session.execute(db.text(
            "SELECT id, otp_expiry_minutes, otp_max_attempts, link_expiry_minutes, "
            "otp_resend_cooldown_seconds, otp_max_resends FROM projects ORDER BY id"
        )).all()
        assert [tuple(r) for r in rows] == [(1, 10, 5, 60, 60, 3), (2, 10, 5, 60, 60, 3)]


def test_resend_constraints_on_the_migrated_schema(pg_app):
    from sqlalchemy.exc import IntegrityError

    with pg_app.app_context():
        upgrade()
        _seed_project(1)
        db.session.commit()
        # 0 resends is allowed (resend off); a zero or negative cooldown, or negative count, is not.
        db.session.execute(db.text("UPDATE projects SET otp_max_resends = 0"))
        db.session.commit()
        for column, value in (
            ("otp_resend_cooldown_seconds", 0),
            ("otp_resend_cooldown_seconds", -1),
            ("otp_max_resends", -1),
            ("otp_resend_cooldown_seconds", None),
            ("otp_max_resends", None),
        ):
            with pytest.raises(IntegrityError):
                db.session.execute(db.text(f"UPDATE projects SET {column} = :v"), {"v": value})
                db.session.commit()
            db.session.rollback()
        row = db.session.execute(db.text(
            "SELECT otp_resend_cooldown_seconds, otp_max_resends FROM projects"
        )).one()
        assert tuple(row) == (60, 0)


def test_downgrade_drops_resend_settings_and_keeps_projects(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_project(1)
        db.session.execute(db.text(
            "UPDATE projects SET otp_resend_cooldown_seconds = 90, otp_max_resends = 7, otp_max_attempts = 4"
        ))
        db.session.commit()
        downgrade(revision="d2b6f4a9c371")
        insp = _inspect()
        names = {c["name"] for c in insp.get_columns("projects")}
        assert "otp_resend_cooldown_seconds" not in names and "otp_max_resends" not in names
        checks = {c["name"] for c in insp.get_check_constraints("projects")}
        assert not {n for n in checks if "resend" in n}
        # The project and its older settings survive.
        row = db.session.execute(db.text("SELECT name, otp_max_attempts FROM projects")).one()
        assert tuple(row) == ("p", 4)
        db.session.rollback()  # end the read transaction: it would block the ALTER TABLE below
        upgrade()  # and back up: the new columns return with their defaults
        row = db.session.execute(db.text(
            "SELECT otp_resend_cooldown_seconds, otp_max_resends FROM projects"
        )).one()
        assert tuple(row) == (60, 3)


def test_full_roundtrip_with_resend_settings(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert not set(_inspect().get_table_names()) - {"alembic_version"}
        upgrade()
        names = {c["name"] for c in _inspect().get_columns("projects")}
        assert {"otp_resend_cooldown_seconds", "otp_max_resends"} <= names


# ---- Redirect allowlist on projects (Task 4.4.6.3) ----------------------------


def test_redirect_allowlist_column_shape_after_upgrade(pg_app):
    with pg_app.app_context():
        upgrade()
        cols = {c["name"]: c for c in _inspect().get_columns("projects")}
        col = cols["redirect_allowlist"]
        assert not col["nullable"]
        assert str(col["type"]) == "TEXT"
        assert str(col["default"]).strip("()") .startswith("''")
        # No check constraint was added for it: the rules live in the validators.
        checks = {c["name"] for c in _inspect().get_check_constraints("projects")}
        assert not {n for n in checks if "redirect" in n}


def test_upgrade_gives_existing_projects_an_empty_allowlist(pg_app):
    with pg_app.app_context():
        upgrade(revision="3a9c5e7b1d64")  # before the column exists
        _seed_project(1)
        _seed_project(2)
        db.session.commit()
        upgrade()
        rows = db.session.execute(db.text(
            "SELECT id, otp_max_resends, redirect_allowlist FROM projects ORDER BY id"
        )).all()
        assert [tuple(r) for r in rows] == [(1, 3, ""), (2, 3, "")]


def test_redirect_allowlist_is_required_and_keeps_text_on_the_migrated_schema(pg_app):
    from sqlalchemy.exc import IntegrityError

    raw = "https://a.example/done\r\nhttps://b.example/x?y=1"
    with pg_app.app_context():
        upgrade()
        _seed_project(1)
        db.session.commit()
        with pytest.raises(IntegrityError):
            db.session.execute(db.text("UPDATE projects SET redirect_allowlist = NULL"))
            db.session.commit()
        db.session.rollback()
        db.session.execute(db.text("UPDATE projects SET redirect_allowlist = :v"), {"v": raw})
        db.session.commit()
        assert db.session.execute(db.text("SELECT redirect_allowlist FROM projects")).scalar() == raw


def test_downgrade_drops_the_allowlist_and_keeps_projects(pg_app):
    with pg_app.app_context():
        upgrade()
        _seed_project(1)
        db.session.execute(db.text(
            "UPDATE projects SET redirect_allowlist = 'https://a.example/x', otp_max_resends = 7"
        ))
        db.session.commit()
        downgrade(revision="3a9c5e7b1d64")
        names = {c["name"] for c in _inspect().get_columns("projects")}
        assert "redirect_allowlist" not in names
        # The project and the resend settings from the revision before survive.
        row = db.session.execute(db.text("SELECT name, otp_max_resends FROM projects")).one()
        assert tuple(row) == ("p", 7)
        db.session.rollback()  # end the read transaction: it would block the ALTER TABLE below
        upgrade()  # back up: the column returns empty
        assert db.session.execute(db.text("SELECT redirect_allowlist FROM projects")).scalar() == ""


def test_full_roundtrip_with_redirect_allowlist(pg_app):
    with pg_app.app_context():
        upgrade()
        downgrade(revision="base")
        assert not set(_inspect().get_table_names()) - {"alembic_version"}
        upgrade()
        assert "redirect_allowlist" in {c["name"] for c in _inspect().get_columns("projects")}
