import pytest
from naica.database import db
from naica import validation_log as vl


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "v.db")
    db.init_db()
    with db.get_conn() as c:
        yield c


def test_record_keeps_actor_and_is_listed(conn):
    rid = vl.record(conn, "notification_channel", "email", "VALIDATED", "jerry", "admin", "mail reçu", {"msg": "test"})
    rows = vl.list_records(conn, "notification_channel", "email")
    assert rows[0]["id"] == rid and rows[0]["actor"] == "jerry" and rows[0]["evidence"] == {"msg": "test"}


@pytest.mark.parametrize("kw", [{"verdict": "OK"}, {"subject_kind": "x"}, {"subject_key": " "}, {"actor": ""}])
def test_invalid_inputs_rejected(conn, kw):
    args = dict(subject_kind="drift", subject_key="1", verdict="VALIDATED", actor="u")
    args.update(kw)
    with pytest.raises(ValueError):
        vl.record(conn, **args)


def test_teams_not_tracked():
    from naica.notify.validation import CHANNELS
    assert "teams" not in CHANNELS
