"""Business criticality: declared never inferred, default UNKNOWN, audited, RBAC enforced for real. SQLite and PostgreSQL."""
import os
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica.database import db
from naica.persistence import engine as eng
from naica.persistence.repositories.criticality import CriticalityRepository

PG_URL = os.environ.get("NAICA_PG_TEST_URL")


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set"))])
def repo(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        monkeypatch.setattr(db, "DB_PATH", tmp_path / "c.db")
        db.init_db()
        return CriticalityRepository(eng.sqlite_engine(db.DB_PATH))
    e = eng.postgres_engine(PG_URL)
    with e.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE")); c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(e)
    return CriticalityRepository(e)


def test_default_is_unknown_and_nothing_is_inferred_from_role(repo):
    r = repo.resolver()
    assert r("S1", "CORE1") == {"value": "UNKNOWN", "source": "default"}          # a core switch is not CRITICAL by itself


def test_asset_overrides_site_and_unknown_declaration_falls_through(repo):
    repo.set("site", "S1", "HIGH", "alice")
    repo.set("asset", "CORE1", "CRITICAL", "alice", note="ERP gateway")
    repo.set("asset", "SW9", "UNKNOWN", "alice")
    r = repo.resolver()
    assert r("S1", "CORE1") == {"value": "CRITICAL", "source": "asset"}
    assert r("S1", "SW2") == {"value": "HIGH", "source": "site"}
    assert r("S1", "SW9") == {"value": "HIGH", "source": "site"}                  # an explicit UNKNOWN does not mask the site value
    assert r("S2", "SW3")["value"] == "UNKNOWN"


def test_every_change_is_audited_with_actor_and_previous_value(repo):
    repo.set("site", "S1", "HIGH", "alice", now="2026-11-16 10:00:00")
    repo.set("site", "S1", "LOW", "bob", note="decommission planned", now="2026-11-16 11:00:00")
    assert repo.set("site", "S1", "LOW", "bob")["changed"] is False              # same value, no note: no audit noise
    a = repo.audit("site", "S1")
    assert [(x["old_value"], x["new_value"], x["changed_by"]) for x in a] == [("HIGH", "LOW", "bob"), (None, "HIGH", "alice")]
    assert a[0]["note"] == "decommission planned"


@pytest.mark.parametrize("kind,key,value,by,err", [("zone", "x", "HIGH", "a", "invalid_scope"), ("site", "x", "URGENT", "a", "invalid_value"),
                                                    ("site", " ", "HIGH", "a", "scope_key_and_actor_required"), ("site", "x", "HIGH", "", "scope_key_and_actor_required")])
def test_validation(repo, kind, key, value, by, err):
    with pytest.raises(ValueError, match=err):
        repo.set(kind, key, value, by)


# ------------------------------------------------------------ real RBAC (no dependency override)
@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "r.db")
    db.init_db()
    from naica import auth
    role = {"v": "viewer"}
    monkeypatch.setattr(auth, "resolve_session", lambda token: {"username": "u-" + role["v"], "role": role["v"]})
    from api.server import app
    c = TestClient(app)
    c.cookies.set("naica_session", "x")
    return c, role


def test_rbac_viewer_reads_operator_writes_and_validation_errors(client):
    c, role = client
    body = {"value": "CRITICAL", "note": "ERP"}
    assert c.get("/api/v1/criticality").status_code == 200 and c.get("/api/v1/criticality").json()["default"] == "UNKNOWN"
    assert c.put("/api/v1/criticality/asset/CORE1", json=body, headers={"Authorization": "Bearer x"}).status_code == 403
    role["v"] = "operator"
    r = c.put("/api/v1/criticality/asset/CORE1", json=body, headers={"Authorization": "Bearer x"})
    assert r.status_code == 200 and r.json()["changed"] is True
    assert c.put("/api/v1/criticality/asset/CORE1", json={"value": "URGENT"}, headers={"Authorization": "Bearer x"}).status_code == 422
    assert c.get("/api/v1/criticality/asset/CORE1/audit").json()["audit"][0]["changed_by"] == "u-operator"
    assert c.get("/api/v1/criticality/zone/x/audit").status_code == 404
