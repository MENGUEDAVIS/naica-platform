"""Lifecycle reads use stored EoX evidence; only POST acquires and persists."""
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica.assurance import providers, store
from naica.database import db
from tests.purity_support import forbid_network_io, logical_db_snapshot

PID = "C9200L-24T-4G"
PAYLOAD = {"EOXRecord": [{"EndOfSaleDate": {"value": "2030-01-01"},
                           "LastDateOfSupport": {"value": "2035-01-01"}}]}


@pytest.fixture
def lifecycle_client(tmp_path, monkeypatch, forbid_network_io):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "lifecycle.db")
    db.init_db()
    db.upsert_device({"hostname": "stored-lifecycle", "ip": "192.0.2.2", "site": "S"})
    device = db.get_device_by_hostname("stored-lifecycle")
    store.save_identity(device["id"], {"vendor": "cisco", "identity_state": "confirmed",
        "product": {"exact_pid": {"value": PID, "state": "confirmed"}}, "software": {}})
    monkeypatch.setattr(providers.CiscoEoXLifecycleProvider, "_creds", lambda self: ("fixture-id", "fixture-secret"))
    from api.rest import router, require_operator, require_admin, require_viewer
    app = FastAPI()
    app.include_router(router)
    for dep in (require_operator, require_admin, require_viewer):
        app.dependency_overrides[dep] = lambda: {"username": "tester", "role": "admin"}
    with TestClient(app) as client:
        yield client


@pytest.mark.parametrize("cached", [False, True], ids=["cache-miss", "stale-cache"])
def test_lifecycle_get_never_fetches_or_mutates(lifecycle_client, monkeypatch, cached):
    from naica.analyze import cve_engine
    if cached:
        store.cache_put("cisco_eox", PID, PAYLOAD, 1)
        with db.get_conn() as conn:
            conn.execute("UPDATE assurance_cache SET retrieved_at='2000-01-01 00:00:00' WHERE provider='cisco_eox'")
    fetch = Mock(side_effect=AssertionError("GET fetched EoX"))
    oauth = Mock(side_effect=AssertionError("GET requested OAuth"))
    monkeypatch.setattr(providers.CiscoEoXLifecycleProvider, "_fetch", fetch)
    monkeypatch.setattr(cve_engine, "_get_token", oauth)
    before = logical_db_snapshot(db.DB_PATH)
    for _ in range(2):
        response = lifecycle_client.get("/api/v1/assets/stored-lifecycle/lifecycle")
        assert response.status_code == 200
        evidence = response.json()["external_evidence"]
        assert evidence["freshness"] == ("STALE" if cached else "NO_DATA")
        assert logical_db_snapshot(db.DB_PATH) == before
    fetch.assert_not_called()
    oauth.assert_not_called()


def test_explicit_lifecycle_refresh_persists_mocked_eox(lifecycle_client, monkeypatch):
    fetch = Mock(return_value=PAYLOAD)
    monkeypatch.setattr(providers.CiscoEoXLifecycleProvider, "_fetch", fetch)
    before = logical_db_snapshot(db.DB_PATH)
    response = lifecycle_client.post("/api/v1/assets/stored-lifecycle/lifecycle/refresh")
    assert response.status_code == 200
    assert response.json()["error"] is None
    fetch.assert_called_once_with(PID)
    assert store.cache_get("cisco_eox", PID)["payload"] == PAYLOAD
    assert logical_db_snapshot(db.DB_PATH) != before
    after = logical_db_snapshot(db.DB_PATH)
    body = lifecycle_client.get("/api/v1/assets/stored-lifecycle/lifecycle").json()
    assert body["external_evidence"]["freshness"] == "CURRENT"
    assert logical_db_snapshot(db.DB_PATH) == after
    fetch.assert_called_once()
