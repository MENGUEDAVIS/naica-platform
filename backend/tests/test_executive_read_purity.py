"""Executive GET fresh means recompute stored facts, never acquire evidence."""
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica.database import db
from naica.executive import facts
from tests.purity_support import forbid_network_io, logical_db_snapshot


@pytest.mark.parametrize("seeded", [False, True], ids=["empty", "stored-device"])
def test_fresh_executive_overview_has_no_network_or_database_mutation(tmp_path, monkeypatch, forbid_network_io, seeded):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "executive.db")
    db.init_db()
    if seeded:
        db.upsert_device({"hostname": "executive-stored", "ip": "192.0.2.3", "site": "S", "role": "core"})
        device = db.get_device_by_hostname("executive-stored")
        db.insert_config(device["id"], "hostname executive-stored\n", "Cisco IOS Software, Version 15.2(7)E2")
    from naica.analyze import wan_monitor, cve_engine
    from naica.assurance.providers import CiscoEoXLifecycleProvider
    probe = Mock(side_effect=AssertionError("executive GET acquired WAN"))
    fetch = Mock(side_effect=AssertionError("executive GET fetched EoX"))
    oauth = Mock(side_effect=AssertionError("executive GET requested OAuth"))
    monkeypatch.setattr(wan_monitor, "probe_async", probe)
    monkeypatch.setattr(CiscoEoXLifecycleProvider, "_fetch", fetch)
    monkeypatch.setattr(cve_engine, "_get_token", oauth)
    from api.executive_routes import build_router
    app = FastAPI()
    app.include_router(build_router(), prefix="/api/v1")
    facts.clear_cache()
    try:
        before = logical_db_snapshot(db.DB_PATH)
        with TestClient(app) as client:
            for _ in range(2):
                response = client.get("/api/v1/executive/overview?fresh=true")
                assert response.status_code == 200
                assert "decisions" in response.json()
                assert logical_db_snapshot(db.DB_PATH) == before
        probe.assert_not_called()
        fetch.assert_not_called()
        oauth.assert_not_called()
    finally:
        facts.clear_cache()
