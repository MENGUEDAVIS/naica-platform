"""WAN reads never acquire evidence; all persistence is disposable."""
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica.database import db
from naica.analyze import wan_monitor as wm


@pytest.fixture
def isolated_wan(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "wan.db")
    db.init_db()
    for name in ("probe_async", "probe_sites", "_ping", "_traceroute", "_fortigate_enrichment"):
        monkeypatch.setattr(wm, name, Mock(side_effect=AssertionError(name)))
    yield
    for name in ("probe_async", "probe_sites", "_ping", "_traceroute", "_fortigate_enrichment"):
        getattr(wm, name).assert_not_called()


def client():
    from api.rest import router, require_viewer, require_operator, require_admin
    app = FastAPI()
    app.include_router(router)
    for dep in (require_viewer, require_operator, require_admin):
        app.dependency_overrides[dep] = lambda: {"role": "admin"}
    return TestClient(app)


def test_empty_get_does_not_create_schema_or_probe(isolated_wan):
    with db.get_conn() as c:
        c.execute("DROP TABLE IF EXISTS wan_probes")
    response = client().get("/api/v1/wan/weather")
    assert response.status_code == 200
    body = response.json()
    assert body["sites"] == []
    assert body["data_state"] == "NO_OBSERVATION"
    assert body["probing"] is False
    with db.get_conn() as c:
        assert not c.execute("PRAGMA table_info(wan_probes)").fetchall()


def test_empty_metrics_has_no_wan_samples(isolated_wan):
    from api.metrics_exporter import build_metrics
    text = build_metrics()
    assert not any(line.startswith("naica_wan_") for line in text.splitlines())


def test_stored_latest_observation_is_read_without_probe(isolated_wan):
    wm._ensure_table()
    with db.get_conn() as c:
        for at, status, up in (("2026-01-02 00:00:00", "ok", 1), ("2026-01-01 00:00:00", "down", 0)):
            c.execute("INSERT INTO wan_probes (probed_at,site,target,operator,status,up,probe_source) VALUES (?,?,?,?,?,?,?)",
                      (at, "S1", "test", "MTN", status, up, "ping"))
    body = wm.latest_weather()
    assert body["generated_at"] == "2026-01-02 00:00:00"
    assert body["sites"][0]["links"][0]["status"] == "ok"


def test_explicit_post_probes_once(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "post.db")
    probe = Mock(return_value={"ok": True})
    monkeypatch.setattr(wm, "probe_async", probe)
    response = client().post("/api/v1/wan/probe")
    assert response.status_code == 200
    probe.assert_called_once_with()
