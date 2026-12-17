"""Watch Intelligence pipeline: ingest, canonical sources, fetch policy, read purity. Fully offline."""
import json
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica.database import db
from naica.watch import service
from tests.purity_support import forbid_network_io, logical_db_snapshot

KEV = {"catalogVersion": "2026.11.01", "dateReleased": "2026-11-01T00:00:00Z", "count": 1, "vulnerabilities": [
    {"cveID": "CVE-2024-21762", "vendorProject": "Fortinet", "product": "FortiOS", "vulnerabilityName": "FortiOS OOB write",
     "shortDescription": "x", "dateAdded": "2026-10-01", "requiredAction": "Apply updates", "dueDate": "2026-10-22"}]}
EPSS = {"data": [{"cve": "CVE-2024-21762", "epss": "0.9", "percentile": "0.99", "date": "2026-11-15"}]}


@pytest.fixture
def conn(tmp_path, monkeypatch, forbid_network_io):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "watch.db")
    db.init_db()
    db.upsert_device({"hostname": "FW1", "ip": "10.0.0.2", "site": "S1", "role": "firewall", "model": "FGT60F", "ios_version": "v7.2.5,build1517"})
    db.upsert_device({"hostname": "SW1", "ip": "10.0.0.1", "site": "S1", "role": "access", "model": "WS-C2960X-24TS-L", "ios_version": "15.2"})
    with db.get_conn() as c:
        c.execute("INSERT INTO fortigate_snapshots (hostname,site,host_ip,collected_at,ok,errors,data) VALUES (?,?,?,?,1,'[]',?)",
                  ("FW1", "S1", "10.0.0.2", "2026-11-01 00:00:00", json.dumps({"model": "FortiGate", "version": "v7.2.5"})))
        c.commit()
        yield c


def test_all_sources_seeded_disabled(conn):
    sources = {s["id"]: s for s in service.list_sources(conn)}
    assert {"cisa_kev", "first_epss", "fortinet_csaf", "fortinet_rss", "nvd", "cisco_psirt", "cisco_eox"} <= set(sources)
    assert all(s["enabled"] == 0 for s in sources.values())
    assert sources["fortinet_csaf"]["mode"] == "EXPLICIT_FETCH"


def test_ingest_is_idempotent_and_detects_change(conn):
    assert service.ingest(conn, "cisa_kev", KEV, mode="OFFLINE_IMPORT", actor="t")["new"] == 1
    again = service.ingest(conn, "cisa_kev", KEV, mode="OFFLINE_IMPORT", actor="t")
    assert (again["new"], again["changed"]) == (0, 0)
    changed = json.loads(json.dumps(KEV))
    changed["vulnerabilities"][0]["requiredAction"] = "Other"
    assert service.ingest(conn, "cisa_kev", changed, mode="OFFLINE_IMPORT", actor="t")["changed"] == 1


def test_failed_parse_leaves_items_untouched_and_is_journaled(conn):
    service.ingest(conn, "cisa_kev", KEV, mode="OFFLINE_IMPORT", actor="t")
    run = service.ingest(conn, "cisa_kev", dict(KEV, count=5), mode="OFFLINE_IMPORT", actor="t")
    assert run["status"] == "FAILED" and run["error_code"] == "kev_schema_changed"
    assert conn.execute("SELECT COUNT(*) FROM watch_items").fetchone()[0] == 1
    src = [s for s in service.list_sources(conn) if s["id"] == "cisa_kev"][0]
    assert src["last_error"] == "kev_schema_changed" and src["last_success"]


def test_kev_and_epss_alone_never_create_an_exposure(conn):
    service.ingest(conn, "cisa_kev", KEV, mode="OFFLINE_IMPORT", actor="t")
    service.ingest(conn, "first_epss", EPSS, mode="OFFLINE_IMPORT", actor="t")
    out = service.evaluate(conn)
    assert out["assessments"] == 0 and conn.execute("SELECT COUNT(*) FROM watch_assessments").fetchone()[0] == 0


def test_fetch_policy(conn):
    class R:
        def __init__(self, code=200, body=b"{}"):
            self.status_code, self._b = code, body
        def iter_content(self, n):
            yield self._b
    seen = {}
    def http(url, **kw):
        seen.update(kw, url=url)
        return R(body=b"{}")
    service.fetch_public("cisa_kev", http=http)
    assert seen["allow_redirects"] is False and seen["url"].startswith("https://www.cisa.gov/")
    with pytest.raises(service.WatchError, match="source_not_publicly_fetchable"):
        service.fetch_public("cisco_psirt", http=http)
    with pytest.raises(service.WatchError, match="epss_requires_cve_list"):
        service.fetch_public("first_epss", http=http)
    with pytest.raises(service.WatchError, match="http_503"):
        service.fetch_public("cisa_kev", http=lambda u, **k: R(503))
    with pytest.raises(service.WatchError, match="feed_too_large"):
        service.fetch_public("cisa_kev", http=lambda u, **k: R(body=b"x" * (service.MAX_FETCH_BYTES + 1)))


@pytest.fixture
def client(conn):
    from api.rest import router, require_viewer, require_admin
    app = FastAPI()
    app.include_router(router)
    who = lambda: {"username": "test", "role": "admin"}
    app.dependency_overrides[require_viewer] = who
    app.dependency_overrides[require_admin] = who
    return TestClient(app)


def test_get_overview_is_pure_and_post_import_works(client, conn):
    before = logical_db_snapshot(db.DB_PATH)
    r = client.get("/api/v1/watch/overview")
    assert r.status_code == 200 and r.json()["state"] == "NO_DATA"
    assert logical_db_snapshot(db.DB_PATH) == before
    r = client.post("/api/v1/watch/sources/cisa_kev/import", json={"payload": KEV})
    assert r.status_code == 200 and r.json()["new"] == 1
    assert client.get("/api/v1/watch/overview").json()["items"] == 1


def test_fetch_refused_when_source_disabled(client):
    assert client.post("/api/v1/watch/sources/cisa_kev/fetch").status_code == 409
    assert client.post("/api/v1/watch/sources/nope/fetch").status_code == 404
