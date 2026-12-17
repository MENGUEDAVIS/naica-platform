"""Dérive d'inventaire : détecter, corriger seulement le sûr, proposer le reste, notifier, ne jamais supprimer."""
import json
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica import inventory_drift as drift
from naica.database import db
from naica.persistence.repositories.inventory_drift import InventoryDriftRepository, OPEN, AUTO_APPLIED, DISMISSED, RESOLVED


def node(i, kind="access", known=True, ip="10.0.0.9", inv=None, obs=None, degree=1, platform=None):
    return {"id": i, "kind": kind, "known": known, "ip": ip, "inventory_name": inv or (i if known else None),
            "observed_hostname": obs or i, "degree": degree, "platform": platform}


def dev(id, host, site="S1", ip=None, protocol="telnet", role="access", **kw):
    return {"id": id, "hostname": host, "site": site, "ip": ip or "10.0.0.%d" % id, "protocol": protocol, "role": role,
            "model": None, "ios_version": None, "serial": None, "last_seen": None, "is_online": 0, **kw}


# ------------------------------------------------------------------ détection pure
def test_detect_classifies_each_drift_kind():
    topo = {"S1": {"nodes": [
        node("NEWSW", known=False, ip="10.0.0.50", platform="cisco C1000-8T-2G-L", kind="unknown"),
        node("AP1", kind="ap", known=False), node("AP2", kind="ap", known=False),
        node("OLD1", inv="OLD1", obs="NEW1"), node("CLASH", known=False, ip="10.0.0.1")]}}
    devices = [dev(1, "SW1"), dev(2, "OLD1"), dev(3, "GHOST", ip="10.0.0.3")]
    fg = {}
    found = {(f["kind"], f["subject"]): f for f in drift.detect(topo, devices, fg, set(), {"old1"})}
    add = found[("UNREGISTERED_DEVICE", "NEWSW")]
    assert add["auto"] and add["action"]["protocol"] == "none" and add["action"]["model"] == "C1000-8T-2G-L"
    assert found[("UNREGISTERED_AP_GROUP", "S1")]["details"]["count"] == 2 and not found[("UNREGISTERED_AP_GROUP", "S1")]["auto"]
    ren = found[("HOSTNAME_MISMATCH", "OLD1")]
    assert not ren["auto"] and ren["details"]["declared_in_inventory_yaml"] is True
    assert found[("IP_CONFLICT", "CLASH")]["details"]["inventoried_as"] == "SW1"
    assert not found[("SUSPECTED_PHANTOM", "GHOST")]["auto"]


def test_device_outside_the_known_site_ranges_is_proposed_never_auto_added():
    topo = {"S1": {"nodes": [node("DEFAULTIP", known=False, ip="192.168.10.102", kind="unknown"),
                             node("INRANGE", known=False, ip="10.0.0.60", kind="unknown")]}}
    found = {f["subject"]: f for f in drift.detect(topo, [dev(1, "SW1")], {}, set(), None)}
    assert found["INRANGE"]["auto"] is True
    assert found["DEFAULTIP"]["auto"] is False and "hors des plages" in found["DEFAULTIP"]["title"]
    assert found["DEFAULTIP"]["details"]["ip_in_known_site_range"] is False


def test_phantom_needs_every_proof_and_servers_or_monitored_only_are_exempt():
    devices = [dev(1, "A"), dev(2, "HASCFG"), dev(3, "ATTEMPTED", last_seen="2026-01-01"), dev(4, "SRV", role="server"),
               dev(5, "PINGONLY", protocol="none"), dev(6, "LINKED")]
    topo = {"S1": {"nodes": [node("LINKED", degree=2)]}}
    ghosts = [f["subject"] for f in drift.detect(topo, devices, {}, {2}, None) if f["kind"] == "SUSPECTED_PHANTOM"]
    # ATTEMPTED has a last_seen but no config, no ping answer and no neighbor: last_seen only records a collection ATTEMPT
    assert ghosts == ["A", "ATTEMPTED"]


def test_fortigate_backfill_is_automatic_and_only_for_real_differences():
    devices = [dev(1, "FGT-X", protocol="none", role="firewall", model="FortiGate", ios_version="v7.4.9")]
    snap = {"FGT-X": {"model": "FortiGate", "version": "v7.4.9", "serial": "FG101F123"}}
    f = [x for x in drift.detect({}, devices, snap, set(), None)]
    assert [x["kind"] for x in f] == ["FIELD_BACKFILL"] and list(f[0]["action"]["fields"]) == ["serial"]
    assert drift.detect({}, [dict(devices[0], serial="FG101F123")], snap, set(), None) == []


# ------------------------------------------------------------------ dépôt : contrat SQLite / PostgreSQL
import os
import sqlalchemy as sa
from naica.persistence import engine as eng

PG_URL = os.environ.get("NAICA_PG_TEST_URL")


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set"))])
def drift_repo(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        monkeypatch.setattr(db, "DB_PATH", tmp_path / "dr.db")
        db.init_db()
        return InventoryDriftRepository(eng.sqlite_engine(db.DB_PATH))
    engine = eng.postgres_engine(PG_URL)
    with engine.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE"))
        c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(engine)
    return InventoryDriftRepository(engine)


def _f(fp="K|S|x|1", sev="warning"):
    return {"fingerprint": fp, "kind": "K", "site": "S", "subject": "x", "severity": sev, "title": "t", "details": {"n": 1}, "action": {"type": "a"}}


def test_repo_upsert_is_idempotent_and_statuses_follow_the_rules(drift_repo):
    r = drift_repo
    fid, created = r.upsert_finding(_f(), now="2026-01-01 00:00:00")
    assert created and r.upsert_finding(_f(), now="2026-01-02 00:00:00") == (fid, False)
    assert r.get(fid)["last_seen_at"] == "2026-01-02 00:00:00" and r.get(fid)["action"] == {"type": "a"}
    assert r.resolve_missing([]) == 1 and r.get(fid)["status"] == RESOLVED
    assert r.upsert_finding(_f())[1] is False and r.get(fid)["status"] == OPEN        # condition came back: reopened
    r.set_status(fid, DISMISSED, "me", details_patch={"why": "ok"})
    r.upsert_finding(_f())
    assert r.get(fid)["status"] == DISMISSED and r.get(fid)["details"]["why"] == "ok"  # never reopened by a scan
    assert r.resolve_missing([]) == 0
    r.upsert_finding(_f("K|S|y|1", "high"))
    assert [x["severity"] for x in r.list()] == ["high", "warning"]


# ------------------------------------------------------------------ service sur base jetable
@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "drift.db")
    db.init_db()
    db.upsert_device({"hostname": "FGT-X", "ip": "10.0.0.254", "site": "S1", "role": "firewall", "protocol": "none"})
    db.upsert_device({"hostname": "OLD1", "ip": "10.0.0.20", "site": "S1", "role": "access"})
    db.upsert_device({"hostname": "GHOST", "ip": "10.0.0.30", "site": "S1", "role": "access"})
    with db.get_conn() as c:
        c.execute("INSERT INTO fortigate_snapshots (hostname,site,host_ip,collected_at,ok,errors,data) VALUES (?,?,?,?,1,'[]',?)",
                  ("FGT-X", "S1", "10.0.0.254", "2026-11-01 00:00:00", json.dumps({"model": "FortiGate", "version": "v7.4.9", "serial": "FG1"})))
    state = {"nodes": [node("NEWSW", known=False, ip="10.0.0.50", platform="cisco C1000-8T-2G-L", kind="unknown"),
                       node("OLD1", inv="OLD1", obs="NEW1"), node("AP1", kind="ap", known=False)]}
    import naica.site_intel as si
    monkeypatch.setattr(si, "build_site_topology", lambda site, fresh=False: {"site": site, "nodes": state["nodes"], "links": []})
    monkeypatch.setattr(drift, "_yaml_hostnames", lambda: set())          # nothing declared in yaml: renames are applicable
    return state


def test_scan_applies_only_the_safe_classes_and_notifies(world):
    r = drift.scan()
    assert r["auto_applied"] == 2 and r["created"] >= 4
    fgt = db.get_device_by_hostname("FGT-X")
    assert (fgt["model"], fgt["ios_version"], fgt["serial"]) == ("FortiGate", "v7.4.9", "FG1")
    assert fgt["protocol"] == "none"                                     # never flipped back to the telnet default
    new = db.get_device_by_hostname("NEWSW")
    assert new["protocol"] == "none" and new["model"] == "C1000-8T-2G-L" and "Ajouté automatiquement" in new["note"]
    assert db.get_device_by_hostname("OLD1") and db.get_device_by_hostname("GHOST")   # proposals changed nothing
    repo = InventoryDriftRepository()
    by_kind = {f["kind"]: f for f in repo.list()}
    assert by_kind["UNREGISTERED_DEVICE"]["status"] == AUTO_APPLIED
    assert by_kind["UNREGISTERED_DEVICE"]["details"]["auto_result"] == {"added": "NEWSW"}
    assert by_kind["HOSTNAME_MISMATCH"]["status"] == OPEN and by_kind["SUSPECTED_PHANTOM"]["status"] == OPEN
    with db.get_conn() as c:
        alerts = c.execute("SELECT title FROM alerts WHERE alert_type='inventory_drift'").fetchall()
    assert len(alerts) >= 3 and not any("AP" in a[0] and "borne" in a[0] for a in alerts)   # info-only group: no alert


def test_scan_is_idempotent_and_never_notifies_twice(world):
    drift.scan()
    with db.get_conn() as c:
        before = c.execute("SELECT COUNT(*) FROM alerts WHERE alert_type='inventory_drift'").fetchone()[0]
    again = drift.scan()
    assert again["created"] == 0 and again["auto_applied"] == 0 and again["notified"] == 0
    with db.get_conn() as c:
        assert c.execute("SELECT COUNT(*) FROM alerts WHERE alert_type='inventory_drift'").fetchone()[0] == before


def test_kill_switch_turns_everything_into_proposals(world):
    r = drift.scan(auto_apply=False)
    assert r["auto_applied"] == 0 and db.get_device_by_hostname("NEWSW") is None
    assert db.get_device_by_hostname("FGT-X")["model"] is None
    pending = [f for f in InventoryDriftRepository().list(OPEN) if f["kind"] == "UNREGISTERED_DEVICE"][0]
    assert drift.apply_proposal(pending["id"], "admin")["added"] == "NEWSW"      # explicit admin apply still works


def test_dismissed_is_never_reopened_and_vanished_findings_resolve(world):
    drift.scan()
    repo = InventoryDriftRepository()
    ghost = [f for f in repo.list() if f["kind"] == "SUSPECTED_PHANTOM"][0]
    assert drift.dismiss(ghost["id"], "admin")
    world["nodes"][:] = [n for n in world["nodes"] if n["id"] != "OLD1"] + [node("OLD1")]   # name fixed on the device
    r = drift.scan()
    assert r["resolved"] >= 1 and repo.get(ghost["id"])["status"] == DISMISSED
    assert [f for f in repo.list() if f["kind"] == "HOSTNAME_MISMATCH"][0]["status"] == RESOLVED


def test_rename_is_applied_only_when_yaml_does_not_declare_the_old_name(world, monkeypatch):
    drift.scan()
    f = [x for x in InventoryDriftRepository().list() if x["kind"] == "HOSTNAME_MISMATCH"][0]
    assert f["details"]["declared_in_inventory_yaml"] is False
    assert drift.apply_proposal(f["id"], "admin")["new"] == "NEW1" and db.get_device_by_hostname("NEW1")
    # yaml declares the old name: refused (it would be recreated at the next collection)
    db.upsert_device({"hostname": "Y1", "ip": "10.0.0.77", "site": "S1", "role": "access"})
    world["nodes"].append(node("Y1", inv="Y1", obs="Y1-NEW"))
    monkeypatch.setattr(drift, "_yaml_hostnames", lambda: {"y1"})
    drift.scan()
    y = [x for x in InventoryDriftRepository().list(OPEN) if x["subject"] == "Y1"][0]
    with pytest.raises(ValueError, match="inventory_yaml_declares_old_name"):
        drift.apply_proposal(y["id"], "admin")


def test_phantom_and_groups_are_manual_only_and_nothing_is_ever_deleted(world):
    drift.scan()
    before = {d["hostname"] for d in db.list_devices()}
    for f in InventoryDriftRepository().list(OPEN):
        if f["kind"] in ("SUSPECTED_PHANTOM", "UNREGISTERED_AP_GROUP"):
            with pytest.raises(ValueError, match="manual_only"):
                drift.apply_proposal(f["id"], "admin")
    assert before <= {d["hostname"] for d in db.list_devices()}


def test_unreadable_yaml_means_rename_is_not_applicable(world, monkeypatch):
    monkeypatch.setattr(drift, "_yaml_hostnames", lambda: None)
    drift.scan()
    f = [x for x in InventoryDriftRepository().list() if x["kind"] == "HOSTNAME_MISMATCH"][0]
    with pytest.raises(ValueError, match="inventory_yaml_declares_old_name"):
        drift.apply_proposal(f["id"], "admin")        # cannot prove it is safe -> refuse


def test_auto_added_device_is_never_collected(world):
    drift.scan()
    from naica.collect.config_collector import ConfigCollector
    called = []
    c = ConfigCollector.__new__(ConfigCollector)
    c._log = lambda *a, **k: called.append(a)
    res = ConfigCollector.collect_device(c, "NEWSW")
    assert res["skipped"] is True                      # protocol 'none': no login attempt, no credential use


def test_routes_list_scan_apply_dismiss(world):
    from api.rest import router, require_viewer, require_admin
    app = FastAPI(); app.include_router(router)
    who = lambda: {"username": "admin", "role": "admin"}
    app.dependency_overrides[require_viewer] = who; app.dependency_overrides[require_admin] = who
    c = TestClient(app)
    assert c.get("/api/v1/inventory/drift").json()["state"] == "NO_DATA"
    assert c.post("/api/v1/inventory/drift/scan").json()["auto_applied"] == 2
    body = c.get("/api/v1/inventory/drift?status=open").json()
    assert body["count"] >= 2 and all(f["status"] == "OPEN" for f in body["findings"])
    ghost = [f for f in body["findings"] if f["kind"] == "SUSPECTED_PHANTOM"][0]
    assert c.post("/api/v1/inventory/drift/%d/apply" % ghost["id"]).status_code == 409
    assert c.post("/api/v1/inventory/drift/%d/dismiss" % ghost["id"]).json()["status"] == "DISMISSED"
    assert c.post("/api/v1/inventory/drift/99999/dismiss").status_code == 404
