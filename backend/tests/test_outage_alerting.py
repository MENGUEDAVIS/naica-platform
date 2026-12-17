"""Alerte de panne localisée : confirmation, titre stable, escalade, clôture, faux positifs, mesure inconnue, intermittence."""
from datetime import datetime, timedelta
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica import outage_alerting as oa
from naica.database import db
from naica.persistence.repositories.outage_tracker import OutageTrackerRepository
from naica.persistence.repositories.state_history import StateHistoryRepository
from tests.test_outage_rca import campus, node, link, FRESH, OLD, NOW

T0 = datetime(2026, 11, 16, 14, 0, 0)
HOSTS = ["FW", "NET1", "NET2", "NET3", "A1", "A2", "A3", "A4", "AP1", "SRV1"]
CFG = {**oa.DEFAULTS}


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "out.db")
    db.init_db()
    for i, h in enumerate(HOSTS):
        did = db.upsert_device({"hostname": h, "ip": "10.0.0.%d" % (i + 1), "site": "Bonaberi", "role": "core" if h.startswith("NET") else "access"})
        db.insert_config(did, "hostname " + h)                      # collected at least once: proof of life, so a tier-based alert is legitimate
    state = {"down": set(), "stale": False}

    def topo(site):
        t = campus(**{h: True for h in state["down"]})
        for n in t["nodes"]:
            n["last_ping"] = OLD if state["stale"] else FRESH
        return t

    def cycle(minutes, down=(), stale=False):
        state["down"], state["stale"] = set(down), stale
        for h in HOSTS:
            db.set_device_ping_result(h, h not in state["down"])
        return oa.evaluate(now=T0 + timedelta(minutes=minutes), cfg=CFG, topology_fn=topo)

    return cycle


def alerts(type_=None):
    with db.get_conn() as c:
        q = "SELECT id, alert_type, severity, title, description, is_acked, device_id FROM alerts"
        rows = [dict(r) for r in c.execute(q + (" WHERE alert_type=?" if type_ else ""), (type_,) if type_ else ())]
    return rows


def test_alert_only_after_confirmation_with_stable_title_and_dedup(world):
    down = ["NET2", "A1", "AP1"]
    assert world(0, down)["alerts_opened"] == 0 and alerts(oa.OUTAGE_TYPE) == []     # first cycle: just tracking
    r = world(2, down)
    assert r["alerts_opened"] == 1
    [a] = alerts(oa.OUTAGE_TYPE)
    assert a["title"] == "Panne localisée sur Bonaberi : NET2" and a["severity"] == "HAUTE"   # core-like -> HAUTE
    assert "Cause(s) probable(s) : NET2" in a["description"] and "outage-analysis" in a["description"]
    assert a["device_id"] == db.get_device_by_hostname("NET2")["id"]
    world(4, down); world(6, down)
    assert len(alerts(oa.OUTAGE_TYPE)) == 1                                           # no spam on later cycles


def test_escalation_replaces_the_open_alert_immediately_without_a_false_recovery(world):
    first = ["NET2", "A1", "AP1"]
    world(0, first); world(2, first)
    [old] = alerts(oa.OUTAGE_TYPE)
    r = world(4, ["NET2", "NET3", "A1", "A2", "A3", "AP1", "SRV1"])        # NET3 falls too: one bigger incident
    assert r["escalated"] == 1 and r["alerts_opened"] == 1                  # no second confirmation wait
    [only] = alerts(oa.OUTAGE_TYPE)                                          # same primary device: legacy dedup merges into ONE alert
    assert only["id"] == old["id"] and only["is_acked"] == 0                 # ...which must stay OPEN (never acked by the swap)
    assert only["title"] == "Panne localisée sur Bonaberi : NET2, NET3" and "NET3" in only["description"]
    assert alerts(oa.RECOVERY_TYPE) == []                                    # superseded is not "recovered"
    assert r["tracking"] == 1


def test_partial_recovery_replaces_the_alert_too(world):
    both = ["NET2", "NET3", "A1", "A2", "A3", "AP1", "SRV1"]
    world(0, both); world(2, both)
    r = world(4, ["NET2", "A1", "AP1"])                                      # NET3 is back
    assert r["escalated"] == 1
    open_titles = [a["title"] for a in alerts(oa.OUTAGE_TYPE) if not a["is_acked"]]
    assert open_titles == ["Panne localisée sur Bonaberi : NET2"] and alerts(oa.RECOVERY_TYPE) == []


def test_escalation_with_a_different_primary_device_acks_the_old_alert(world):
    world(0, ["NET3", "A2"]); world(2, ["NET3", "A2"])
    [old] = alerts(oa.OUTAGE_TYPE)
    assert old["title"].endswith("NET3")
    world(4, ["NET2", "NET3", "A1", "A2", "A3", "AP1", "SRV1"])              # primary becomes NET2 -> separate alert row
    rows = {a["title"]: a for a in alerts(oa.OUTAGE_TYPE)}
    assert rows["Panne localisée sur Bonaberi : NET3"]["is_acked"] == 1
    assert rows["Panne localisée sur Bonaberi : NET2, NET3"]["is_acked"] == 0
    assert alerts(oa.RECOVERY_TYPE) == []


def test_recovery_acks_the_alert_and_opens_a_recovery_notice(world):
    down = ["NET2", "A1", "AP1"]
    world(0, down); world(2, down)
    assert world(4)["recovered"] == 0                                                # one clear cycle is not enough
    r = world(6)
    assert r["recovered"] == 1 and r["tracking"] == 0
    [a] = alerts(oa.OUTAGE_TYPE)
    assert a["is_acked"] == 1
    [rec] = alerts(oa.RECOVERY_TYPE)
    assert rec["severity"] == "BASSE" and "Rétabli sur Bonaberi" in rec["title"]


def test_outage_that_clears_before_confirmation_never_alerts(world):
    world(0, ["NET2", "A1", "AP1"])
    world(2); r = world(4)
    assert r["false_alarms_avoided"] == 1 and alerts() == [] and r["tracking"] == 0


def test_unknown_measurement_does_not_close_an_open_outage(world):
    down = ["NET2", "A1", "AP1"]
    world(0, down); world(2, down)
    for m in (4, 6, 8):
        r = world(m, down, stale=True)                  # pings too old: we can neither confirm nor deny
        assert r["recovered"] == 0
    assert alerts(oa.OUTAGE_TYPE)[0]["is_acked"] == 0 and alerts(oa.RECOVERY_TYPE) == []


def test_lone_access_switch_does_not_alert_but_a_lone_core_does(world):
    world(0, ["A4"]); r = world(2, ["A4"])
    assert r["alerts_opened"] == 0 and alerts(oa.OUTAGE_TYPE) == []                  # one leaf, nothing isolated
    world(4, ["NET1", "A4"]); r = world(6, ["NET1", "A4"])
    assert r["alerts_opened"] == 1


def test_site_isolation_is_critical(world):
    down = ["FW", "NET1", "NET2", "NET3", "A1", "A2", "A3", "A4", "AP1", "SRV1"]
    world(0, down); world(2, down)
    assert alerts(oa.OUTAGE_TYPE)[0]["severity"] == "CRITIQUE"


def test_flapping_device_gets_its_own_alert_immediately(world):
    repo = StateHistoryRepository()
    host = db.get_device_by_hostname("NET2")
    for i, up in enumerate([False, True, False, True, False]):
        repo.record_transitions([{"device_id": host["id"], "hostname": "NET2", "site": "Bonaberi", "is_online": up,
                                  "previous_online": None if i == 0 else (not up)}], now=(T0 - timedelta(minutes=30 - i)).strftime("%Y-%m-%d %H:%M:%S"))
    r = world(0)                                         # everything currently answers: only the flapping signal
    assert r["alerts_opened"] == 1
    [a] = alerts(oa.FLAP_TYPE)
    assert a["title"] == "Équipement instable sur Bonaberi : NET2" and "state-history" in a["description"]
    assert world(2)["alerts_opened"] == 0 and len(alerts(oa.FLAP_TYPE)) == 1


def test_disabled_does_nothing(world, monkeypatch):
    CFG["enabled"] = False
    try:
        r = world(0, ["NET2", "A1", "AP1"])
        assert r["enabled"] is False and alerts() == []
    finally:
        CFG["enabled"] = True


def test_failure_in_alerting_cannot_break_the_ping_cycle(world, monkeypatch):
    import main
    monkeypatch.setattr("naica.outage_alerting.evaluate", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    from naica.collect import ping_checker
    monkeypatch.setattr(ping_checker, "ping_ip", lambda ip, **k: {"up": True, "latency_ms": 1.0})
    main.job_ping_all()                                   # must not raise


def test_alert_type_is_accepted_by_the_canonical_projection(world):
    from naica.operational import legacy_adapter
    down = ["NET2", "A1", "AP1"]
    world(0, down); world(2, down)
    legacy_adapter.ingest_legacy_alerts()
    with db.get_conn() as c:
        rows = c.execute("SELECT status FROM operational_alerts WHERE evidence_payload_json LIKE '%site_outage%'").fetchall()
    assert len(rows) == 1


def test_active_outages_route(world):
    from api.rest import router, require_viewer
    app = FastAPI(); app.include_router(router)
    app.dependency_overrides[require_viewer] = lambda: {"username": "t", "role": "viewer"}
    c = TestClient(app)
    assert c.get("/api/v1/outages/active").json()["state"] == "NO_DATA"
    world(0, ["NET2", "A1", "AP1"])
    body = c.get("/api/v1/outages/active").json()
    assert body["count"] == 1 and body["outages"][0]["confirmed"] is False
    world(2, ["NET2", "A1", "AP1"])
    assert c.get("/api/v1/outages/active?site=Bonaberi").json()["outages"][0]["confirmed"] is True


# ---------------------------------------------------------------- vantage sanity (NAICA's own connectivity)
@pytest.fixture
def fleet(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "fleet.db")
    db.init_db()
    hosts = []
    for s in ("S1", "S2", "S3", "S4"):
        for i in range(4):
            h = "%s-SW%d" % (s, i)
            db.upsert_device({"hostname": h, "ip": "10.%d.0.%d" % (len(hosts), i + 1), "site": s, "role": "core" if i == 0 else "access"})
            hosts.append((h, s))

    def cycle(minutes, down_hosts):
        for h, _ in hosts:
            db.set_device_ping_result(h, h not in down_hosts)
        return oa.evaluate(now=datetime.now() + timedelta(minutes=minutes), cfg=CFG,
                           topology_fn=lambda site: pytest.fail("per-site analysis must not run while the vantage is suspect"))
    return cycle, [h for h, _ in hosts]


def test_fleet_wide_loss_is_one_vantage_alert_not_one_per_site(fleet):
    cycle, hosts = fleet
    assert cycle(0, set(hosts))["vantage_suspect"] is True and alerts(oa.VANTAGE_TYPE) == []     # confirmation first
    r = cycle(2, set(hosts))
    assert r["alerts_opened"] == 1 and alerts(oa.OUTAGE_TYPE) == []
    [a] = alerts(oa.VANTAGE_TYPE)
    assert a["severity"] == "HAUTE" and a["device_id"] is None and "serveur NAICA" in a["description"]
    assert cycle(4, set(hosts))["alerts_opened"] == 0 and len(alerts(oa.VANTAGE_TYPE)) == 1


def test_vantage_recovery_acks_and_resumes_per_site_analysis(fleet):
    cycle, hosts = fleet
    cycle(0, set(hosts)); cycle(2, set(hosts))
    assert cycle(4, set()).get("vantage_suspect") is None and alerts(oa.VANTAGE_TYPE)[0]["is_acked"] == 0   # one clear cycle is not enough
    r = cycle(6, set())
    assert r["recovered"] == 1 and alerts(oa.VANTAGE_TYPE)[0]["is_acked"] == 1
    assert [x["title"] for x in alerts(oa.RECOVERY_TYPE)] == ["Visibilité rétablie depuis le serveur NAICA"]
    assert r["tracking"] == 0


def test_a_real_two_site_outage_is_not_mistaken_for_a_lost_vantage(fleet):
    _, hosts = fleet
    two_sites = {h for h in hosts if h.startswith(("S1", "S2"))}                                       # 50% down, only 2 sites
    for h in hosts:
        db.set_device_ping_result(h, h not in two_sites)
    r = oa.evaluate(now=datetime.now(), cfg=CFG, topology_fn=lambda site: None)
    assert "vantage_suspect" not in r and alerts(oa.VANTAGE_TYPE) == []


def test_one_site_down_does_not_trigger_the_vantage_guard(fleet):
    cycle, hosts = fleet
    for h in hosts:
        db.set_device_ping_result(h, not h.startswith("S1"))
    r = oa.evaluate(now=datetime.now(), cfg=CFG, topology_fn=lambda site: None)
    assert "vantage_suspect" not in r


def test_vantage_alert_is_routed_by_a_default_policy():
    from naica.notify.default_policies import VANTAGE_POLICY, MIGRATIONS
    assert VANTAGE_POLICY["scope_value"] == "legacy_vantage_lost" and VANTAGE_POLICY["allow_quiet_hours_override"] == 1
    assert len(MIGRATIONS) == 2 and "default-vantage-lost" in MIGRATIONS[1]


# ---------------------------------------------------------------- found by the live validation on the real network
def _topology_with_alive_behind(down_candidate="CAND", tier=4):
    """FW -> UPSTREAM -> CAND -> 6 leaves. CAND is down and so are none of the leaves: they answer ping (a path we never observed)."""
    nodes = [node("FW", 0, "firewall"), node("UP", 3, "access"), node(down_candidate, tier, "access", online=False)]
    links = [link("FW", "UP"), link("UP", down_candidate)]
    for i in range(6):
        nodes.append(node("L%d" % i, 5, "ap"))                      # all UP
        links.append(link(down_candidate, "L%d" % i))
    return {"site": "Bonaberi", "nodes": nodes, "links": links, "wan": {"state": "up"}}


def test_nodes_that_answer_ping_are_not_counted_as_isolated():
    from naica.analyze import outage_rca as rca
    out = rca.analyze(_topology_with_alive_behind(), NOW)
    d = out["domains"][0]
    assert d["isolated_count"] == 6 and len(d["alive_despite_cut"]) == 6          # the topology says cut...
    assert d["effective_isolated_count"] == 0                                      # ...but they answer: nothing is actually isolated
    assert "0 équipement" in out["headline"] and "hors ceux qui répondent" in out["headline"]


def test_alert_severity_and_text_use_the_effective_impact_not_the_structural_one(world):
    cfg = {**oa.DEFAULTS, "min_isolated": 2}
    topo = _topology_with_alive_behind()
    res = oa.analyze(topo, NOW)
    assert oa._items_for_site("Bonaberi", res, cfg, ever_seen={"CAND"}) == []     # tier 4, effective impact 0 < min_isolated: no alert
    # same structure but 3 leaves really unreachable (UNKNOWN counts as unverified): impact 3 -> a MOYENNE alert, with the discrepancy explained
    for n in topo["nodes"]:
        if n["id"] in ("L0", "L1", "L2"):
            n["is_online"], n["last_ping"] = None, None
    items = oa._items_for_site("Bonaberi", oa.analyze(topo, NOW), cfg, ever_seen={"CAND"})
    assert len(items) == 1 and items[0]["severity"] == "MOYENNE"
    assert "3 répondent au ping" in items[0]["description"] and "ne sont pas comptés" in items[0]["description"]


def test_a_core_level_device_never_seen_alive_does_not_alert_by_its_tier_alone():
    """The Yaoundé case: a distribution-level switch that is down, isolates nothing and never had a config or a last_seen."""
    topo = {"site": "Yaounde", "nodes": [node("FW", 0, "firewall"), node("PHANTOM", 3, "distribution", online=False)], "links": [link("FW", "PHANTOM")], "wan": {}}
    res = oa.analyze(topo, NOW)
    assert res["state"] == "OUTAGE" and res["domains"][0]["effective_isolated_count"] == 0
    assert oa._items_for_site("Yaounde", res, {**oa.DEFAULTS}, ever_seen=set()) == []                       # never seen alive: no alert
    [item] = oa._items_for_site("Yaounde", res, {**oa.DEFAULTS}, ever_seen={"PHANTOM"})                      # a real distribution switch that died
    assert item["severity"] == "HAUTE"


def test_last_seen_is_not_proof_of_life_only_a_config_an_identity_or_an_up_event_is(world):
    """The collector writes devices.last_seen BEFORE connecting and after a failure: it records an attempt, never a sighting."""
    db.upsert_device({"hostname": "GHOST", "ip": "10.0.9.9", "site": "Yaounde", "role": "distribution", "last_seen": "2026-11-04 13:15:50"})
    assert "GHOST" not in oa._ever_seen_alive(db)
    assert {"NET2", "A1"} <= oa._ever_seen_alive(db)                               # the fixture devices have a stored config
    host = db.get_device_by_hostname("GHOST")
    StateHistoryRepository().record_transitions([{"device_id": host["id"], "hostname": "GHOST", "site": "Yaounde", "is_online": True, "previous_online": None}])
    assert "GHOST" in oa._ever_seen_alive(db)                                       # an UP event in the journal is proof
