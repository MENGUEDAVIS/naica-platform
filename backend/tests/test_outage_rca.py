"""Localisation de panne : scénario type Bonabéri (deux cœurs NET2/NET3 injoignables), honnêteté de l'incertitude."""
from datetime import datetime

from naica.analyze import outage_rca as rca

NOW = datetime(2026, 11, 16, 14, 0, 0)
FRESH, OLD = "2026-11-16 13:59:00", "2026-11-16 09:00:00"


def node(i, tier, kind, online=True, ping=FRESH):
    return {"id": i, "tier": tier, "kind": kind, "ip": "10.0.0.1", "is_online": online, "last_ping": ping}


def link(a, b, state="confirmed", stale=False):
    return {"from": a, "to": b, "evidence": {"state": state, "stale": stale}}


def campus(**down):
    """FW -> NET1/NET2/NET3 (cœurs). A1<-NET2, A2<-NET3, A3<-NET2+NET3 (double attache), A4<-NET1. AP1<-A1. SRV1<-A3."""
    up = lambda i: not down.get(i, False)
    nodes = [node("FW", 0, "firewall", up("FW")), node("NET1", 2, "core", up("NET1")), node("NET2", 2, "core", up("NET2")),
             node("NET3", 2, "core", up("NET3")), node("A1", 4, "access", up("A1")), node("A2", 4, "access", up("A2")),
             node("A3", 4, "access", up("A3")), node("A4", 4, "access", up("A4")), node("AP1", 5, "ap", up("AP1")),
             node("SRV1", 5, "server", up("SRV1"))]
    links = [link("FW", "NET1"), link("FW", "NET2"), link("FW", "NET3"), link("NET2", "A1"), link("NET3", "A2"),
             link("NET2", "A3"), link("NET3", "A3"), link("NET1", "A4"), link("A1", "AP1"), link("A3", "SRV1")]
    return {"site": "Bonaberi", "nodes": nodes, "links": links, "wan": {"state": "up"}}


def test_two_cores_down_are_one_domain_with_downstream_as_consequences():
    topo = campus(NET2=True, NET3=True, A1=True, A2=True, A3=True, AP1=True, SRV1=True)
    out = rca.analyze(topo, NOW)
    assert out["state"] == "OUTAGE"
    assert len(out["domains"]) == 1                       # A3 is cut only when BOTH cores fail -> same domain
    d = out["domains"][0]
    assert sorted(c["id"] for c in d["root_candidates"]) == ["NET2", "NET3"]
    assert d["confidence"] == "HIGH" and d["isolated_count"] == 5
    assert sorted(out["consequences"]) == ["A1", "A2", "A3", "AP1", "SRV1"]
    assert "NET2" in out["headline"] and "NET3" in out["headline"]
    assert d["alive_despite_cut"] == []


def test_single_core_down_does_not_cut_dual_homed_devices():
    out = rca.analyze(campus(NET2=True, A1=True, AP1=True), NOW)
    d = out["domains"][0]
    assert [c["id"] for c in d["root_candidates"]] == ["NET2"]
    assert d["isolated_down"] == ["A1", "AP1"]            # A3 still reaches the firewall through NET3
    assert d["alive_despite_cut"] == []


def test_alive_node_behind_a_cut_is_reported_as_evidence_gap_not_hidden():
    out = rca.analyze(campus(NET2=True, A1=False), NOW)   # A1 only hangs off NET2 yet answers ping
    assert out["domains"][0]["alive_despite_cut"] == ["A1", "AP1"]


def test_stale_ping_is_unknown_never_down_or_up():
    topo = campus()
    for n in topo["nodes"]:
        n["last_ping"] = OLD
    out = rca.analyze(topo, NOW)
    assert out["state"] == "UNKNOWN" and out["counts"]["UNKNOWN"] == 10 and out["domains"] == []


def test_console_failure_alone_is_not_an_outage():
    topo = campus()
    for n in topo["nodes"]:
        n["is_reachable"] = False                          # console unreachable but ping answers
    assert rca.analyze(topo, NOW)["state"] == "NO_OUTAGE"


def test_confidence_drops_with_stale_or_inferred_links():
    topo = campus(NET2=True, A1=True, AP1=True)
    topo["links"][1] = link("FW", "NET2", state="inferred", stale=True)
    d = rca.analyze(topo, NOW)["domains"][0]
    assert d["confidence"] == "MEDIUM" and d["link_evidence"]["stale"] == 1


def test_firewall_down_means_site_isolation():
    out = rca.analyze(campus(FW=True), NOW)
    assert out["state"] == "SITE_ISOLATED" and "FW" in out["headline"] and "up" in out["headline"]


def test_unknown_upstream_keeps_candidate_conservative():
    topo = campus(A1=True, AP1=True)
    topo["nodes"][2]["last_ping"] = OLD                    # NET2 state unknown
    out = rca.analyze(topo, NOW)
    assert [c["id"] for c in out["domains"][0]["root_candidates"]] == ["A1"]  # not blamed on an unproven upstream
    assert "NET2" in out["unverified"]


def test_single_points_of_failure_for_anticipation():
    spof = rca.single_points_of_failure(campus())
    by_id = {s["id"]: s for s in spof["spof"]}
    assert by_id["NET1"]["isolates"] == 1 and by_id["NET1"]["isolated"] == ["A4"]
    assert by_id["A3"]["isolated"] == ["SRV1"] and by_id["A1"]["isolated"] == ["AP1"]
    assert by_id["NET2"]["isolated"] == ["A1", "AP1"] and by_id["NET3"]["isolated"] == ["A2"]  # single-homed behind one core
    assert "A3" not in by_id["NET2"]["isolated"] and "A3" not in by_id["NET3"]["isolated"]       # dual-homed: survives either core
    assert spof["spof"][0]["id"] == "NET2"                                                       # ranked by blast radius


def test_chain_of_cores_blames_the_first_break_and_shadows_the_rest():
    """FW -> NET1 -> NET2 -> NET3 (daisy chain): NET2 down means NET3 is a consequence, not a second cause."""
    nodes = [node("FW", 0, "firewall"), node("NET1", 2, "core"), node("NET2", 2, "core", online=False),
             node("NET3", 2, "core", online=False), node("A1", 4, "access", online=False)]
    links = [link("FW", "NET1"), link("NET1", "NET2"), link("NET2", "NET3"), link("NET3", "A1")]
    out = rca.analyze({"site": "S", "nodes": nodes, "links": links}, NOW)
    assert [c["id"] for d in out["domains"] for c in d["root_candidates"]] == ["NET2"]
    assert sorted(out["consequences"]) == ["A1", "NET3"]


def test_device_without_any_observed_link_is_unplaced_not_a_root_cause():
    topo = campus()
    topo["nodes"].append(node("ORPHAN", 4, "access", online=False))   # no link at all
    out = rca.analyze(topo, NOW)
    assert out["state"] == "UNLOCALIZED" and out["unplaced_down"] == ["ORPHAN"] and out["domains"] == []
    topo["nodes"][2]["is_online"] = False                              # a real failure elsewhere is still localized
    out = rca.analyze(topo, NOW)
    assert out["state"] == "OUTAGE" and out["unplaced_down"] == ["ORPHAN"]
    assert all(c["id"] != "ORPHAN" for d in out["domains"] for c in d["root_candidates"])
    assert rca.single_points_of_failure(topo)["already_disconnected_from_root"] == ["ORPHAN"]


def test_outage_routes_return_analysis_and_404(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from api.rest import router, require_viewer
    import naica.site_intel as si
    topo = campus(NET2=True, A1=True, AP1=True)
    for n in topo["nodes"]:
        n["last_ping"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    monkeypatch.setattr(si, "build_site_topology", lambda site, fresh=False: topo if site == "Bonaberi" else None)
    app = FastAPI(); app.include_router(router)
    app.dependency_overrides[require_viewer] = lambda: {"username": "t", "role": "viewer"}
    c = TestClient(app)
    body = c.get("/api/v1/sites/Bonaberi/outage-analysis").json()
    assert body["state"] == "OUTAGE" and body["domains"][0]["root_candidates"][0]["id"] == "NET2"
    spof = c.get("/api/v1/sites/Bonaberi/single-points-of-failure?limit=2").json()
    assert len(spof["spof"]) == 2 and "caveat" in spof
    assert c.get("/api/v1/sites/Nope/outage-analysis").status_code == 404
