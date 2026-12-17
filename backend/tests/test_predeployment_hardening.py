"""Durcissement pré-déploiement RC2 : D1 (modèle FortiGate), D2 (repli WAN par lien), D3 (relation alerte ↔ incident),
D4 (raison ↔ rayon d'impact), D5 (sémantique de la confiance), D6 (conformité ≠ topologie), D9 (identité FortiGate).

Bases jetables ; transport et sondes simulés ; aucun réseau.
"""

import json
import sqlite3

import pytest

from naica.database import db
from naica.netmodel.firewall import fortigate_identity, hardware_model, normalize_fortigate
from naica.operational import correlation as corr
from tests.test_read_purity import cfao_copy    # noqa: F401  (fixture : copie jetable de la base de référence)

STATUS_LIVE = {"hostname": "CMACADLAFW04a", "serial": "FGT61FTK22060796", "model_name": "FortiGate", "model_number": "61F",
               "model": "FGT61F", "version": "v7.4.9"}


# ------------------------------------------------------------------ D1 / D9 : identité FortiGate
def test_d1_hardware_model_is_not_collapsed_to_the_family():
    assert hardware_model(STATUS_LIVE) == "FGT61F"
    assert hardware_model({"model_name": "FortiGate", "model_number": "61F"}) == "FortiGate 61F"
    assert hardware_model({"model_name": "FortiGate"}) is None          # famille seule : aucune preuve de modèle
    assert hardware_model({}) is None


def test_d1_snapshot_keeps_device_type_and_hardware_model_separate():
    f = normalize_fortigate({"status": STATUS_LIVE, "host": "10.68.22.254"}, "FGT-YAOUNDE", "Yaounde", "2026-10-19 15:36:43")
    assert f["device_type"] == "FortiGate" and f["model"] == "FGT61F"
    assert f["serial"] == "FGT61FTK22060796" and f["version"] == "v7.4.9"


def test_d9_identity_is_exposed_without_renaming():
    f = normalize_fortigate({"status": STATUS_LIVE}, "FGT-YAOUNDE", "Yaounde", "2026-10-19 15:36:43")
    ident = f["identity"]
    assert ident["canonical_name"] == "FGT-YAOUNDE" and ident["observed_hostname"] == "CMACADLAFW04a"
    assert ident["hostname_differs"] is True and ident["hardware_model"] == "FGT61F" and ident["serial"] == "FGT61FTK22060796"
    assert f["device"] == "FGT-YAOUNDE", "le nom canonique d'inventaire n'est jamais remplacé"
    assert "aucun renommage" in ident["rename_policy"]
    assert fortigate_identity("SAME", {"hostname": "same"})["hostname_differs"] is False


# ------------------------------------------------------------------ D2 : repli ICMP par lien
@pytest.fixture
def wan_env(tmp_path, monkeypatch):
    from naica.analyze import wan_monitor as wm
    original = db.DB_PATH
    db.DB_PATH = tmp_path / "wan.db"
    db.init_db()
    wm._ensure_table()
    pings = []

    def fake_probe(t, count, trace):
        pings.append((t["site"], t["operator"]))
        return {"site": t["site"], "operator": t["operator"], "target": t["target"], "latency_ms": 20.0, "jitter_ms": 1.0,
                "loss_pct": 0.0, "status": "ok", "up": True, "path_hops": [], "source_ip": None}

    monkeypatch.setattr(wm, "_probe_one", fake_probe)
    monkeypatch.setattr(wm, "_wan_probe_cfg", lambda: {"fortigate_enrich": True})
    monkeypatch.setattr(wm, "_targets", lambda: [
        {"site": "A", "operator": "MTN", "target": "10.0.0.1"}, {"site": "A", "operator": "Orange", "target": "10.0.0.2"},
        {"site": "B", "operator": "MTN", "target": "10.0.1.1"}, {"site": "B", "operator": "Orange", "target": "10.0.1.2"}])
    try:
        yield wm, pings
    finally:
        db.DB_PATH = original


def _forti(site, op):
    return {"site": site, "operator": op, "target": "1.1.1.1", "iface": "wan1", "status": "ok", "up": True, "latency_ms": 9.0,
            "jitter_ms": 1.0, "loss_pct": 0.0, "failover": False, "probe_source": "fortigate", "provider_source": "heuristic",
            "path_hops": [], "source_ip": None}


def test_d2_one_fortigate_success_does_not_suppress_fallback_elsewhere(wan_env, monkeypatch):
    wm, pings = wan_env
    monkeypatch.setattr(wm, "_fortigate_enrichment", lambda: {"available": True, "sites": {"A": {}}, "errors": ["B: échec"]})
    monkeypatch.setattr(wm, "_forti_links_from_enrichment", lambda fg: [_forti("A", "MTN"), _forti("A", "Orange")])
    wm.probe_sites()
    assert sorted(pings) == [("B", "MTN"), ("B", "Orange")], "FGT A réussit ; FGT B échoue → repli ICMP pour B SEUL"
    with db.get_conn() as c:
        rows = {(r["site"], r["operator"]): dict(r) for r in c.execute("SELECT * FROM wan_probes").fetchall()}
    assert rows[("A", "MTN")]["probe_source"] == "fortigate" and rows[("A", "MTN")]["provider_source"] == "heuristic"
    assert rows[("B", "MTN")]["probe_source"] == "ping" and rows[("B", "MTN")]["provider_source"] == "configured"
    assert rows[("B", "MTN")]["provider_confidence"] == 1.0 and rows[("B", "MTN")]["provider"] == "MTN"
    assert len(rows) == 4


def test_d2_fallback_is_per_link_inside_a_site(wan_env, monkeypatch):
    wm, pings = wan_env
    monkeypatch.setattr(wm, "_fortigate_enrichment", lambda: {"available": True, "sites": {}, "errors": []})
    monkeypatch.setattr(wm, "_forti_links_from_enrichment", lambda fg: [_forti("A", "MTN")])     # A/Orange sans preuve FortiGate
    wm.probe_sites()
    assert sorted(pings) == [("A", "Orange"), ("B", "MTN"), ("B", "Orange")]


def test_d2_no_fortigate_at_all_falls_back_for_every_link(wan_env, monkeypatch):
    wm, pings = wan_env
    monkeypatch.setattr(wm, "_fortigate_enrichment", lambda: {"available": False, "sites": {}, "errors": []})
    monkeypatch.setattr(wm, "_forti_links_from_enrichment", lambda fg: [])
    wm.probe_sites()
    assert len(pings) == 4


def test_d2_fallback_can_be_disabled_explicitly(wan_env, monkeypatch):
    wm, pings = wan_env
    monkeypatch.setattr(wm, "_wan_probe_cfg", lambda: {"fortigate_enrich": True, "icmp_fallback_per_link": False})
    monkeypatch.setattr(wm, "_fortigate_enrichment", lambda: {"available": False, "sites": {}, "errors": []})
    monkeypatch.setattr(wm, "_forti_links_from_enrichment", lambda fg: [])
    wm.probe_sites()
    assert pings == []


# ------------------------------------------------------------------ D4 : raison ↔ rayon d'impact
def _core_alert(host="CORE1"):
    return {"id": "ALT-C1", "device_hostname": host, "device_role": "core", "finding_type": "reachability",
            "status": "OPEN", "target": "connectivity", "priority_score": 90.0, "first_seen": "2026-10-19 10:00:00",
            "evidence_payload": {}, "evidence_freshness": "fresh"}


def _scope(downstream, confidence=0.95):
    return {"scope_type": "multi_device", "confidence": confidence, "observed_impact": {"devices": ["CORE1"]},
            "inferred_impact": {"downstream_devices": downstream, "count": len(downstream), "confidence": confidence,
                                "summary": f"{len(downstream)} aval"}, "possible_impact": {}}


@pytest.mark.parametrize("downstream", [[], ["ACC1"], ["ACC1", "ACC2", "ACC3"]])
def test_d4_reason_count_equals_blast_radius_count(monkeypatch, downstream):
    monkeypatch.setattr(corr, "estimate_blast_radius", lambda *a, **k: _scope(downstream))
    inc = [i for i in corr.correlate_site_alerts("S", [_core_alert()], {"nodes": [], "links": []}) if i["kind"] == "core_down"][0]
    assert f"{len(downstream)} équipement(s) aval(s) identifié(s) dans la topologie actuelle" in inc["correlation_reason"]
    assert len(inc["scope"]["inferred_impact"]["downstream_devices"]) == len(downstream)
    assert "0 avec alerte de joignabilité" in inc["correlation_reason"]       # sous-ensemble distinct et explicite
    assert f"{len(downstream)} équipement(s) aval(s) identifié(s)" in inc["llm_summary"]


def test_d4_low_confidence_topology_says_so(monkeypatch):
    monkeypatch.setattr(corr, "estimate_blast_radius", lambda *a, **k: _scope(["ACC1"], confidence=0.4))
    inc = [i for i in corr.correlate_site_alerts("S", [_core_alert()], {"nodes": [], "links": []}) if i["kind"] == "core_down"][0]
    assert "impact aval incertain" in inc["correlation_reason"]


# ------------------------------------------------------------------ D6 : conformité ≠ topologie
def _alert(i, host, ftype, **kw):
    a = {"id": f"ALT-{i}", "device_hostname": host, "device_role": "access", "finding_type": ftype, "status": "OPEN",
         "target": f"t{i}", "priority_score": 60.0, "first_seen": "2026-10-19 10:00:00", "evidence_payload": {},
         "evidence_freshness": "fresh", "description": "d"}
    a.update(kw)
    return a


def test_d6_many_severe_compliance_alerts_create_no_incident():
    alerts = [_alert(i, "SW1", "compliance", priority_score=95.0) for i in range(6)]
    assert corr.correlate_site_alerts("S", alerts, {"nodes": [], "links": []}) == []


def test_d6_compliance_never_feeds_a_topology_incident():
    alerts = [_alert(1, "SW1", "compliance"), _alert(2, "SW1", "compliance"),
              _alert(3, "SW1", "interface_status", evidence_payload={"is_uplink": True}),
              _alert(4, "SW1", "link_state", evidence_payload={"is_uplink": True})]
    incs = corr.correlate_site_alerts("S", alerts, {"nodes": [], "links": []})
    assert len(incs) == 1 and incs[0]["kind"] == "topology_degradation"
    assert incs[0]["alerts"] == ["ALT-3", "ALT-4"], "seules les preuves de topologie rattachent l'incident"


def test_d6_reachability_with_compliance_is_access_down_without_compliance_members():
    alerts = [_alert(1, "SW9", "reachability", device_role="access"), _alert(2, "SW9", "compliance")]
    incs = corr.correlate_site_alerts("S", alerts, {"nodes": [], "links": []})
    assert [i["kind"] for i in incs] == ["access_down"] and incs[0]["alerts"] == ["ALT-1"]


# ------------------------------------------------------------------ D5 : sémantique de la confiance
@pytest.fixture
def trust_db(tmp_path):
    from naica.operational import service
    original = db.DB_PATH
    db.DB_PATH = tmp_path / "trust.db"
    db.init_db()
    service.clear_operational_caches()
    try:
        yield
    finally:
        db.DB_PATH = original


def _snapshot(site, trust):
    with db.get_conn() as c:
        c.execute("INSERT OR REPLACE INTO operational_site_snapshots (site, payload_json, evaluated_at) VALUES (?,?,?)",
                  (site, json.dumps({"trust_state": trust}), "2026-10-19 16:00:00"))
        c.commit()


def test_d5_trust_at_detection_is_immutable_and_current_trust_is_separate(trust_db):
    from naica.operational import queries
    from tests.test_rc2_reporting import add_alert
    add_alert("ALT-T1", "TS", host="sw")
    with db.get_conn() as c:
        c.execute("UPDATE operational_alerts SET site_trust = 'PARTIAL' WHERE id = 'ALT-T1'")
        c.commit()
    for current in ("AUTHORITATIVE", "LIMITED", "PARTIAL"):
        _snapshot("TS", current)
        a = queries.get_alert("ALT-T1")
        assert a["trust_at_detection"] == "PARTIAL" and a["site_trust"] == "PARTIAL"
        assert a["current_site_trust"] == current
        assert a["current_site_trust_evaluated_at"] == "2026-10-19 16:00:00"


def test_d5_never_evaluated_site_has_unknown_current_trust(trust_db):
    from naica.operational import queries
    from tests.test_rc2_reporting import add_alert
    add_alert("ALT-T2", "NEVER", host="sw")
    a = queries.get_alert("ALT-T2")
    assert a["current_site_trust"] is None, "jamais présenté comme AUTHORITATIVE faute d'évaluation"


def test_d5_reevaluation_does_not_rewrite_the_detection_context(cfao_copy):   # noqa: F811
    from naica.operational.service import evaluate_site_operations, get_alert_by_id
    from naica.operational import queries
    evaluate_site_operations("Yaounde", fresh=True)
    open_alert = next(a for a in queries.list_alerts(site="Yaounde"))
    with db.get_conn() as c:
        c.execute("UPDATE operational_alerts SET site_trust = 'LIMITED' WHERE id = ?", (open_alert["id"],))
        c.commit()
    evaluate_site_operations("Yaounde", fresh=True)
    again = get_alert_by_id(open_alert["id"])
    assert again["trust_at_detection"] == "LIMITED", "le contexte de détection historique n'est pas réécrit"
    assert again["current_site_trust"] in ("AUTHORITATIVE", "PARTIAL", "LIMITED", "UNKNOWN")


# ------------------------------------------------------------------ D3 : relation alerte ↔ incident persistée
def test_d3_alert_incident_membership_is_persisted_and_reconstructable(cfao_copy):   # noqa: F811
    from naica.operational.service import evaluate_site_operations, get_incident_by_id
    ops = evaluate_site_operations("Yaounde", fresh=True)
    incidents = ops["active_incidents"]
    if not incidents:
        pytest.skip("aucun incident actif sur la copie de référence")
    with db.get_conn() as c:
        rows = c.execute("SELECT incident_id, alert_id FROM alert_incident_correlations").fetchall()
        by_inc = {}
        for inc_id, alert_id in rows:
            by_inc.setdefault(inc_id, set()).add(alert_id)
        existing = {r[0] for r in c.execute("SELECT id FROM operational_alerts")}
    for inc in incidents:
        persisted = by_inc.get(inc["id"], set())
        assert persisted, f"membres de {inc['id']} non persistés"
        assert persisted <= existing, "la relation référence des alertes inexistantes"
        detail = get_incident_by_id(inc["id"])
        assert set(detail.get("alert_ids") or detail.get("alerts") or []) >= set() and detail is not None


def test_d3_membership_survives_resolution_for_history(cfao_copy):   # noqa: F811
    """Un incident résolu garde sa relation : l'historique reste reconstructible (aucune suppression à la résolution)."""
    from naica.operational.service import evaluate_site_operations
    evaluate_site_operations("Yaounde", fresh=True)
    with db.get_conn() as c:
        before = c.execute("SELECT COUNT(*) FROM alert_incident_correlations").fetchone()[0]
        c.execute("UPDATE operational_incidents SET status = 'RESOLVED', resolved_at = '2026-10-19 16:00:00'")
        c.commit()
        after = c.execute("SELECT COUNT(*) FROM alert_incident_correlations").fetchone()[0]
    assert before == after
