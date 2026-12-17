"""Situations / À traiter / Pilotage IT : lecture seule, structure du module 12, aucune donnée inventée."""
from naica import access, situations


def test_situations_structure_and_honest_veille(monkeypatch):
    from naica.operational import queries
    monkeypatch.setattr(queries, "list_incidents", lambda *a, **k: [
        {"id": "INC-1", "site": "Beach", "title": "Cœur hors ligne", "severity": "CRITIQUE", "created_at": "2026-11-26 08:00",
         "correlation_state": "candidate", "root_cause_state": "unproven", "root_cause_candidate": "uplink coupé", "root_cause": None}])
    monkeypatch.setattr(queries, "list_alerts", lambda *a, **k: [
        {"id": "ALT-1", "site": "Beach", "title": "Lien WAN down", "severity": "HAUTE", "status": "OPEN", "created_at": "2026-11-26 08:01",
         "evidence_state": "AUTHORITATIVE"},
        {"id": "ALT-2", "site": "Garoua", "title": "CPU", "severity": "MOYENNE", "status": "ACKNOWLEDGED", "created_at": "2026-11-26 07:00"}])
    monkeypatch.setattr(situations, "_outages", lambda: [])
    r = situations.build_situations()
    assert r["count"] == 2 and r["situations"][0]["site"] == "Beach"          # trié par impact
    b = r["situations"][0]
    assert b["impact_label"] == "Critique" and b["evaluation"]["etat"] == "candidate" and b["evaluation"]["cause_confirmee"] is None
    assert "Vérifier la cause candidate" in b["action_proposee"]                # jamais présentée comme confirmée
    assert b["veille"]["state"] == "NOT_EVALUATED"                              # la veille opérateurs n'existe pas : dite telle quelle
    assert b["contexte"]["alertes_non_acquittees"] == 1


def test_a_failing_source_is_reported_not_hidden(monkeypatch):
    from naica.operational import queries
    def boom(*a, **k):
        raise RuntimeError("db")
    monkeypatch.setattr(queries, "list_incidents", boom)
    monkeypatch.setattr(queries, "list_alerts", lambda *a, **k: [])
    monkeypatch.setattr(situations, "_outages", lambda: [])
    assert situations.build_situations()["sources_failed"] == ["incidents"]


def test_routes_are_mapped_to_their_own_views():
    for path, view in (("/api/v1/situations", "situations"), ("/api/v1/work-queue", "a_traiter"), ("/api/v1/pilotage-it", "pilotage_it")):
        assert access.views_for(path) == (view,)
    dsi = access.effective_access("dsi", {}, "viewer")
    assert not access.decide("GET", "/api/v1/work-queue", dsi)[0]
    assert access.decide("GET", "/api/v1/situations", access.effective_access("security_auditor", {}, "viewer"))[0]
