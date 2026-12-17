"""L'assistant répond sur ce qui est demandé, explique la panne sans la confirmer, et date ses mesures."""
from datetime import datetime

from naica import access
from naica.rag import context_builder as cb, device_focus as f

DEVICES = [{"hostname": "SW-ACC-1", "site": "Site-Nord"}, {"hostname": "SW-ACC-10", "site": "Site-Nord-2"},
           {"hostname": "SW-DIST-02", "site": "Site-Nord"}]
NOW = datetime(2026, 11, 30, 10, 0)
FRESH, OLD = "2026-11-30 09:59:00", "2026-11-30 09:35:00"
ANALYSIS = {"domains": [{"root_candidates": [{"id": "SW-DIST-02", "alive_upstream": ["SW-CORE-01"]}], "confidence": "HIGH",
                         "isolated_down": ["SW-ACC-01", "SW-ACC-02"], "isolated_unverified": [], "alive_despite_cut": []}],
            "down": ["SW-DIST-02", "SW-ACC-01", "SW-ACC-02"], "unplaced_down": []}


def test_names_come_from_the_database_and_match_whole_words():
    assert f.mentioned_devices("@SW-ACC-1 que se passe-t-il ?", DEVICES) == ["SW-ACC-1"]
    assert f.mentioned_devices("état de sw-dist-02.", DEVICES) == ["SW-DIST-02"]
    assert f.mentioned_devices("combien d'équipements ?", DEVICES) == []
    assert f.mentioned_site("panne sur site-nord-2 ?", DEVICES) == "Site-Nord-2"
    assert f.mentioned_site("panne sur Site-Nord ?", DEVICES) == "Site-Nord"


def test_probable_cause_is_explained_and_never_confirmed():
    text = " ".join(f.explain_device("SW-DIST-02", ANALYSIS, {"last_ping": FRESH, "is_online": 0}, NOW))
    assert "cause probable" in text and "élevée" in text and "SW-CORE-01 répond" in text
    assert "SW-ACC-01" in text and "non confirmée" in text


def test_downstream_device_points_to_the_cause():
    text = " ".join(f.explain_device("SW-ACC-01", ANALYSIS, {"last_ping": FRESH, "is_online": 0}, NOW))
    assert "en aval" in text and "SW-DIST-02" in text


def test_old_or_missing_measure_is_not_presented_as_current():
    old = " ".join(f.explain_device("SW-ACC-6", ANALYSIS, {"last_ping": OLD, "is_online": 1}, NOW))
    assert "25 min" in old and "pas vérifiable" in old
    assert "inconnu" in f.explain_device("X", ANALYSIS, {"last_ping": None}, NOW)[0]
    assert "non vérifiable" in f.freshness_label({"last_ping": OLD}, "joignable", NOW)
    assert f.freshness_label({"last_ping": FRESH}, "joignable", NOW) == "joignable"


def test_admin_access_failure_is_not_called_an_outage():
    text = " ".join(f.explain_device("SW-ACC-5", ANALYSIS, {"last_ping": FRESH, "is_online": 1, "is_reachable": 0}, NOW))
    assert "pas une panne réseau" in text


def test_no_diagnosis_without_the_views(monkeypatch):
    monkeypatch.setattr(cb, "_diagnose", lambda *a: (_ for _ in ()).throw(AssertionError("diagnostic non autorisé")))
    ctx = cb.build_context("@SW-DIST-02 pourquoi ?", allowed=access.readable_views(
        access.effective_access("dsi", {}, "viewer")))
    assert ctx["diagnosis"] == [] and ctx["structured_results"] == []


def test_one_freshness_rule_for_inventory_outage_analysis_and_assistant(monkeypatch):
    from naica import status
    from naica.analyze.outage_rca import node_state
    monkeypatch.delenv("NAICA_REACHABILITY_STALE_HOURS", raising=False)
    row = {"is_online": 1, "is_reachable": 1, "last_ping": OLD, "last_seen": OLD}
    d = status.reachability_detail(row, NOW)
    assert d["state"] == "UNKNOWN" and d["is_online"] is None and d["freshness"] == "stale"
    assert status.reachability_label(row, NOW) == "état inconnu (mesure périmée)"
    assert node_state(row, NOW) == "UNKNOWN"
    assert status.summarize_fleet([row], NOW)["up"] == 0
    down = {"is_online": 0, "last_ping": OLD}
    old_down = status.reachability_detail(down, NOW)                             # une panne ancienne reste visible, datée
    assert old_down["state"] == "DOWN" and old_down["freshness"] == "stale"
    assert "périmée" in status.reachability_label(down, NOW)
    assert status.reachability_detail({**row, "last_ping": FRESH}, NOW)["state"] == "UP"
    monkeypatch.setenv("NAICA_REACHABILITY_STALE_HOURS", "1")                   # surcharge appliquée partout
    assert status.reachability_detail(row, NOW)["state"] == "UP" and node_state(row, NOW) == "UP"
