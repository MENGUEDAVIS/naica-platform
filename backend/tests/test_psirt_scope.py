"""Le périmètre PSIRT suit celui de la collecte (RC2 remédiation live).

Constat live : une collecte du site Yaoundé a déclenché l'évaluation PSIRT d'environ 60 équipements de TOUT le parc
(`tid=None`). Fournisseur simulé : aucun appel Cisco réel. Base jetable par test.
"""

import pytest

from naica.analyze import cve_engine
from naica.database import db


@pytest.fixture
def fleet(tmp_path, monkeypatch):
    original = db.DB_PATH
    db.DB_PATH = tmp_path / "scope.db"
    db.init_db()
    ids = {}
    for host, site in (("a1", "SiteA"), ("a2", "SiteA"), ("b1", "SiteB"), ("c1", "SiteC")):
        ids[host] = db.upsert_device({"hostname": host, "ip": f"10.1.0.{len(ids) + 1}", "site": site, "role": "access",
                                      "ios_version": "15.2(7)E2", "is_reachable": 1})
    calls = []

    def fake_status(device_id, ios):
        calls.append(device_id)
        return {"status": "success", "count": 0, "reason": "ok", "new": []}

    monkeypatch.setattr(cve_engine, "analyze_device_cves_status", fake_status)
    monkeypatch.setattr(cve_engine.db, "list_active_cves", lambda **k: [])
    try:
        yield ids, calls
    finally:
        db.DB_PATH = original


def test_one_device_scans_only_that_device(fleet):
    ids, calls = fleet
    out = cve_engine.run_cve_analysis_detailed(device_id=ids["a1"])
    assert calls == [ids["a1"]] and out["scope"] == "device"


def test_one_site_scans_only_that_site(fleet):
    ids, calls = fleet
    out = cve_engine.run_cve_analysis_detailed(site="SiteA")
    assert sorted(calls) == sorted([ids["a1"], ids["a2"]]) and out["scope"] == "site"
    assert ids["b1"] not in calls and ids["c1"] not in calls


def test_fleet_only_when_explicit(fleet):
    ids, calls = fleet
    out = cve_engine.run_cve_analysis_detailed(fleet=True)
    assert sorted(calls) == sorted(ids.values()) and out["scope"] == "fleet"


def test_no_scope_scans_nothing(fleet):
    _, calls = fleet
    out = cve_engine.run_cve_analysis_detailed()
    assert calls == [] and out["status"] == "not_run" and out["reason"] == "no_scope" and out["new_count"] is None


def test_empty_site_scans_nothing_and_does_not_escalate(fleet):
    _, calls = fleet
    out = cve_engine.run_cve_analysis_detailed(site="Inexistant")
    assert calls == [] and out["status"] == "not_run" and out["reason"] == "empty_site" and out["new_count"] is None


def test_provider_disabled_is_not_run_and_null_count(fleet, monkeypatch):
    monkeypatch.setattr(cve_engine, "analyze_device_cves_status",
                        lambda d, i: {"status": "not_run", "count": None, "reason": "provider_disabled", "new": []})
    out = cve_engine.run_cve_analysis_detailed(site="SiteA")
    assert out["status"] == "not_run" and out["new_count"] is None and out["reason"] == "provider_disabled"


def test_unavailable_keeps_null_count_never_zero(fleet, monkeypatch):
    monkeypatch.setattr(cve_engine, "analyze_device_cves_status",
                        lambda d, i: {"status": "unavailable", "count": None, "reason": "network_blocked", "new": []})
    out = cve_engine.run_cve_analysis_detailed(site="SiteA")
    assert out["status"] == "unavailable" and out["new_count"] is None and out["scope"] == "site"
    assert cve_engine.run_cve_analysis(site="SiteA") == 0     # compat historique : entier, mais l'état détaillé reste null


def test_collection_helper_follows_collection_scope(fleet):
    from api import rest
    ids, calls = fleet
    rest._cve_scan_for_collection("a1", "", ids["a1"], None)
    assert calls == [ids["a1"]]
    calls.clear()
    rest._cve_scan_for_collection("", "SiteB", None, None)
    assert calls == [ids["b1"]]
    calls.clear()
    rest._cve_scan_for_collection("", "", None, None)       # « tous les sites » demandé explicitement
    assert sorted(calls) == sorted(ids.values())


def test_unknown_device_never_escalates_to_site_or_fleet(fleet):
    from api import rest
    _, calls = fleet
    out = rest._cve_scan_for_collection("introuvable", "SiteA", None, None)
    assert calls == [] and out["status"] == "not_run" and out["reason"] == "device_not_found" and out["new_count"] is None
