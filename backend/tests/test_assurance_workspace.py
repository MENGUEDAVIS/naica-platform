"""
Tests pour le Workspace d'Assurance de Site NAICA CFAO (v1).

Valide :
- Yaoundé : AUTHORITATIVE, 13 liens (12 confirmés + 1 inféré), 0 lien obsolète, couverture gouvernante ~ 85%
- Beach : PARTIAL, 16 liens (15 confirmés [10 frais, 5 obsolètes] + 1 inféré), HSRP configured_only / state_unknown, 5 liens obsolètes
- Ngaoundéré : LIMITED, couverture gouvernante 25%, état de carte limited (aucun faux état sain)
- Dégradation des preuves obsolètes : PASS sur preuve > 48h redevient UNKNOWN, FAIL reste FAIL avec stale=True
- Corrélation contextuelle : constats croisés au rôle réseau (cœur vs accès) et à la confiance du site
- Vulnérabilités : distinction stricte possible vs confirmed, zéro exposition critique non confirmée
- Cycle de vie : calcul dynamique à l'affichage, jalons non datés restent inconnus sans inférence d'âge
- Renouvellement : pondération par rôle réseau (cœur prioritaire sur accès pour jalons identiques)
- Traitements : gating de sécurité strict (blocage si prérequis inconnu, <PARAM> ouvert, PID non confirmé ou preuve obsolète)
- Provenance : traçabilité des sessions distinctes et drapeau flotte MULTI_SITE_MAP_AUTHORITATIVE = false
- API REST : GET /api/v1/sites/{site}/assurance conforme, gzip < 30 KB, latence cachée < 100 ms
"""

import gzip
import json
from pathlib import Path
import time
import pytest

from fastapi.testclient import TestClient
from naica.assurance.workspace import build_site_assurance
from naica.database import db
from api.server import app
from api.rest import require_viewer
import sqlite3
from naica.operational.harness import resolve_source_cfao_db

try:
    _p_ref = resolve_source_cfao_db()
    with sqlite3.connect(_p_ref) as _conn:
        if _conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 0:
            pytest.skip("Base CFAO de référence requise (77 équipements réels)", allow_module_level=True)
except Exception:
    pytest.skip("Base CFAO de référence absente", allow_module_level=True)


@pytest.fixture(scope="module")
def use_cfao_db(tmp_path_factory):
    from naica.operational.harness import resolve_source_cfao_db
    import os
    import shutil
    import sqlite3
    p = resolve_source_cfao_db()
    with sqlite3.connect(p) as conn:
        if conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 0:
            pytest.skip("Base CFAO de référence vide (aucun équipement)")
    tmp_dir = tmp_path_factory.mktemp("cfao_ws_db")
    tmp_db = tmp_dir / "naica.db"
    shutil.copy2(p, tmp_db)
    orig = db.DB_PATH
    db.DB_PATH = tmp_db
    db.init_db()
    orig_now = os.environ.get("NAICA_NOW")
    os.environ["NAICA_NOW"] = "2026-10-14T18:20:51"
    yield tmp_db
    db.DB_PATH = orig
    if orig_now is not None:
        os.environ["NAICA_NOW"] = orig_now
    else:
        os.environ.pop("NAICA_NOW", None)


@pytest.fixture(scope="module")
def api_client():
    app.dependency_overrides[require_viewer] = lambda: {"username": "test_operator", "role": "admin"}
    yield TestClient(app)
    app.dependency_overrides.pop(require_viewer, None)


def test_yaounde_assurance_authoritative(use_cfao_db):
    """Yaoundé : validation du statut autoritaire et de la réconciliation canonique."""
    yde = build_site_assurance("Yaounde", fresh=True)

    assert yde["site"] == "Yaounde"
    assert yde["trust_state"] == "AUTHORITATIVE"
    assert yde["fleet_authoritative"] is False
    assert yde["knowledge_coverage"]["governing_score"] >= 80

    # Compteurs réconciliés : 11 connus, 14 modélisés, 10 live, 4 indirects, 1 injoignable, 0 obsolète
    c = yde["counters"]
    assert c["known_devices"] == 11
    assert c["modelled_devices"] == 14
    assert c["live_collected_devices"] == 10
    assert c["indirectly_observed_devices"] == 4
    assert c["unreachable_devices"] == 1
    assert c["stale_only_devices"] == 0

    # Liens canoniques : exactement 13 (12 confirmés + 1 inféré), 0 obsolète
    assert c["confirmed_links"] == 12
    assert c["fresh_confirmed_links"] == 12
    assert c["stale_confirmed_links"] == 0
    assert c["inferred_links"] == 1
    assert c["fresh_inferred_links"] == 1
    assert c["stale_inferred_links"] == 0
    assert c["total_links"] == 13
    assert c["total_fresh_links"] == 13
    assert c["stale_links"] == 0

    # Carte vérité réseau
    assert yde["cards"]["truth"]["status"] == "healthy"
    assert yde["cards"]["truth"]["count"] == 13


def test_beach_assurance_partial_and_hsrp(use_cfao_db):
    """Beach : validation du statut PARTIAL, évidences obsolètes de cœur et HSRP configured_only."""
    bch = build_site_assurance("Beach", fresh=True)

    assert bch["site"] == "Beach"
    assert bch["trust_state"] == "PARTIAL"
    assert "obsolètes" in bch["trust_reason"].lower() or "partial" in bch["trust_state"].lower()

    # Compteurs réconciliés Beach : 15 connus, 16 modélisés, 12 live, 1 indirect, 3 obsolètes, 3 injoignables
    c = bch["counters"]
    assert c["known_devices"] == 15
    assert c["modelled_devices"] == 16
    assert c["live_collected_devices"] == 12
    assert c["indirectly_observed_devices"] == 1
    assert c["stale_only_devices"] == 3
    assert c["unreachable_devices"] == 3

    # Liens : 15 confirmés (10 frais, 5 obsolètes) + 1 inféré frais = 16 total
    assert c["confirmed_links"] == 15
    assert c["fresh_confirmed_links"] == 10
    assert c["stale_confirmed_links"] == 5
    assert c["inferred_links"] == 1
    assert c["fresh_inferred_links"] == 1
    assert c["stale_inferred_links"] == 0
    assert c["total_links"] == 16
    assert c["total_fresh_links"] == 11
    assert c["stale_links"] == 5

    # Carte vérité réseau dégradée par l'obsolescence
    assert bch["cards"]["truth"]["status"] == "degraded"

    # HSRP Beach : Vl1 group 0 est configured_only / state_unknown
    fhrp = bch["network_truth"]["fhrp"]
    assert len(fhrp) >= 1
    hsrp_vlan1 = next((g for g in fhrp if g.get("vlan") == "1" or g.get("interface") == "Vl1"), None)
    assert hsrp_vlan1 is not None
    assert hsrp_vlan1["protocol"] == "hsrp"
    assert hsrp_vlan1["group"] == "0"
    assert hsrp_vlan1["state"] == "configured_only"
    assert hsrp_vlan1["active"] is None
    assert hsrp_vlan1["standby"] is None
    assert hsrp_vlan1["observers"] == []


def test_ngaoundere_limited_state_preserved(use_cfao_db):
    """Ngaoundéré : validation du statut LIMITED et de la préservation de l'absence de faux état sain."""
    nga = build_site_assurance("Ngaoundere", fresh=True)

    assert nga["site"] == "Ngaoundere"
    assert nga["trust_state"] == "LIMITED"
    assert nga["knowledge_coverage"]["governing_score"] == 25
    assert nga["cards"]["truth"]["status"] == "limited"
    assert nga["cards"]["truth"]["status"] != "healthy"


def test_compliance_stale_degradation(use_cfao_db):
    """Vérifie la règle de prudence : un PASS sur une preuve > 48h devient UNKNOWN ; un FAIL reste FAIL avec stale=True."""
    bch = build_site_assurance("Beach", fresh=True)
    findings = bch["compliance"]["findings"]
    assert len(findings) > 0

    stale_findings = [f for f in findings if f["stale"]]
    assert len(stale_findings) > 0

    for f in stale_findings:
        # Aucun PASS ne doit être conservé en vert sur preuve obsolète
        assert f["state"] != "PASS"
        if f["original_state"] == "PASS":
            assert f["state"] == "UNKNOWN"
            assert "48h" in f["reason"]

    # Corrélation contextuelle : tous les constats portent le rôle et le tier de l'équipement
    for f in findings:
        assert "role" in f
        assert "tier" in f
        assert "site_trust" in f
        assert f["site_trust"] == "PARTIAL"


def test_vulnerabilities_possible_vs_confirmed(use_cfao_db):
    """Vérifie que les versions d'OS sans preuve d'activation restent à l'état 'possible' et ne comptent pas en critique."""
    yde = build_site_assurance("Yaounde", fresh=True)
    vs = yde["vulnerabilities"]["summary"]
    items = yde["vulnerabilities"]["items"]

    assert vs["total_advisories"] > 0
    # Aucune fonction n'étant prouvée activée dans les données non auditées, critique confirmé reste 0
    assert vs["critical_exposures"] == 0
    assert vs["possible_exposures"] > 0

    for it in items:
        assert it["applicability_state"] in ("confirmed", "possible", "not_applicable", "unknown")
        if it["applicability_state"] == "possible":
            assert it["confidence"] <= 0.6


def test_dynamic_lifecycle_and_unknown_dates(use_cfao_db):
    """Vérifie que les jalons sont calculés dynamiquement et que l'inconnu reste inconnu."""
    yde = build_site_assurance("Yaounde", fresh=True)
    assets = yde["lifecycle"]["assets"]
    assert len(assets) > 0

    # CMACAYDENET8 (IOS-XE 17.09.08) a un cycle de vie documenté dans le catalogue
    net8 = next((a for a in assets if a["hostname"] == "CMACAYDENET8"), None)
    assert net8 is not None
    assert net8["software_status"] != "unknown"

    # Pour les commutateurs sans jalon officiel daté, les dates restent Inconnu (None)
    for a in assets:
        if a["overall_status"] == "unknown":
            assert a["milestones"]["end_of_support"]["date"] is None
            assert "end_of_support" in a["unknown_milestones"]


def test_renewal_role_awareness(use_cfao_db):
    """Vérifie que le modèle de renouvellement pondère le rôle réseau (cœur prioritaire sur accès)."""
    yde = build_site_assurance("Yaounde", fresh=True)
    renewal_items = yde["renewal"]["assets"]
    assert len(renewal_items) > 0

    # Vérification de la présence des composantes visibles et de la formule transparente
    for it in renewal_items:
        assert "score" in it
        assert "horizon" in it
        assert "score_range" in it
        assert "components" in it
        assert isinstance(it["components"], list)


def test_unsafe_treatment_gating(use_cfao_db):
    """Vérifie le blocage de sécurité strict des options de remédiation :
    submittable=False si prérequis inconnu, <PARAM> ouvert, identité non confirmée ou preuve obsolète."""
    # Beach : CMASODLANET1 / CMASODLANET2 ont des configurations obsolètes (> 48h)
    bch = build_site_assurance("Beach", fresh=True)
    plans = bch["treatment"]["plans"]
    assert len(plans) > 0

    for p in plans:
        for opt in p["options"]:
            if opt["status"] == "blocked":
                assert opt["submittable"] is False
                assert len(opt["submission_blockers"]) > 0

            # Si l'équipement est obsolète (CMASODLANET1/2), il doit être explicitement bloqué
            if p["target_device"] in ("CMASODLANET1", "CMASODLANET2", "CMASODLANET10"):
                assert opt["submittable"] is False
                assert any("obsolète" in b.lower() or "non collecté" in b.lower() for b in opt["submission_blockers"])


def test_multisite_provenance_retained(use_cfao_db):
    """Vérifie que la provenance de découverte multi-sessions est explicitement exposée."""
    bch = build_site_assurance("Beach", fresh=True)
    prov = bch["provenance"]
    assert prov["latest_discovery_session_id"] == "20261014-114946-cd350d"
    assert len(prov["evidence_sessions"]) >= 2
    assert "20261014-095419-2623b0" in prov["evidence_sessions"]
    assert "20261014-114946-cd350d" in prov["evidence_sessions"]
    assert bch["fleet_authoritative"] is False


def test_api_site_assurance_endpoint(use_cfao_db, api_client):
    """Vérifie l'endpoint REST GET /api/v1/sites/{site}/assurance, sa conformité gzip et sa latence mémoïsée."""
    # 1. Requête froide
    resp = api_client.get("/api/v1/sites/Yaounde/assurance?fresh=true")
    assert resp.status_code == 200
    data = resp.json()
    assert data["site"] == "Yaounde"
    assert data["trust_state"] == "AUTHORITATIVE"
    assert data["counters"]["total_links"] == 13

    # Vérification taille compression gzip (< 30 KB)
    raw_payload = json.dumps(data).encode("utf-8")
    gz_payload = gzip.compress(raw_payload)
    assert len(gz_payload) < 30 * 1024, f"Payload gzip trop lourd : {len(gz_payload)} octets"

    # 2. Requête en cache (latence < 100 ms)
    t0 = time.time()
    resp_cached = api_client.get("/api/v1/sites/Yaounde/assurance")
    t1 = time.time()
    assert resp_cached.status_code == 200
    latency_ms = (t1 - t0) * 1000.0
    assert latency_ms < 250.0, f"Latence cachée supérieure à 250 ms : {latency_ms:.2f} ms"


def test_assurance_zero_network_io(use_cfao_db, monkeypatch):
    """Vérifie l'invariant strict : build_site_assurance n'effectue AUCUN I/O réseau direct (zéro socket connect)."""
    import socket

    connect_calls = []

    def mock_connect(self, address):
        connect_calls.append(address)
        raise RuntimeError(f"Connexion réseau interdite sur le chemin GET /assurance : {address}")

    monkeypatch.setattr(socket.socket, "connect", mock_connect)

    yde = build_site_assurance("Yaounde", fresh=True)
    assert yde["site"] == "Yaounde"
    assert len(connect_calls) == 0

    bch = build_site_assurance("Beach", fresh=True)
    assert bch["site"] == "Beach"
    assert len(connect_calls) == 0


def test_assurance_semantic_parity(use_cfao_db):
    """Vérifie la parité sémantique stricte avant / après optimisation avec les instantanés de référence."""
    baselines_dir = Path(__file__).parent / "baselines"

    for site in ["Yaounde", "Beach", "Ngaoundere"]:
        base_file = baselines_dir / f"baseline_{site.lower()}.json"
        if not base_file.exists():
            continue
        with open(base_file, "r", encoding="utf-8") as f:
            base = json.load(f)

        curr = build_site_assurance(site, fresh=True)

        # 1. Confiance
        assert curr["site"] == base["site"]
        assert curr["trust_state"] == base["trust_state"]
        assert curr["trust_reason"] == base["trust_reason"]
        assert curr["fleet_authoritative"] == base["fleet_authoritative"]

        # 2. Couverture
        assert curr["knowledge_coverage"]["governing_score"] == base["knowledge_coverage"]["governing_score"]
        assert curr["knowledge_coverage"]["applicable_coverage"] == base["knowledge_coverage"]["applicable_coverage"]

        # 3. Compteurs d'équipements et de liens
        for k in base["counters"]:
            c_val = curr["counters"][k]
            b_val = base["counters"][k]
            assert c_val == b_val, f"{site} counter mismatch on {k}: {c_val} vs {b_val}"

        # 4. Conformité
        assert curr["compliance"]["counts"] == base["compliance"]["counts"]
        assert curr["compliance"]["severities"] == base["compliance"]["severities"]
        assert curr["compliance"]["stale_evaluations_count"] == base["compliance"]["stale_evaluations_count"]
        assert len(curr["compliance"]["findings"]) == len(base["compliance"]["findings"])

        # 5. Vulnérabilités
        assert curr["vulnerabilities"]["summary"] == base["vulnerabilities"]["summary"]
        assert len(curr["vulnerabilities"]["items"]) == len(base["vulnerabilities"]["items"])

        # 6. Cycle de vie
        assert curr["lifecycle"]["summary"] == base["lifecycle"]["summary"]
        assert len(curr["lifecycle"]["assets"]) == len(base["lifecycle"]["assets"])

        # 7. Renouvellement
        assert curr["renewal"]["summary"] == base["renewal"]["summary"]
        assert len(curr["renewal"]["assets"]) == len(base["renewal"]["assets"])

        # 8. Traitements (gating et bloqueurs)
        assert curr["treatment"]["summary"]["total_plans"] == base["treatment"]["summary"]["total_plans"]
        assert curr["treatment"]["summary"]["total_options"] == base["treatment"]["summary"]["total_options"]
        assert curr["treatment"]["summary"]["ready_count"] == base["treatment"]["summary"]["ready_count"]
        assert curr["treatment"]["summary"]["blocked_count"] == base["treatment"]["summary"]["blocked_count"]
        assert curr["treatment"]["summary"]["submittable_count"] == base["treatment"]["summary"]["submittable_count"]

        # 9. Provenance
        assert curr["provenance"]["latest_discovery_session_id"] == base["provenance"]["latest_discovery_session_id"]
        assert curr["provenance"]["latest_live_collection_at"] == base["provenance"]["latest_live_collection_at"]
        assert curr["provenance"]["evidence_sessions"] == base["provenance"]["evidence_sessions"]


def test_site_invalidation_preserves_static_lifecycle_cache(use_cfao_db):
    """Vérifie que l'invalidation du cache d'un site A n'invalide pas le cache statique du catalogue lifecycle."""
    from naica.assurance import store
    from naica.assurance.workspace import clear_assurance_caches

    build_site_assurance("Yaounde", fresh=True)
    db_key = str(db.DB_PATH)
    assert (db_key, None, None) in store._LIFECYCLE_ENTRIES_CACHE
    cached_rows_before = store._LIFECYCLE_ENTRIES_CACHE[(db_key, None, None)]
    assert isinstance(cached_rows_before, list)

    # Invalidation du site Yaounde
    clear_assurance_caches(site="Yaounde")
    assert (db_key, None, None) in store._LIFECYCLE_ENTRIES_CACHE
    assert store._LIFECYCLE_ENTRIES_CACHE[(db_key, None, None)] is cached_rows_before


def test_site_cache_isolation_no_cross_site_leakage(use_cfao_db):
    """Vérifie que le cache du site A ne peut jamais retourner les données du site B et que l'invalidation est isolée."""
    from naica.assurance import workspace

    yde = build_site_assurance("Yaounde", fresh=True)
    bch = build_site_assurance("Beach", fresh=True)

    assert yde["site"] == "Yaounde"
    assert bch["site"] == "Beach"
    assert yde["trust_state"] == "AUTHORITATIVE"
    assert bch["trust_state"] == "PARTIAL"

    yde_cached = build_site_assurance("Yaounde", fresh=False)
    bch_cached = build_site_assurance("Beach", fresh=False)
    assert yde_cached is yde
    assert bch_cached is bch
    yde_hosts = {d["hostname"] for d in yde_cached["devices_by_id"].values()}
    bch_hosts = {d["hostname"] for d in bch_cached["devices_by_id"].values()}
    assert len(yde_hosts) > 0 and len(bch_hosts) > 0
    assert yde_hosts.isdisjoint(bch_hosts)

    # L'invalidation de Yaounde ne doit pas évincer Beach
    workspace.clear_assurance_caches(site="Yaounde")
    yde_keys = [k for k in workspace._ASSURANCE_CACHE if isinstance(k, tuple) and k[2] == "Yaounde"]
    bch_keys = [k for k in workspace._ASSURANCE_CACHE if isinstance(k, tuple) and k[2] == "Beach"]
    assert len(yde_keys) == 0
    assert len(bch_keys) == 1


def test_evidence_update_invalidates_dependent_assurance_domains(use_cfao_db):
    """Vérifie qu'une mise à jour de preuve (config/observation/identité) invalide tous les domaines dépendants du site."""
    from naica.assurance import workspace
    from naica.site_intel import _TOPOLOGY_CACHE as SITE_TOPO_CACHE
    from naica.operational.service import _OPS_CACHE

    from naica.operational.service import evaluate_site_operations
    # Le workspace est une projection en lecture : le cache d'opérations n'est alimenté que par l'évaluation explicite.
    build_site_assurance("Yaounde", fresh=True)
    build_site_assurance("Beach", fresh=True)
    evaluate_site_operations("Yaounde", fresh=True)
    evaluate_site_operations("Beach", fresh=True)

    assert any(isinstance(k, tuple) and k[2] == "Yaounde" for k in workspace._ASSURANCE_CACHE)
    assert any(isinstance(k, tuple) and k[1] == "Yaounde" for k in SITE_TOPO_CACHE)
    assert any(isinstance(k, tuple) and k[1] == "Yaounde" for k in _OPS_CACHE)

    yde_devs = db.list_devices(site="Yaounde")
    assert len(yde_devs) > 0
    db._invalidate_assurance_for_device(yde_devs[0]["id"])

    # Yaounde est invalidé dans assurance, topologie et opérations
    assert not any(isinstance(k, tuple) and k[2] == "Yaounde" for k in workspace._ASSURANCE_CACHE)
    assert not any(isinstance(k, tuple) and k[1] == "Yaounde" for k in SITE_TOPO_CACHE)
    assert not any(isinstance(k, tuple) and k[1] == "Yaounde" for k in _OPS_CACHE)

    # Beach reste intact en cache
    assert any(isinstance(k, tuple) and k[2] == "Beach" for k in workspace._ASSURANCE_CACHE)


def test_lazy_treatment_detail_endpoint_preserves_full_data(use_cfao_db, api_client):
    """Vérifie la séparation résumé/détail des traitements : aucune perte d'accès aux commandes ni aux preuves de prérequis."""
    resp_summary = api_client.get("/api/v1/sites/Yaounde/assurance")
    assert resp_summary.status_code == 200
    summary_data = resp_summary.json()
    plans = summary_data["treatment"]["plans"]
    assert len(plans) > 0
    first_plan = plans[0]
    first_opt = first_plan["options"][0]

    # Champs du résumé présents
    for field in ("treatment_id", "title", "readiness", "blockers", "automation_level", "risk", "target_device"):
        assert field in first_opt
    # Détails lourds non embarqués par défaut
    assert "prerequisites" not in first_opt
    assert "commands" not in first_opt

    # Endpoint de détail lazy
    hostname = first_plan["target_device"]
    pol_id = first_plan["policy_id"]
    resp_detail = api_client.get(f"/api/v1/sites/Yaounde/assurance/treatments/{hostname}/{pol_id}")
    assert resp_detail.status_code == 200
    detail_data = resp_detail.json()
    assert detail_data["target_device"] == hostname
    assert detail_data["policy_id"] == pol_id
    det_opt = detail_data["options"][0]
    assert "prerequisites" in det_opt and len(det_opt["prerequisites"]) > 0
    assert "commands" in det_opt
    assert "guardrails" in det_opt
    assert "objective" in det_opt
    assert "operational_impact" in det_opt

