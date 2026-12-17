"""
Tests pour la cartographie multi-sites, la fraîcheur des évidences et la classification de confiance.

Vérifie :
- Effondrement des doublons d'alias (Yaoundé CMACAYDENET8 ↔ CMACAYDENET9 / CMASOYDENET2)
- Maintien du statut confirmed + stale=True pour les liens anciens (sans rétrogradation en inferred)
- Décomptes rigoureux de fraîcheur (fresh confirmed vs stale confirmed vs fresh inferred)
- Sémantique de couverture de Ngaoundéré (score gouvernant = 25, périmètre connu = 25, applicable = 100)
- Classification de confiance des sites (AUTHORITATIVE, PARTIAL, LIMITED, UNKNOWN)
- Cartographie flotte globale : multi_site_map_authoritative == False tant qu'un site critique est partiel
- Technologie WAN reste 'unknown' sans inférence abusive (aucun câble inter-sites fictif)
"""

import json
from datetime import datetime, timedelta
import pytest

from naica.topology import derive_graph, evidence
from naica.multisite import classify_site_trust, build_multisite_summary, build_multisite_topology
from naica.netmodel.coverage import compute_coverage


def test_duplicate_alias_edge_collapse():
    """Yaoundé : CMACAYDENET8 voit CMACAYDENET9 sur Gi1/0/24 ; CMASOYDENET2 voit CMACAYDENET8 sur Gi0/2.
    L'alias doit être résolu sur l'ID canonique 106 et fusionné en UN SEUL lien confirmé (conf=0.95)."""
    devices = [
        {"id": 48, "hostname": "CMACAYDENET8", "site": "Yaounde", "role": "access", "ip": "10.68.22.248"},
        {"id": 106, "hostname": "CMASOYDENET2", "site": "Yaounde", "role": "distribution", "ip": "10.68.48.251"},
    ]
    cdp_from_net8 = (
        "Device ID: CMACAYDENET9.example.local\n"
        "IP address: 10.68.22.253\n"
        "Platform: cisco WS-C2960-24TC-L,  Capabilities: Switch\n"
        "Interface: GigabitEthernet1/0/24,  Port ID (outgoing port): GigabitEthernet0/2\n"
        "-------------------------\n"
    )
    cdp_from_soy2 = (
        "Device ID: CMACAYDENET8.example.local\n"
        "IP address: 10.68.22.248\n"
        "Platform: cisco WS-C2960X-24TS-L,  Capabilities: Switch\n"
        "Interface: GigabitEthernet0/2,  Port ID (outgoing port): GigabitEthernet1/0/24\n"
        "-------------------------\n"
    )
    configs = [
        {
            "config_id": 1,
            "device_id": 48,
            "hostname": "CMACAYDENET8",
            "collected_at": "2026-10-14 11:50:00",
            "extra_shows": json.dumps({"show_cdp_neighbors": cdp_from_net8}),
        },
        {
            "config_id": 2,
            "device_id": 106,
            "hostname": "CMASOYDENET2",
            "running_config": "hostname CMACAYDENET9\ninterface Vlan1\n ip address 10.68.22.253 255.255.255.0\n",
            "collected_at": "2026-10-14 11:50:00",
            "extra_shows": json.dumps({
                "show_cdp_neighbors": cdp_from_soy2,
                "show_ip_int_brief": "Vlan1  10.68.22.253  YES NVRAM up up\n",
            }),
        },
    ]

    g = derive_graph(devices, configs, aliases={106: "CMACAYDENET9"})

    # Exactement un lien entre NET8 et SOYDENET2
    assert len(g["links"]) == 1
    lk = g["links"][0]
    assert {lk["from"], lk["to"]} == {"CMACAYDENET8", "CMASOYDENET2"}
    assert lk["evidence"]["state"] == "confirmed"
    assert lk["evidence"]["confidence"] == 0.95
    assert lk["evidence"]["detail"] == "vu depuis les deux extrémités"

    # Aucun nœud fantôme pour CMACAYDENET9
    assert sorted(g["nodes"].keys()) == ["CMACAYDENET8", "CMASOYDENET2"]

    # Identités préservées dans les métadonnées du nœud et du lien
    soy_node = g["nodes"]["CMASOYDENET2"]
    assert soy_node["inventory_name"] == "CMASOYDENET2"
    assert soy_node["observed_hostname"] == "CMACAYDENET9"
    assert soy_node["canonical_device_id"] == 106

    meta = lk.get("metadata")
    assert meta is not None
    assert (meta.get("remote_inventory_name") == "CMASOYDENET2" or meta.get("inventory_name") == "CMASOYDENET2")


def test_stale_confirmed_link_serialization():
    """Un lien confirmé observé il y a > 48h reste confirmed mais porte stale=True.
    Il ne doit JAMAIS être dégradé en inferred uniquement parce qu'il est ancien."""
    devices = [
        {"id": 1, "hostname": "SW1", "site": "SiteA", "role": "core"},
        {"id": 2, "hostname": "SW2", "site": "SiteA", "role": "access"},
    ]
    old_time = (datetime.now() - timedelta(hours=72)).strftime("%Y-%m-%d %H:%M:%S")
    cdp_1 = (
        "Device ID: SW2\nIP address: 10.0.0.2\nPlatform: cisco WS-C2960\n"
        "Interface: Gi0/1, Port ID (outgoing port): Gi0/1\n-------------------------\n"
    )
    cdp_2 = (
        "Device ID: SW1\nIP address: 10.0.0.1\nPlatform: cisco WS-C2960\n"
        "Interface: Gi0/1, Port ID (outgoing port): Gi0/1\n-------------------------\n"
    )
    configs = [
        {"config_id": 10, "device_id": 1, "hostname": "SW1", "collected_at": old_time, "extra_shows": json.dumps({"show_cdp_neighbors": cdp_1})},
        {"config_id": 20, "device_id": 2, "hostname": "SW2", "collected_at": old_time, "extra_shows": json.dumps({"show_cdp_neighbors": cdp_2})},
    ]

    g = derive_graph(devices, configs, aliases={})
    assert len(g["links"]) == 1
    lk = g["links"][0]

    # Reste confirmed !
    assert lk["evidence"]["state"] == "confirmed"
    assert lk["evidence"]["confidence"] == 0.95
    # Doit porter le flag stale
    assert lk["stale"] is True
    assert lk["evidence"]["stale"] is True


def test_ngaoundere_coverage_semantics():
    """Ngaoundéré : seul le pare-feu est présent dans la découverte.
    Le score gouvernant doit être 25 (périmètre connu = 25%, applicable = 100%)."""
    m = {
        "collectable": 0, "fresh": 0, "with_neighbors": 0, "devices_total": 1,
        "with_role": 1, "with_ifaces": 0, "firewalls_declared": 1, "firewalls_known": 1,
        "vlans_total": 0, "vlans_with_subnet": 0, "subnets_total": 0, "subnets_with_gateway": 0,
        "fhrp_total": 0, "fhrp_observed": 0,
    }
    cov = compute_coverage(m)

    assert cov["score"] == 25.0
    assert cov["governing_score"] == 25.0
    assert cov["known_scope_coverage"] == 25.0
    assert cov["applicable_coverage"] == 100.0
    assert "config_freshness" in cov["unresolved_expected_infrastructure"]
    assert "neighbor_discovery" in cov["unresolved_expected_infrastructure"]
    assert "vlan_subnet_mapping" in cov["unresolved_expected_infrastructure"]


def test_site_trust_classification_pure():
    """Valide les règles de classification de confiance par modèle de site."""
    # 1. Modèle Authoritative (ex. Bonaberi / Yaounde)
    model_auth = {
        "site": "Bonaberi",
        "nodes": [{"id": f"SW{i}", "kind": "access"} for i in range(10)],
        "links": [{"id": f"L{i}", "evidence": {"state": "confirmed", "stale": False}} for i in range(12)],
        "coverage": {"score": 85, "applicable_coverage": 85, "known_scope_coverage": 85, "unresolved_expected_infrastructure": []},
        "knowledge_gaps": [],
    }
    trust, reason = classify_site_trust(model_auth)
    assert trust == "AUTHORITATIVE"

    # 2. Modèle Partial avec liens obsolètes de cœur (ex. Beach)
    model_beach = {
        "site": "Beach",
        "nodes": [{"id": f"SW{i}", "kind": "access"} for i in range(14)],
        "links": [
            {"id": f"L{i}", "stale": True, "evidence": {"state": "confirmed", "stale": True}} for i in range(5)
        ] + [
            {"id": f"L{i+10}", "stale": False, "evidence": {"state": "confirmed", "stale": False}} for i in range(10)
        ],
        "coverage": {"score": 77, "applicable_coverage": 77, "known_scope_coverage": 77, "unresolved_expected_infrastructure": []},
        "knowledge_gaps": [],
    }
    trust, reason = classify_site_trust(model_beach)
    assert trust == "PARTIAL"
    assert "obsolètes" in reason

    # 3. Modèle Limited avec pare-feu seul (ex. Ngaoundere)
    model_ngaoundere = {
        "site": "Ngaoundere",
        "nodes": [{"id": "FGT-NGAOUNDERE", "kind": "firewall"}],
        "links": [],
        "coverage": {"score": 25, "applicable_coverage": 100, "known_scope_coverage": 25, "unresolved_expected_infrastructure": ["config_freshness", "neighbor_discovery"]},
        "knowledge_gaps": [],
    }
    trust, reason = classify_site_trust(model_ngaoundere)
    assert trust == "LIMITED"
    assert "pare-feu" in reason

    # 4. Modèle Unknown
    assert classify_site_trust({})[0] == "UNKNOWN"


def test_multisite_summary_and_authority_gate(monkeypatch):
    """Vérifie l'agrégation multi-sites et le verrou d'autorité :
    authoritative reste False tant qu'un site critique est PARTIAL ou LIMITED."""
    mock_devices = [
        {"id": 1, "hostname": "SW_YDE1", "site": "Yaounde"},
        {"id": 2, "hostname": "SW_BCH1", "site": "Beach"},
        {"id": 3, "hostname": "FGT_NGD", "site": "Ngaoundere"},
    ]
    monkeypatch.setattr("naica.database.db.list_devices", lambda: mock_devices)

    def mock_build_topo(site):
        if site == "Yaounde":
            return {
                "site": "Yaounde",
                "nodes": [{"id": "SW_YDE1", "kind": "access", "known": True, "stale": False}],
                "links": [{"id": "L1", "evidence": {"state": "confirmed", "stale": False}}],
                "coverage": {"score": 85, "applicable_coverage": 85, "known_scope_coverage": 85, "unresolved_expected_infrastructure": []},
                "wan": {"state": "ok", "links": [{"operator": "Orange"}]},
                "knowledge_gaps": [],
            }
        elif site == "Beach":
            return {
                "site": "Beach",
                "nodes": [{"id": "SW_BCH1", "kind": "access", "known": True, "stale": False}],
                "links": [
                    {"id": f"L_stale_{i}", "stale": True, "evidence": {"state": "confirmed", "stale": True}} for i in range(5)
                ] + [
                    {"id": f"L_fresh_{i}", "stale": False, "evidence": {"state": "confirmed", "stale": False}} for i in range(10)
                ] + [
                    {"id": "L_inf_1", "stale": False, "evidence": {"state": "inferred", "stale": False}}
                ],
                "coverage": {"score": 77, "applicable_coverage": 77, "known_scope_coverage": 77, "unresolved_expected_infrastructure": []},
                "wan": {"state": "ok", "links": [{"operator": "MTN"}]},
                "knowledge_gaps": [],
            }
        elif site == "Ngaoundere":
            return {
                "site": "Ngaoundere",
                "nodes": [{"id": "FGT_NGD", "kind": "firewall", "known": True, "stale": False}],
                "links": [],
                "coverage": {"score": 25, "applicable_coverage": 100, "known_scope_coverage": 25, "unresolved_expected_infrastructure": ["config_freshness"]},
                "wan": {"state": "unknown", "links": []},
                "knowledge_gaps": [],
            }
        return None

    monkeypatch.setattr("naica.multisite.build_site_topology", mock_build_topo)

    summary = build_multisite_summary()
    assert summary["multi_site_map_available"] is True
    # Doit être False car Beach est PARTIAL et Ngaoundere est LIMITED
    assert summary["multi_site_map_authoritative"] is False
    assert len(summary["authority_criteria"]["reasons"]) == 2

    # Vérification des décomptes explicites pour Beach
    beach = next(s for s in summary["sites"] if s["site"] == "Beach")
    assert beach["trust_state"] == "PARTIAL"
    assert beach["confirmed_links"] == 15
    assert beach["fresh_confirmed_links"] == 10
    assert beach["stale_confirmed_links"] == 5
    assert beach["inferred_links"] == 1
    assert beach["total_links"] == 16
    assert beach["total_fresh_links"] == 11
    assert beach["topology_unresolved_links"] == 0
    assert beach["live_unresolved_or_stale_links"] == 5

    # Vérification de Ngaoundéré
    ngd = next(s for s in summary["sites"] if s["site"] == "Ngaoundere")
    assert ngd["trust_state"] == "LIMITED"
    assert ngd["governing_coverage"] == 25


def test_wan_technology_remains_unknown_without_evidence(monkeypatch):
    """La technologie WAN ne doit jamais être devinée (MPLS/fibre/...) sans preuve explicite.
    Aucun lien physique inter-sites ne doit être créé fictivement."""
    mock_devices = [{"id": 1, "hostname": "SW1", "site": "Yaounde"}]
    monkeypatch.setattr("naica.database.db.list_devices", lambda: mock_devices)
    monkeypatch.setattr("naica.multisite.build_site_topology", lambda s: {
        "site": "Yaounde", "nodes": [{"id": "SW1", "kind": "access", "known": True}], "links": [],
        "coverage": {"score": 85}, "wan": {"state": "ok", "links": [{"operator": "Camtel"}]},
    })

    topo = build_multisite_topology()
    assert topo["wan"]["technology"] == "unknown"
    assert topo["wan"]["inter_site_physical_links"] == []

    summary = build_multisite_summary()
    for s in summary["sites"]:
        assert s["wan_evidence"]["technology"] == "unknown"


from pathlib import Path
from naica.database import db

@pytest.fixture(scope="module")
def use_cfao_db(tmp_path_factory):
    # Indépendant du répertoire courant : racine du dépôt, backend/, ou emplacement relatif au fichier.
    p = Path("backend/data/naica.db").resolve()
    if not p.exists():
        p = Path("data/naica.db").resolve()
    if not p.exists():
        p = (Path(__file__).resolve().parents[1] / "data" / "naica.db")
    if not p.exists():
        pytest.skip("backend/data/naica.db indisponible")
    import os
    import shutil
    tmp_dir = tmp_path_factory.mktemp("cfao_ms_db")
    tmp_db = tmp_dir / "naica.db"
    shutil.copy2(p, tmp_db)
    orig = db.DB_PATH
    db.DB_PATH = tmp_db
    orig_now = os.environ.get("NAICA_NOW")
    os.environ["NAICA_NOW"] = "2026-10-14T18:20:51"
    yield tmp_db
    db.DB_PATH = orig
    if orig_now is not None:
        os.environ["NAICA_NOW"] = orig_now
    else:
        os.environ.pop("NAICA_NOW", None)


def test_counters_invariants_synthetic(monkeypatch, tmp_path):
    # Hermétique : build_site_cartography choisit sa branche de classification selon que la base contient
    # des configs/sessions (`if fg_by_site or dev_cfgs or host_disc`). La base de session partagée est
    # contaminée par d'autres tests ; ce test fixe donc sa propre base vide.
    from naica.database import db as _db
    monkeypatch.setattr(_db, "DB_PATH", tmp_path / "multisite_synth.db")
    _db.init_db()
    """Valide les invariants stricts sur un modèle synthétique :
    - modelled == live_collected + indirectly_observed + stale_only
    - indirectly_observed != live_collected
    - stale_only != fresh
    - total_links == fresh_conf + stale_conf + fresh_inf + stale_inf
    """
    mock_devices = [
        {"id": 1, "hostname": "SW1", "site": "TestSite", "role": "core"},
        {"id": 2, "hostname": "SW2", "site": "TestSite", "role": "access"},
    ]
    monkeypatch.setattr("naica.database.db.list_devices", lambda: mock_devices)

    mock_topo = {
        "site": "TestSite",
        "nodes": [
            {"id": "SW1", "kind": "core", "known": True, "stale": False},
            {"id": "SW2", "kind": "access", "known": True, "stale": True},
            {"id": "AP1", "kind": "ap", "known": False, "stale": False},
        ],
        "links": [
            {"id": "L1", "stale": False, "evidence": {"state": "confirmed", "stale": False}},
            {"id": "L2", "stale": True, "evidence": {"state": "confirmed", "stale": True}},
            {"id": "L3", "stale": False, "evidence": {"state": "inferred", "stale": False}},
            {"id": "L4", "stale": True, "evidence": {"state": "inferred", "stale": True}},
        ],
        "coverage": {"score": 75, "applicable_coverage": 75, "known_scope_coverage": 75, "unresolved_expected_infrastructure": []},
        "wan": {"state": "ok", "links": []},
        "knowledge_gaps": [],
    }
    monkeypatch.setattr("naica.multisite.build_site_topology", lambda s: mock_topo)

    summary = build_multisite_summary()
    assert len(summary["sites"]) == 1
    s = summary["sites"][0]

    assert s["modelled_devices"] == 3
    assert s["live_collected_devices"] == 1
    assert s["stale_only_devices"] == 1
    assert s["indirectly_observed_devices"] == 1
    assert s["modelled_devices"] == s["live_collected_devices"] + s["indirectly_observed_devices"] + s["stale_only_devices"]

    assert s["confirmed_links"] == 2
    assert s["fresh_confirmed_links"] == 1
    assert s["stale_confirmed_links"] == 1
    assert s["inferred_links"] == 2
    assert s["fresh_inferred_links"] == 1
    assert s["stale_inferred_links"] == 1
    assert s["total_links"] == 4
    assert s["total_fresh_links"] == 2
    assert s["total_links"] == s["fresh_confirmed_links"] + s["stale_confirmed_links"] + s["fresh_inferred_links"] + s["stale_inferred_links"]


def test_explicit_device_counters_and_invariants_pure(use_cfao_db):
    """Valide les invariants réels sur la flotte CFAO :
    - Yaoundé : 11 connus, 14 modélisés, 10 live, 4 indirects, 1 injoignable, 0 obsolète ; 13 liens (12 confirmés + 1 inféré)
    - Beach : 15 connus, 16 modélisés, 12 live, 1 indirect, 3 obsolètes, 3 injoignables ; 16 liens (15 confirmés [10 frais, 5 obsolètes] + 1 inféré)
    - Invariants valides sur les 7 sites.
    """
    summary = build_multisite_summary()
    assert summary["multi_site_map_available"] is True
    assert summary["multi_site_map_authoritative"] is False

    sites = {s["site"]: s for s in summary["sites"]}

    # 1. Yaoundé
    yde = sites["Yaounde"]
    assert yde["known_devices"] == 11
    assert yde["modelled_devices"] == 14
    assert yde["live_collected_devices"] == 10
    assert yde["indirectly_observed_devices"] == 4
    assert yde["unreachable_devices"] == 1
    assert yde["stale_only_devices"] == 0
    # Invariant modelled = live + ind + stale
    assert yde["modelled_devices"] == yde["live_collected_devices"] + yde["indirectly_observed_devices"] + yde["stale_only_devices"]
    # Liens Yaoundé réconciliés : exactement 13 (12 confirmés + 1 inféré)
    assert yde["confirmed_links"] == 12
    assert yde["fresh_confirmed_links"] == 12
    assert yde["stale_confirmed_links"] == 0
    assert yde["inferred_links"] == 1
    assert yde["fresh_inferred_links"] == 1
    assert yde["stale_inferred_links"] == 0
    assert yde["total_links"] == 13
    assert yde["total_fresh_links"] == 13

    # 2. Beach
    bch = sites["Beach"]
    assert bch["known_devices"] == 15
    assert bch["modelled_devices"] == 16
    assert bch["live_collected_devices"] == 12
    assert bch["indirectly_observed_devices"] == 1
    assert bch["stale_only_devices"] == 3
    assert bch["unreachable_devices"] == 3
    # Invariant
    assert bch["modelled_devices"] == bch["live_collected_devices"] + bch["indirectly_observed_devices"] + bch["stale_only_devices"]
    # Liens Beach
    assert bch["confirmed_links"] == 15
    assert bch["fresh_confirmed_links"] == 10
    assert bch["stale_confirmed_links"] == 5
    assert bch["inferred_links"] == 1
    assert bch["total_links"] == 16
    assert bch["total_fresh_links"] == 11

    # 3. Tous les 7 sites : invariants stricts
    for s in summary["sites"]:
        assert s["modelled_devices"] == s["live_collected_devices"] + s["indirectly_observed_devices"] + s["stale_only_devices"]
        assert s["total_links"] == s["fresh_confirmed_links"] + s["stale_confirmed_links"] + s["fresh_inferred_links"] + s["stale_inferred_links"]
        assert s["confirmed_links"] == s["fresh_confirmed_links"] + s["stale_confirmed_links"]
        assert s["inferred_links"] == s["fresh_inferred_links"] + s["stale_inferred_links"]
        assert s["total_fresh_links"] == s["fresh_confirmed_links"] + s["fresh_inferred_links"]


def test_per_site_discovery_provenance_distinct_sessions(use_cfao_db):
    """Vérifie que la provenance par site expose les sessions réelles distinctes :
    Bonaberi n'est PAS issu de la session 20261014-114946-cd350d mais de 20261014-104757-82b940."""
    summary = build_multisite_summary()
    sites = {s["site"]: s for s in summary["sites"]}

    bna = sites["Bonaberi"]
    assert bna["latest_discovery_session_id"] == "20261014-104757-82b940"
    assert "20261014-104757-82b940" in bna["evidence_sessions"]
    assert bna["latest_live_collection_at"] == "2026-10-14 10:56:46"

    yde = sites["Yaounde"]
    assert yde["latest_discovery_session_id"] == "20261014-114946-cd350d"
    assert yde["latest_live_collection_at"] == "2026-10-14 11:53:48"

    bch = sites["Beach"]
    assert bch["latest_discovery_session_id"] == "20261014-114946-cd350d"
    assert bch["latest_live_collection_at"] == "2026-10-14 12:01:39"
    assert len(bch["evidence_sessions"]) >= 2
    assert "20261014-095419-2623b0" in bch["evidence_sessions"]
    assert "20261014-114946-cd350d" in bch["evidence_sessions"]


def test_link_provenance_retained_on_topology(use_cfao_db):
    """Chaque lien doit porter sa provenance d'observation et de session."""
    from naica.site_intel import build_site_topology
    topo = build_site_topology("Yaounde")
    links = topo.get("links", [])
    assert len(links) == 13

    for l in links:
        assert "source_session_id" in l
        assert "source_device" in l
        assert "source_observation_at" in l
        assert "state" in l
        assert "provenance" in l
        assert isinstance(l["provenance"], list)
        assert len(l["provenance"]) >= 1


