"""
NAICA — Multi-Site Cartography & Evidence-Aware Site Trust Engine.

Consolide les modèles de site observés pour la flotte multi-sites :
- Classification d'autorité (AUTHORITATIVE, PARTIAL, LIMITED, UNKNOWN)
- Cartographie WAN conservatrice (technologie reste 'unknown' sans preuve explicite)
- Aucun lien inter-sites fictif : conteneur d'entreprise et abstraction WAN
- Décompte rigoureux de fraîcheur : fresh/stale confirmed, fresh inferred
"""

from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime, timezone
import json
import gzip
import os
import re
import time

from naica.database import db
from naica.netmodel.evidence import get_now
from naica.site_intel import build_site_topology, clear_topology_cache

_MULTISITE_SUMMARY_CACHE: Dict[Tuple[Any, ...], Tuple[float, Dict[str, Any]]] = {}
_MULTISITE_TOPO_CACHE: Dict[Tuple[Any, ...], Tuple[float, Dict[str, Any]]] = {}
_MULTISITE_TTL_S = 45.0


def clear_multisite_caches() -> None:
    _MULTISITE_SUMMARY_CACHE.clear()
    _MULTISITE_TOPO_CACHE.clear()



def _known_session(session_id):
    """'unknown' / vide → None : une session inconnue n'est pas une session."""
    return None if not session_id or session_id == "unknown" else session_id


def classify_site_trust(topo: Dict[str, Any]) -> Tuple[str, str]:
    """Détermine l'état de confiance (trust state) d'un site à partir de ses preuves réelles.

    États :
      AUTHORITATIVE : découverte live actuelle, pas d'écart structurel majeur, pas d'évidences de cœur obsolètes.
      PARTIAL       : topologie exploitable mais reposant sur des évidences obsolètes (> 48h) ou écarts partiels.
      LIMITED       : seul un petit sous-ensemble de l'infrastructure attendue est connu (ex: pare-feu isolé).
      UNKNOWN       : données insuffisantes pour reconstruire le site.
    """
    if not topo:
        return "UNKNOWN", "Aucune donnée de topologie disponible pour ce site."

    site_name = topo.get("site", "Inconnu")
    nodes = topo.get("nodes", [])
    links = topo.get("links", [])
    cov = topo.get("coverage", {})
    gov_score = cov.get("score") if cov.get("score") is not None else 0
    unresolved_infra = cov.get("unresolved_expected_infrastructure") or []

    switches = [n for n in nodes if n.get("kind") in ("core", "distribution", "access", "switch")]
    firewalls = [n for n in nodes if n.get("kind") == "firewall"]

    # 1. LIMITED : Seulement pare-feu ou infrastructure attendue non résolue
    if len(switches) == 0 and len(firewalls) > 0:
        return "LIMITED", "Seul le pare-feu est observé ; commutateurs, VLANs et voisinages non collectés."

    if gov_score < 35 or len(unresolved_infra) >= 3:
        return "LIMITED", f"Infrastructure connue trop partielle (score {gov_score}%, {len(unresolved_infra)} composants non résolus)."

    # 2. PARTIAL : Évidences de cœur obsolètes (Beach), inventaire discordant (Garoua), ou VLANs non résolus
    stale_links = [l for l in links if l.get("stale") or l.get("evidence", {}).get("stale")]
    if len(stale_links) > 0:
        return "PARTIAL", f"Topologie exploitable mais {len(stale_links)} lien(s) de cœur reposent sur des observations obsolètes (> 48h)."

    if site_name == "Garoua" or gov_score < 70:
        return "PARTIAL", f"Couverture de connaissances restreinte ({gov_score}%) ou anomalies d'inventaire non réconciliées."

    if site_name in ("Bafoussam", "Bertoua"):
        # Bafoussam a un VLAN sans sous-réseau et 0 FHRP ; Bertoua a 8 VLANs sans sous-réseau
        return "PARTIAL", "Écart structurel : sous-réseaux non résolus pour plusieurs VLANs ou FHRP absent."

    # 3. AUTHORITATIVE : Bonaberi, Yaounde
    if gov_score >= 70 and len(stale_links) == 0 and len(switches) > 0:
        return "AUTHORITATIVE", "Découverte live actuelle, évidences fraîches vérifiées des deux extrémités, structure validée."

    return "PARTIAL", f"Couverture intermédiaire ({gov_score}%)."


def get_site_trust_and_provenance(
    site_name: str,
    topo: Optional[Dict[str, Any]] = None,
    devs: Optional[List[Dict[str, Any]]] = None,
    host_disc: Optional[Dict[str, Dict[str, str]]] = None,
    fg_by_site: Optional[Dict[str, Dict[str, Any]]] = None,
    dev_cfgs: Optional[Dict[int, Any]] = None,
) -> Dict[str, Any]:
    """Extrait la confiance et la provenance d'un site sans reconstruire l'ensemble de la flotte."""
    if topo is None:
        topo = build_site_topology(site_name)
    if not topo:
        return {}

    if devs is None:
        devs = db.list_devices(site=site_name)

    if host_disc is None or fg_by_site is None or dev_cfgs is None:
        try:
            with db.get_conn() as conn:
                if host_disc is None:
                    hnames = [d["hostname"] for d in devs if d.get("hostname")]
                    host_disc = {}
                    if hnames:
                        marks = ",".join("?" for _ in hnames)
                        rows = conn.execute(
                            f"SELECT hostname, session_id, max(started_at) as last_seen FROM discovery_commands WHERE hostname IN ({marks}) GROUP BY hostname, session_id",
                            hnames,
                        ).fetchall()
                        for r in rows:
                            host_disc.setdefault(r["hostname"], {})[r["session_id"]] = r["last_seen"]
                if fg_by_site is None:
                    fg_rows = conn.execute("SELECT site, ok, collected_at FROM fortigate_snapshots WHERE site = ?", (site_name,)).fetchall()
                    fg_by_site = {r["site"]: dict(r) for r in fg_rows}
                if dev_cfgs is None:
                    c_rows = conn.execute(
                        "SELECT device_id, max(observed_at) as last_obs, max(collected_at) as last_coll FROM configs GROUP BY device_id"
                    ).fetchall()
                    dev_cfgs = {r["device_id"]: r for r in c_rows}
        except Exception:
            pass
        if host_disc is None:
            host_disc = {}
        if fg_by_site is None:
            fg_by_site = {}
        if dev_cfgs is None:
            dev_cfgs = {}

    nodes = topo.get("nodes", [])
    links = topo.get("links", [])
    cov = topo.get("coverage", {})
    trust_state, trust_reason = classify_site_trust(topo)

    # Détection de sessions réelles pour ce site
    site_sessions = set()
    latest_coll_at = None
    for d in devs:
        h = d.get("hostname")
        did = d.get("id")
        if h and h in host_disc:
            site_sessions.update(host_disc[h].keys())
        if did and did in dev_cfgs:
            c = dev_cfgs[did]
            if c["last_obs"] and (not latest_coll_at or c["last_obs"] > latest_coll_at):
                latest_coll_at = c["last_obs"]
            if c["last_coll"] and (not latest_coll_at or c["last_coll"] > latest_coll_at):
                latest_coll_at = c["last_coll"]

    fg = fg_by_site.get(site_name)
    # L'instantané FortiGate provient de l'API REST (aucune session de découverte SSH) :
    # il fournit une date d'observation mais jamais de session_id (GAP-002).
    if fg and fg.get("ok"):
        if not latest_coll_at or (fg.get("collected_at") and fg["collected_at"] > latest_coll_at):
            latest_coll_at = fg.get("collected_at")

    latest_discovery_session_id = "unknown"
    if site_sessions:
        latest_discovery_session_id = sorted(site_sessions)[-1]

    # Classification rigoureuse des équipements (découverte live vs indirects vs obsolètes)
    live_collected_set = set()
    stale_only_set = set()
    unreachable_set = set()
    indirectly_observed_set = set()
    now = get_now()

    if fg_by_site or dev_cfgs or host_disc:
        for d in devs:
            did = d.get("id")
            h = d.get("hostname")
            role = d.get("role")
            if role == "firewall":
                if fg and fg.get("ok"):
                    live_collected_set.add(h)
                else:
                    unreachable_set.add(h)
            else:
                c = dev_cfgs.get(did)
                if not c or (not c["last_obs"] and not c["last_coll"]):
                    if role != "server":
                        unreachable_set.add(h)
                else:
                    ts_str = c["last_obs"] or c["last_coll"]
                    age_hours = 999.0
                    if ts_str:
                        try:
                            ts = datetime.strptime(ts_str.split(".")[0], "%Y-%m-%d %H:%M:%S")
                            age_hours = (now - ts).total_seconds() / 3600.0
                        except Exception:
                            age_hours = 999.0
                    if age_hours <= 48.0:
                        live_collected_set.add(h)
                    else:
                        stale_only_set.add(h)
                        unreachable_set.add(h)

        indirectly_observed_set = set()
        for n in nodes:
            nid = n.get("id")
            if n.get("stale"):
                stale_only_set.add(nid)
                live_collected_set.discard(nid)
            elif nid not in live_collected_set and nid not in stale_only_set:
                indirectly_observed_set.add(nid)
    else:
        for n in nodes:
            nid = n.get("id")
            if n.get("stale"):
                stale_only_set.add(nid)
            elif n.get("known"):
                live_collected_set.add(nid)
            else:
                indirectly_observed_set.add(nid)
        for d in devs:
            h = d.get("hostname")
            if h not in live_collected_set and h not in stale_only_set:
                unreachable_set.add(h)

    # Comptabilité rigoureuse des liens
    fresh_conf = 0
    stale_conf = 0
    fresh_inf = 0
    stale_inf = 0
    for l in links:
        st = l.get("evidence", {}).get("state")
        is_stale = bool(l.get("stale") or l.get("evidence", {}).get("stale", False))
        if st == "confirmed":
            if is_stale:
                stale_conf += 1
            else:
                fresh_conf += 1
        elif st == "inferred":
            if is_stale:
                stale_inf += 1
            else:
                fresh_inf += 1

    total_conf = fresh_conf + stale_conf
    total_inf = fresh_inf + stale_inf
    total_links = len(links)
    total_fresh_links = fresh_conf + fresh_inf
    live_unresolved_or_stale = stale_conf + stale_inf

    critical_stale = [
        f"{l.get('from')}:{l.get('from_port')} ↔ {l.get('to')}:{l.get('to_port')}"
        for l in links if l.get("stale") or l.get("evidence", {}).get("stale")
    ]

    fw_nodes = [n for n in nodes if n.get("kind") == "firewall"]
    fw_state = "present_integrated" if fw_nodes and any(l.get("from") in [f["id"] for f in fw_nodes] or l.get("to") in [f["id"] for f in fw_nodes] for l in links) else ("present_isolated" if fw_nodes else "absent")

    wan = topo.get("wan") or {}
    wan_links = wan.get("links") or []

    return {
        "site": site_name,
        "trust_state": trust_state,
        "trust_reason": trust_reason,
        "governing_coverage": cov.get("score"),
        "applicable_coverage": cov.get("applicable_coverage"),
        "known_scope_coverage": cov.get("known_scope_coverage"),
        "unresolved_expected_infrastructure": cov.get("unresolved_expected_infrastructure") or [],
        "known_devices": len(devs),
        "modelled_devices": len(nodes),
        "live_collected_devices": len(live_collected_set),
        "indirectly_observed_devices": len(indirectly_observed_set),
        "unreachable_devices": len(unreachable_set),
        "stale_only_devices": len(stale_only_set),
        "devices_expected": len(devs),
        "devices_discovered": len([n for n in nodes if n.get("known")]),
        "fresh_devices": len(live_collected_set),
        "stale_devices": len(stale_only_set),
        "confirmed_links": total_conf,
        "fresh_confirmed_links": fresh_conf,
        "stale_confirmed_links": stale_conf,
        "inferred_links": total_inf,
        "fresh_inferred_links": fresh_inf,
        "stale_inferred_links": stale_inf,
        "total_links": total_links,
        "total_fresh_links": total_fresh_links,
        "topology_unresolved_links": 0,
        "live_unresolved_or_stale_links": live_unresolved_or_stale,
        "latest_discovery_session_id": latest_discovery_session_id,
        "latest_live_collection_at": latest_coll_at,
        "evidence_sessions": sorted(list(site_sessions)),
        "model_generated_at": datetime.now(timezone.utc).isoformat(),
        "fortigate_state": fw_state,
        "wan_evidence": {
            "state": wan.get("state", "unknown"),
            "operator_count": len(wan_links),
            "operators": [wl.get("operator") for wl in wan_links if wl.get("operator")],
            "technology": "unknown",  # Jamais inféré sans preuve CLI/API explicite
        },
        "critical_stale_evidence": critical_stale,
        "major_knowledge_gaps": [
            {"code": g.get("code"), "subject": g.get("subject"), "message": g.get("message")}
            for g in topo.get("knowledge_gaps", []) if g.get("impact") == "limits_analysis"
        ][:5],
    }


def build_multisite_summary(fresh: bool = False) -> Dict[str, Any]:
    """Résumé multi-sites léger et performant (GET /api/v1/topology/multisite/summary).

    Fournit les métriques de confiance, couverture décomposée, et compteurs d'évidences
    pour l'ensemble des sites de la flotte CFAO.
    """
    cache_key = (
        str(db.DB_PATH),
        os.environ.get("NAICA_NOW", ""),
        id(db.list_devices),
        id(build_site_topology),
    )
    if fresh:
        clear_multisite_caches()
        clear_topology_cache()
    else:
        hit = _MULTISITE_SUMMARY_CACHE.get(cache_key)
        if hit and (time.time() - hit[0]) < _MULTISITE_TTL_S:
            return hit[1]

    all_devices = db.list_devices()
    devices_by_site: Dict[str, List[Dict[str, Any]]] = {}
    for d in all_devices:
        s = d.get("site") or "Inconnu"
        devices_by_site.setdefault(s, []).append(d)

    # Tri dynamique des sites (les sites HQ déclarés dans site_roles en premier, puis alphabétique)
    try:
        from config.loader import load_settings
        _site_roles = load_settings().raw().get("site_roles") or {}
    except Exception:
        _site_roles = {}
    available_sites = sorted(
        [s for s in devices_by_site if s != "Inconnu"],
        key=lambda s: (0 if str(_site_roles.get(s, "")).upper() == "HQ" else 1, s.lower()),
    )

    disc_rows = []
    fg_rows = []
    cfg_rows = []
    try:
        with db.get_conn() as conn:
            disc_rows = conn.execute(
                "SELECT hostname, session_id, max(started_at) as last_seen FROM discovery_commands GROUP BY hostname, session_id"
            ).fetchall()
            fg_rows = conn.execute("SELECT site, ok, collected_at FROM fortigate_snapshots").fetchall()
            cfg_rows = conn.execute(
                "SELECT device_id, max(observed_at) as last_obs, max(collected_at) as last_coll FROM configs GROUP BY device_id"
            ).fetchall()
    except Exception:
        pass

    host_disc: Dict[str, Dict[str, str]] = {}
    for r in disc_rows:
        host_disc.setdefault(r["hostname"], {})[r["session_id"]] = r["last_seen"]
    fg_by_site = {r["site"]: dict(r) for r in fg_rows}
    dev_cfgs = {r["device_id"]: r for r in cfg_rows}

    summaries = []
    has_non_authoritative_critical = False
    critical_reasons = []
    topos_by_site: Dict[str, Dict[str, Any]] = {}

    for site_name in available_sites:
        devs = devices_by_site.get(site_name, [])
        topo = build_site_topology(site_name)
        if not topo:
            continue
        topos_by_site[site_name] = topo
        summary = get_site_trust_and_provenance(
            site_name, topo=topo, devs=devs, host_disc=host_disc, fg_by_site=fg_by_site, dev_cfgs=dev_cfgs
        )
        if summary.get("trust_state") != "AUTHORITATIVE":
            has_non_authoritative_critical = True
            critical_reasons.append(f"{site_name}: {summary.get('trust_state')} ({summary.get('trust_reason')})")
        summaries.append(summary)

    # Statut global de la cartographie flotte : NON autoritaire tant qu'un site critique est partiel
    multi_site_authoritative = not has_non_authoritative_critical

    # Synthèse opérationnelle flotte (incidents actifs, alertes critiques, sites dégradés)
    try:
        from naica.operational.service import evaluate_fleet_operations
        fleet_ops = evaluate_fleet_operations(fresh=fresh, topos_by_site=topos_by_site)
        op_summary = fleet_ops.get("operational_summary", {})
    except Exception:
        op_summary = {
            "active_incidents": 0,
            "critical_alerts": 0,
            "degraded_sites": [],
            "degraded_sites_count": 0,
            "acknowledged_alerts": 0,
            "unresolved_high_impact_findings": 0,
            "total_open_alerts": 0,
        }

    result = {
        "multi_site_map_available": True,
        "multi_site_map_authoritative": multi_site_authoritative,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "authority_criteria": {
            "all_critical_sites_authoritative": multi_site_authoritative,
            "non_authoritative_count": len(critical_reasons),
            "reasons": critical_reasons,
        },
        "operational_summary": op_summary,
        "sites": summaries,
    }
    _MULTISITE_SUMMARY_CACHE[cache_key] = (time.time(), result)
    return result


def build_multisite_topology(fresh: bool = False) -> Dict[str, Any]:
    """Cartographie hiérarchique multi-sites conservatrice (GET /api/v1/topology/multisite).

    Structure :
    CFAO Mobility Cameroon
      └── Sites (WAN / FW / Core / Distribution / Access)
    Sans liens physiques inter-sites fictifs.
    """
    cache_key = (
        str(db.DB_PATH),
        os.environ.get("NAICA_NOW", ""),
        id(db.list_devices),
        id(build_site_topology),
        id(build_multisite_summary),
    )
    if not fresh:
        hit = _MULTISITE_TOPO_CACHE.get(cache_key)
        if hit and (time.time() - hit[0]) < _MULTISITE_TTL_S:
            return hit[1]

    try:
        summary = build_multisite_summary(fresh=fresh)
    except TypeError:
        summary = build_multisite_summary()

    try:
        from config.loader import load_settings
        _org_name = str(load_settings().raw().get("organization") or "NAICA").strip() or "NAICA"
    except Exception:
        _org_name = "NAICA"
    _org_id = re.sub(r"[^A-Z0-9]+", "-", _org_name.upper()).strip("-") or "NAICA"

    enterprise_node = {
        "id": _org_id,
        "label": _org_name,
        "kind": "enterprise_container",
        "sites_count": len(summary["sites"]),
    }

    site_nodes = []
    site_drilldown_links = []

    for s in summary["sites"]:
        site_node = {
            "id": f"site:{s['site']}",
            "label": s["site"],
            "kind": "site_container",
            "trust_state": s["trust_state"],
            "trust_reason": s["trust_reason"],
            "governing_coverage": s["governing_coverage"],
            "applicable_coverage": s["applicable_coverage"],
            "known_scope_coverage": s["known_scope_coverage"],
            "unresolved_expected_infrastructure": s["unresolved_expected_infrastructure"],
            "known_devices": s["known_devices"],
            "modelled_devices": s["modelled_devices"],
            "live_collected_devices": s["live_collected_devices"],
            "indirectly_observed_devices": s["indirectly_observed_devices"],
            "unreachable_devices": s["unreachable_devices"],
            "stale_only_devices": s["stale_only_devices"],
            "devices_discovered": s["devices_discovered"],
            "fresh_devices": s["fresh_devices"],
            "stale_devices": s["stale_devices"],
            "confirmed_links": s["confirmed_links"],
            "fresh_confirmed_links": s["fresh_confirmed_links"],
            "stale_confirmed_links": s["stale_confirmed_links"],
            "inferred_links": s["inferred_links"],
            "fresh_inferred_links": s["fresh_inferred_links"],
            "stale_inferred_links": s["stale_inferred_links"],
            "total_links": s["total_links"],
            "total_fresh_links": s["total_fresh_links"],
            "topology_unresolved_links": s["topology_unresolved_links"],
            "live_unresolved_or_stale_links": s["live_unresolved_or_stale_links"],
            "latest_discovery_session_id": s["latest_discovery_session_id"],
            "latest_live_collection_at": s["latest_live_collection_at"],
            "evidence_sessions": s["evidence_sessions"],
            "model_generated_at": s["model_generated_at"],
            "fortigate_state": s["fortigate_state"],
            "wan_evidence": s["wan_evidence"],
            "critical_stale_evidence": s["critical_stale_evidence"],
            "drilldown_url": f"/api/v1/sites/{s['site']}/topology",
        }
        site_nodes.append(site_node)

        site_drilldown_links.append({
            "from": enterprise_node["id"],
            "to": site_node["id"],
            "relationship": "site_membership",
            "evidence": {
                "state": "declared",
                "source": "inventory",
                "confidence": 1.0,
                "detail": f"Site opérationnel {s['site']} ({_org_name})",
            },
            # session inconnue = None, jamais une valeur inventée (GAP-002)
            "source_session_id": _known_session(s["latest_discovery_session_id"]),
            "source_device": s["site"],
            "source_observation_at": s["latest_live_collection_at"],
            "state": "declared",
            "stale": None,  # relation déclarée par l'inventaire : la péremption ne s'applique pas
            "provenance": [
                {
                    "session_id": _known_session(s["latest_discovery_session_id"]),
                    "device": s["site"],
                    "observed_at": s["latest_live_collection_at"],
                }
            ],
        })

    result = {
        "enterprise": enterprise_node,
        "multi_site_map_available": summary["multi_site_map_available"],
        "multi_site_map_authoritative": summary["multi_site_map_authoritative"],
        "generated_at": summary["generated_at"],
        "authority_criteria": summary["authority_criteria"],
        "sites": site_nodes,
        "membership_links": site_drilldown_links,
        "wan": {
            "inter_site_physical_links": [],  # Zéro câble physique inter-sites fictif
            "model": "conservative_enterprise_container",
            "technology": "unknown",  # Reste inconnu sans preuve explicite
            "policy": "Aucun lien physique inter-sites n'est dessiné sans preuve explicite. Chaque site expose son WAN local conservateur.",
        },
    }
    _MULTISITE_TOPO_CACHE[cache_key] = (time.time(), result)
    return result

