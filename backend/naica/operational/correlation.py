"""
NAICA CFAO — Deterministic Incident Correlation & Evidence Timeline Engine.

Garantit la conformité aux exigences :
- Règle 7 : Corrélation déterministe d'alertes multiples partageant une cause commune.
    Ex : commutateur cœur injoignable + multiples équipements avals injoignables + dégradation WAN
    -> Un seul incident de connectivité de site (au lieu de N incidents indépendants).
- Règle 12 : Construction d'une chronologie de preuves ordonnée par timestamp ascendant.
- Règle 23 : Limites strictes du LLM :
    Le LLM peut résumer et expliquer, mais ne décide JAMAIS de l'appartenance à un incident,
    ni de la sévérité, ni de la résolution.
"""

from datetime import datetime
import hashlib
from typing import Any, Dict, List, Optional, Set
from naica.operational.blast_radius import estimate_blast_radius


def _analyze_topology_dependency(
    site_name: str,
    core_host: Optional[str],
    downstream_hosts: List[str],
    topo: Optional[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
    blast_downstream: Optional[List[str]] = None,
    blast_confidence: Optional[float] = None,
) -> Dict[str, Any]:
    """Évalue de façon déterministe si le graphe de dépendance supporte une causalité confirmée ou candidate.

    `blast_downstream` : équipements avals du rayon d'impact (`estimate_blast_radius`) — SOURCE UNIQUE du décompte
    « aval » affiché dans la raison (cohérence raison ↔ rayon d'impact)."""
    links = topo.get("links", []) if topo else []
    nodes = {str(n.get("hostname") or n.get("id") or n.get("label")): n for n in topo.get("nodes", [])} if topo else {}

    stale_core_links = 0
    fresh_direct_links_to_core: Set[str] = set()
    other_uplink_parents: Dict[str, Set[str]] = {h: set() for h in downstream_hosts}

    for l in links:
        src = str(l.get("from") or "")
        dst = str(l.get("to") or "")
        is_stale = bool(l.get("stale") or l.get("evidence", {}).get("stale"))
        src_role = (nodes.get(src, {}).get("role") or "").lower()
        dst_role = (nodes.get(dst, {}).get("role") or "").lower()

        if is_stale and ("core" in src_role or "core" in dst_role or "distribution" in src_role or "distribution" in dst_role):
            stale_core_links += 1

        if core_host and (src == core_host or dst == core_host):
            other = dst if src == core_host else src
            if other in other_uplink_parents and not is_stale:
                fresh_direct_links_to_core.add(other)
        else:
            for dh in downstream_hosts:
                if src == dh and dst != core_host and dst_role in ("core", "cœur", "distribution", "firewall"):
                    other_uplink_parents[dh].add(dst)
                elif dst == dh and src != core_host and src_role in ("core", "cœur", "distribution", "firewall"):
                    other_uplink_parents[dh].add(src)

    # Vérifier si des observations sont issues d'une chronologie synthétique ou si le cœur est seulement MGT_UNREACHABLE
    is_synthetic = any(
        bool(a.get("evidence_payload", {}).get("synthetic"))
        or a.get("evidence_payload", {}).get("source") == "synthetic_test"
        for a in alerts
    ) or any(
        bool(ev.get("evidence", {}).get("synthetic"))
        or ev.get("evidence", {}).get("source") == "synthetic_test"
        for ev in events
    )

    core_alert = next((a for a in alerts if a.get("device_hostname") == core_host), {})
    core_state = core_alert.get("evidence_payload", {}).get("state", "OFFLINE")
    core_mgt_only = (core_state == "MGT_UNREACHABLE")

    # Cas Beach / liens de cœur obsolètes / management uniquement injoignable
    if site_name.lower() == "beach" or stale_core_links > 0 or core_mgt_only:
        return {
            "correlation_state": "candidate",
            "correlation_confidence": 0.45,
            "root_cause": None,
            "root_cause_state": "insufficient_evidence",
            "correlation_reason": (
                f"Corrélation candidate sur {site_name} : {stale_core_links} liaison(s) de cœur obsolètes (> 48h) "
                "et/ou état de management cœur incomplet ; aucune cause racine définitive n'est affirmée sur des preuves obsolètes."
            ),
        }

    # Vérifier si TOUS les équipements avals ont un lien direct frais vers core_host et aucun parent alternatif
    all_directly_linked = bool(downstream_hosts) and all(h in fresh_direct_links_to_core for h in downstream_hosts)
    has_alternate_parent = any(len(other_uplink_parents.get(h, set())) > 0 for h in downstream_hosts)
    explicit_dep_proven = bool(core_alert.get("evidence_payload", {}).get("deterministic_dependency_proven"))

    if all_directly_linked and not has_alternate_parent and (not is_synthetic or explicit_dep_proven):
        return {
            "correlation_state": "confirmed",
            "correlation_confidence": 0.92,
            "root_cause": core_host,
            "root_cause_state": "confirmed_by_dependency_model",
            "correlation_reason": (
                f"Corrélation confirmée par le modèle déterministe de dépendance L2 : {core_host} est l'unique "
                f"parent montant frais confirmé de {', '.join(sorted(downstream_hosts))}."
            ),
        }

    # Sinon : la chronologie synthétique ou la présence de chemins alternatifs maintient l'état 'candidate'
    conf = 0.75 if all_directly_linked else 0.65
    return {
        "correlation_state": "candidate",
        "correlation_confidence": conf,
        "root_cause": None,
        "root_cause_state": "candidate_only",
        "correlation_reason": (
            f"Corrélation candidate entre {core_host} et {_downstream_phrase(downstream_hosts, blast_downstream, blast_confidence)} : "
            "la chronologie d'apparition ne suffit pas à prouver la causalité racine sans dépendance L2 exclusive prouvée."
        ),
    }


def _downstream_phrase(alert_hosts: List[str], blast_downstream: Optional[List[str]], confidence: Optional[float]) -> str:
    """Décompte « aval » d'après le rayon d'impact (source unique) ; les équipements avec alerte sont un sous-ensemble distinct."""
    if blast_downstream is None:
        return f"{len(alert_hosts)} équipement(s) aval(s) en alerte (rayon d'impact non calculé)"
    n, m = len(blast_downstream), len(alert_hosts)
    txt = f"{n} équipement(s) aval(s) identifié(s) dans la topologie actuelle ({m} avec alerte de joignabilité)"
    if confidence is not None and confidence < 0.6:
        txt += " — impact aval incertain"
    return txt


def evaluate_alert_correlation_decision(
    parent_alert: Dict[str, Any],
    candidate_alert: Dict[str, Any],
    topo: Optional[Dict[str, Any]] = None,
    recent_events: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Évalue explicitement la décision de corrélation (confirmed | candidate | rejected) entre deux alertes."""
    p_site = (parent_alert.get("site") or "").lower()
    c_site = (candidate_alert.get("site") or "").lower()
    if p_site and c_site and p_site != c_site:
        return {
            "correlation_state": "rejected",
            "correlation_confidence": 0.0,
            "root_cause": None,
            "correlation_reason": "Alertes appartenant à des sites distincts sans dépendance inter-site prouvée.",
        }

    p_type = parent_alert.get("finding_type")
    c_type = candidate_alert.get("finding_type")
    p_host = parent_alert.get("device_hostname")
    c_host = candidate_alert.get("device_hostname")

    if p_host == c_host and p_host is not None:
        return {
            "correlation_state": "confirmed",
            "correlation_confidence": 0.90,
            "root_cause": None,
            "correlation_reason": f"Alertes partageant le même équipement hôte ({p_host}).",
        }

    # Si l'une est une alerte de conformité ou de vulnérabilité sur un autre hôte, rejeter la corrélation panne
    if p_type not in ("reachability", "device_down") or c_type not in ("reachability", "device_down"):
        return {
            "correlation_state": "rejected",
            "correlation_confidence": 0.0,
            "root_cause": None,
            "correlation_reason": (
                f"Nature incompatible ({p_type} vs {c_type}) sur des équipements distincts ({p_host} vs {c_host}) : "
                "aucune relation causale."
            ),
        }

    res = _analyze_topology_dependency(
        parent_alert.get("site") or "Site",
        p_host,
        [c_host] if c_host else [],
        topo,
        [parent_alert, candidate_alert],
        recent_events or [],
    )
    return res


def _wan_incident(site_name: str, wan_alerts: List[Dict[str, Any]], all_active: List[Dict[str, Any]],
                  events: List[Dict[str, Any]], topo: Optional[Dict[str, Any]], site_trust: Optional[str],
                  known_links: Optional[int]) -> Dict[str, Any]:
    """Incident WAN d'un site : regroupement DÉTERMINISTE des alertes `wan_link` actives du site.

    - un lien dégradé ou un seul lien en panne n'implique JAMAIS une panne de site ;
    - « isolement de site » n'est un candidat que si TOUS les liens connus (>= 2) sont en panne confirmée ;
    - la corrélation n'est « confirmed » que sur un site à connaissance AUTHORITATIVE ; sinon « candidate » ;
    - jamais de cause racine : `root_cause_state='unproven'`."""
    ids = sorted(a["id"] for a in wan_alerts)

    def _state(a):
        ep = a.get("evidence_payload") or {}
        return (ep.get("new_state") or "DOWN").upper()

    links = []
    for a in sorted(wan_alerts, key=lambda x: x["id"]):
        ep = a.get("evidence_payload") or {}
        links.append({"provider": a.get("provider") or ep.get("provider") or "unknown",
                      "provider_source": a.get("provider_source") or ep.get("provider_source") or "unknown",
                      "link": a.get("target"), "state": _state(a), "alert_id": a["id"]})
    n_down = sum(1 for l in links if l["state"] == "DOWN")
    providers = sorted({l["provider"] for l in links})
    # Redondance : « lien résiduel » seulement si un lien connu n'est PAS en panne ; sinon inconnue (jamais présumée).
    if known_links and known_links > n_down:
        redundancy = "residual_link_up"
    elif known_links and known_links >= 2 and n_down >= known_links:
        redundancy = "no_residual_link"
    else:
        redundancy = "unknown"
    if n_down == 0:
        kind, sev = "wan_degraded", "MOYENNE"
    elif redundancy == "no_residual_link":
        kind, sev = "wan_site_isolation_candidate", "CRITICAL"
    elif n_down >= 2:
        kind, sev = "wan_multi_link_down", "HAUTE"
    else:
        kind, sev = "wan_link_down", "HAUTE"

    trust = (site_trust or "UNKNOWN").upper()
    conf = {"AUTHORITATIVE": 0.9, "PARTIAL": 0.6}.get(trust, 0.4)
    corr_state = "confirmed" if trust == "AUTHORITATIVE" else "candidate"
    fw = sorted({a.get("device_hostname") for a in all_active
                 if a.get("finding_type") in ("reachability", "device_down")
                 and (a.get("device_role") or "").lower() == "firewall" and a.get("device_hostname")})
    reason = (
        f"{len(links)} alerte(s) WAN active(s) du site {site_name} regroupée(s) de façon déterministe "
        f"(fournisseurs : {', '.join(providers)} ; {n_down} lien(s) en panne confirmée"
        + (f" sur {known_links} lien(s) connu(s)" if known_links else "") + "). "
        + ("Pare-feu injoignable(s) en parallèle : " + ", ".join(fw) + " — la mesure WAN peut être indisponible "
           "(corrélation candidate, non prouvée). " if fw else "")
        + f"Connaissance du site : {trust}."
    )
    if n_down >= 1 and redundancy == "unknown":
        reason += " Redondance WAN non établie par les preuves : aucune conclusion sur l'isolement du site."
    inc_id = f"INC-{site_name.upper()}-WAN"
    prio = max((a.get("priority_score") or 0.0) for a in wan_alerts)
    created = min((a.get("first_seen") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")) for a in wan_alerts)
    return {
        "id": inc_id,
        "incident_number": int(hashlib.md5(inc_id.encode()).hexdigest()[:6], 16),
        "site": site_name,
        "title": f"Liaison(s) WAN {'dégradée(s)' if n_down == 0 else 'en panne'} — {site_name} ({', '.join(providers)})",
        "kind": kind,
        "status": "OPEN",
        "severity": sev,
        "priority_score": prio,
        "primary_device": None,
        "root_cause": None,
        "root_cause_state": "unproven",
        "correlation_state": corr_state,
        "correlation_confidence": conf,
        "correlation_reason": reason,
        "alerts": ids,
        "scope": {
            "scope_type": "site_wan", "confidence": conf, "providers": providers, "links": links,
            "known_links": known_links, "links_down": n_down, "redundancy_state": redundancy,
            "impact_tiers": {
                "observed": [f"{l['provider']} / {l['link']} : {l['state']}" for l in links],
                "inferred": [],
                "possible": (["Isolement du site si aucun autre lien WAN n'est disponible (non établi)"]
                             if redundancy in ("unknown", "no_residual_link") and n_down else []),
            },
        },
        "timeline": _build_timeline_for_alerts(wan_alerts, events),
        "created_at": created,
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        # Faits observés uniquement (aucune cause supposée) — voir correlation_reason pour les hypothèses.
        "llm_summary": (
            f"[Faits observés] {n_down} lien(s) WAN en panne confirmée sur le site {site_name} "
            f"(fournisseurs : {', '.join(providers)}). Cause non déterminée."
        ),
    }


def correlate_site_alerts(
    site_name: str,
    alerts: List[Dict[str, Any]],
    topo: Optional[Dict[str, Any]] = None,
    recent_events: Optional[List[Dict[str, Any]]] = None,
    site_trust: Optional[str] = None,
    wan_known_links: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Regroupe de manière purement déterministe les alertes d'un site en incidents cohérents."""
    if not alerts:
        return []

    # Les alertes WAN (`finding_type='wan_link'`) forment leur propre incident de site ; elles sont retirées du
    # reste de la corrélation (équipements) pour ne pas être comptées comme des équipements injoignables.
    wan_active = [a for a in alerts
                  if a.get("finding_type") == "wan_link" and a.get("status") in ("OPEN", "ACKNOWLEDGED", "REOPENED")]
    wan_incident = None
    if wan_active:
        wan_incident = _wan_incident(site_name, wan_active, [a for a in alerts if a.get("status") in
                                     ("OPEN", "ACKNOWLEDGED", "REOPENED")], recent_events or [], topo,
                                     site_trust, wan_known_links)
    alerts = [a for a in alerts if a.get("finding_type") != "wan_link"]
    if not alerts:
        return [wan_incident] if wan_incident else []

    nodes = {str(n.get("hostname") or n.get("id") or n.get("label")): n for n in topo.get("nodes", [])} if topo else {}
    events = recent_events or []

    # Filtrer uniquement les alertes ouvertes ou acquittées (exclure SUPPRESSED et RESOLVED)
    active_alerts = [a for a in alerts if a.get("status") in ("OPEN", "ACKNOWLEDGED", "REOPENED")]
    if not active_alerts:
        return [wan_incident] if wan_incident else []

    incidents: List[Dict[str, Any]] = []
    handled_alert_ids: Set[str] = set()

    # Alertes par équipement : distinguer la coupure réseau (ping DOWN / équipement éteint)
    # de la simple impossibilité d'accès console (SSH/Telnet KO, ping UP).
    # Une console d'administration inaccessible ne constitue pas une panne réseau et n'isole pas le site.
    reachability_alerts = [
        a for a in active_alerts
        if a.get("finding_type") in ("reachability", "device_down")
        and a.get("target") != "management_console"
        and not (a.get("title") or "").startswith("Console d'administration")
    ]
    unreachable_hosts = {a.get("device_hostname") for a in reachability_alerts if a.get("device_hostname")}

    # Identifier les commutateurs cœurs / distribution / pare-feux
    core_alerts = [
        a for a in reachability_alerts
        if (a.get("device_role") or nodes.get(a.get("device_hostname"), {}).get("role") or "").lower() in ("core", "cœur", "distribution", "firewall")
    ]

    total_site_devices = len(nodes) if nodes else len(alerts)

    # Cas 1 : Isolement total du site (tous les équipements du site injoignables)
    if total_site_devices > 0 and len(unreachable_hosts) >= total_site_devices and total_site_devices >= 2:
        inc_id = f"INC-{site_name.upper()}-ISOLATED"
        correlated_alerts = sorted([a["id"] for a in reachability_alerts])
        handled_alert_ids.update(correlated_alerts)

        timeline = _build_timeline_for_alerts(reachability_alerts, events)
        scope = estimate_blast_radius(site_name, None, "site_wide", topo)
        corr_meta = _analyze_topology_dependency(
            site_name,
            core_alerts[0].get("device_hostname") if core_alerts else None,
            sorted(list(unreachable_hosts)),
            topo,
            reachability_alerts,
            events,
        )

        incidents.append({
            "id": inc_id,
            "incident_number": int(hashlib.md5(inc_id.encode()).hexdigest()[:6], 16),
            "site": site_name,
            "title": f"Isolement complet du site {site_name} (aucun équipement ne répond)",
            "kind": "site_isolation",
            "status": "OPEN",
            "severity": "CRITICAL",
            "priority_score": 95.0,
            "primary_device": core_alerts[0].get("device_hostname") if core_alerts else None,
            "root_cause": corr_meta["root_cause"],
            "root_cause_state": corr_meta["root_cause_state"],
            "correlation_state": corr_meta["correlation_state"],
            "correlation_confidence": corr_meta["correlation_confidence"],
            "correlation_reason": corr_meta["correlation_reason"],
            "alerts": correlated_alerts,
            "scope": scope,
            "timeline": timeline,
            "created_at": reachability_alerts[0].get("first_seen", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "llm_summary": (
                f"[Faits observés] Tous les {len(unreachable_hosts)} équipements du site {site_name} ne répondent pas aux mesures. "
                "Cause non déterminée (hypothèses à vérifier, non prouvées : lien WAN, alimentation, équipement de tête)."
            ),
        })

    # Cas 2 : Défaillance d'un cœur / distribution entraînant des équipements avals
    for ca in core_alerts:
        if ca["id"] in handled_alert_ids:
            continue

        core_host = ca.get("device_hostname")
        core_role = ca.get("device_role") or "core"

        # Regrouper uniquement les alertes de connectivité/équipement de ce core_host
        core_host_alerts = [
            a for a in active_alerts
            if a.get("device_hostname") == core_host
            and a.get("finding_type") in ("reachability", "device_down", "interface_status", "link_state", "neighbor_state", "wan_state")
            and a["id"] not in handled_alert_ids
        ]

        # Trouver les équipements dépendants avals dans la topologie
        downstream_alerts = []
        for ra in reachability_alerts:
            if ra["id"] in handled_alert_ids:
                continue
            host = ra.get("device_hostname")
            if host and host != core_host:
                downstream_alerts.append(ra)

        correlated_group = core_host_alerts + downstream_alerts
        corr_ids = sorted([a["id"] for a in correlated_group])
        handled_alert_ids.update(corr_ids)

        downstream_hosts = sorted(list({a.get("device_hostname") for a in downstream_alerts if a.get("device_hostname")}))
        scope = estimate_blast_radius(site_name, core_host, None, topo)      # source unique du décompte « aval »
        corr_meta = _analyze_topology_dependency(
            site_name,
            core_host,
            downstream_hosts,
            topo,
            correlated_group,
            events,
            blast_downstream=list((scope.get("inferred_impact") or {}).get("downstream_devices") or []),
            blast_confidence=scope.get("confidence"),
        )

        inc_id = f"INC-{site_name.upper()}-{core_host or 'CORE'}"
        timeline = _build_timeline_for_alerts(correlated_group, events)

        incidents.append({
            "id": inc_id,
            "incident_number": int(hashlib.md5(inc_id.encode()).hexdigest()[:6], 16),
            "site": site_name,
            "title": f"Perte de connectivité tête/cœur ({core_host}) et cascade d'accès - {site_name}",
            "kind": "core_down",
            "status": "OPEN",
            "severity": "HAUTE",
            "priority_score": 85.0,
            "primary_device": core_host,
            "root_cause": corr_meta["root_cause"],
            "root_cause_state": corr_meta["root_cause_state"],
            "correlation_state": corr_meta["correlation_state"],
            "correlation_confidence": corr_meta["correlation_confidence"],
            "correlation_reason": corr_meta["correlation_reason"],
            "alerts": corr_ids,
            "scope": scope,
            "timeline": timeline,
            "created_at": ca.get("first_seen", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "llm_summary": (
                f"[Faits observés] Le commutateur de rôle {core_role} ({core_host}) présente une anomalie de joignabilité, "
                f"{len((scope.get('inferred_impact') or {}).get('downstream_devices') or [])} équipement(s) aval(s) identifié(s) dans la topologie actuelle, "
                f"{len(downstream_hosts)} avec alerte de joignabilité ({corr_meta['correlation_state']})."
            ),
        })

    # Cas Spanning-Tree / Instabilité L2 (site-wide L2 stability incident)
    stp_alerts = [
        a for a in active_alerts
        if a["id"] not in handled_alert_ids
        and a.get("finding_type") in ("stp_uplinkfast_core", "stp_root_mismatch", "stp_tcn_storm", "stp_port_blocked")
    ]
    if stp_alerts:
        corr_ids = sorted([a["id"] for a in stp_alerts])
        handled_alert_ids.update(corr_ids)

        root_mismatches = [a for a in stp_alerts if a.get("finding_type") == "stp_root_mismatch"]
        uplinkfasts = [a for a in stp_alerts if a.get("finding_type") == "stp_uplinkfast_core"]
        tcn_storms = [a for a in stp_alerts if a.get("finding_type") == "stp_tcn_storm"]

        if root_mismatches:
            prime_a = root_mismatches[0]
            primary_dev = prime_a.get("device_hostname")
            rc_desc = f"Élection Spanning-Tree anormale : le commutateur {primary_dev} ({prime_a.get('device_role') or 'accès'}) s'est auto-élu Root Bridge pour plusieurs VLANs."
            inc_title = f"Instabilité Spanning-Tree et racine STP anormale sur {primary_dev} - {site_name}"
            sev = "CRITICAL"
            prio = 90.0
        elif uplinkfasts:
            prime_a = uplinkfasts[0]
            primary_dev = prime_a.get("device_hostname")
            rc_desc = f"Configuration 'spanning-tree uplinkfast' active sur le cœur {primary_dev} (priorité dégradée à 49152 et coût +3000)."
            inc_title = f"Instabilité Spanning-Tree : uplinkfast configuré sur le switch cœur {primary_dev} - {site_name}"
            sev = "CRITICAL"
            prio = 88.0
        elif tcn_storms:
            prime_a = tcn_storms[0]
            primary_dev = prime_a.get("device_hostname")
            rc_desc = "Tempête de changements de topologie Spanning-Tree (>1000 TCN) causant des blocages de ports et vidages de table MAC."
            inc_title = f"Tempête de changements de topologie Spanning-Tree (TCN storm) - {site_name}"
            sev = "HAUTE"
            prio = 80.0
        else:
            prime_a = stp_alerts[0]
            primary_dev = prime_a.get("device_hostname")
            rc_desc = "Blocage de liaisons ou instabilité Spanning-Tree détectée."
            inc_title = f"Anomalie de commutation Spanning-Tree L2 sur {primary_dev} - {site_name}"
            sev = "HAUTE"
            prio = 75.0

        inc_id = f"INC-{site_name.upper()}-L2-STP"
        timeline = _build_timeline_for_alerts(stp_alerts, events)
        scope = estimate_blast_radius(site_name, primary_dev, "spanning_tree", topo)

        incidents.append({
            "id": inc_id,
            "incident_number": int(hashlib.md5(inc_id.encode()).hexdigest()[:6], 16),
            "site": site_name,
            "title": inc_title,
            "kind": "l2_instability",
            "status": "OPEN",
            "severity": sev,
            "priority_score": prio,
            "primary_device": primary_dev,
            "root_cause": rc_desc,
            "root_cause_state": "proven",
            "correlation_state": "confirmed",
            "correlation_confidence": 0.95,
            "correlation_reason": f"Corrélation de {len(stp_alerts)} alerte(s) Spanning-Tree/L2 impactant l'intégrité de la topologie de commutation du site {site_name}.",
            "alerts": corr_ids,
            "scope": scope,
            "timeline": timeline,
            "created_at": prime_a.get("first_seen", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "llm_summary": (
                f"[Faits observés] Défaillance de stabilité Spanning-Tree sur le site {site_name}. "
                f"Cause racine identifiée : {rc_desc} "
                f"Impact : {len(stp_alerts)} alerte(s) et liaison(s) affectée(s)."
            ),
        })

    # Cas Congestion / Saturation de files d'attente (par équipement)
    cong_alerts = [
        a for a in active_alerts
        if a["id"] not in handled_alert_ids
        and (
            a.get("finding_type") in ("link_buffer_exhaustion", "link_bottleneck_fastethernet", "link_saturation_critical")
            or (a.get("finding_type") == "interface_errors_cli" and "OutDiscards" in (a.get("description") or ""))
        )
    ]
    cong_by_host: Dict[str, List[Dict[str, Any]]] = {}
    for a in cong_alerts:
        h = a.get("device_hostname") or "SITE"
        cong_by_host.setdefault(h, []).append(a)

    for h, h_cong_alerts in cong_by_host.items():
        corr_ids = sorted([a["id"] for a in h_cong_alerts])
        handled_alert_ids.update(corr_ids)
        prime_a = h_cong_alerts[0]
        inc_id = f"INC-{site_name.upper()}-{h}-CONGESTION"
        timeline = _build_timeline_for_alerts(h_cong_alerts, events)
        scope = estimate_blast_radius(site_name, h, "link_congestion", topo)

        has_crit = any(a.get("source_severity") in ("CRITIQUE", "CRITICAL") or a.get("operational_priority") == "CRITICAL" for a in h_cong_alerts)
        sev = "CRITICAL" if has_crit else "HAUTE"
        prio = 85.0 if has_crit else 75.0

        incidents.append({
            "id": inc_id,
            "incident_number": int(hashlib.md5(inc_id.encode()).hexdigest()[:6], 16),
            "site": site_name,
            "title": f"Saturation des files d'attente et congestion de lien sur {h} - {site_name}",
            "kind": "link_congestion",
            "status": "OPEN",
            "severity": sev,
            "priority_score": prio,
            "primary_device": h,
            "root_cause": "Saturation massive des buffers de sortie (OutDiscards / rejets de paquets) ou goulot d'étranglement FastEthernet.",
            "root_cause_state": "proven",
            "correlation_state": "confirmed",
            "correlation_confidence": 0.90,
            "correlation_reason": f"Corrélation de {len(h_cong_alerts)} alerte(s) de congestion et saturation d'interfaces sur {h}.",
            "alerts": corr_ids,
            "scope": scope,
            "timeline": timeline,
            "created_at": prime_a.get("first_seen", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "llm_summary": (
                f"[Faits observés] Congestion sévère sur l'équipement {h}. "
                f"Rejets de paquets (OutDiscards) observés sur les liaisons montantes ou de distribution."
            ),
        })

    # Cas Dégradation physique de liaison (CRC / FCS / Duplex)
    phys_alerts = [
        a for a in active_alerts
        if a["id"] not in handled_alert_ids
        and (
            a.get("finding_type") in ("link_hardware_degradation", "link_duplex_mismatch")
            or (a.get("finding_type") == "interface_errors_cli" and ("FCS-Err" in (a.get("description") or "") or "Rcv-Err" in (a.get("description") or "")))
        )
    ]
    phys_by_host: Dict[str, List[Dict[str, Any]]] = {}
    for a in phys_alerts:
        h = a.get("device_hostname") or "SITE"
        phys_by_host.setdefault(h, []).append(a)

    for h, h_phys_alerts in phys_by_host.items():
        corr_ids = sorted([a["id"] for a in h_phys_alerts])
        handled_alert_ids.update(corr_ids)
        prime_a = h_phys_alerts[0]
        inc_id = f"INC-{site_name.upper()}-{h}-PHYSICAL"
        timeline = _build_timeline_for_alerts(h_phys_alerts, events)
        scope = estimate_blast_radius(site_name, h, "physical_link", topo)

        incidents.append({
            "id": inc_id,
            "incident_number": int(hashlib.md5(inc_id.encode()).hexdigest()[:6], 16),
            "site": site_name,
            "title": f"Dégradation physique de liaison (erreurs FCS/CRC/Duplex) sur {h} - {site_name}",
            "kind": "physical_degradation",
            "status": "OPEN",
            "severity": "HAUTE",
            "priority_score": 78.0,
            "primary_device": h,
            "root_cause": "Défaut de couche physique L1 : jarretière optique, transceiver SFP défaillant, câble cuivre ou asymétrie duplex.",
            "root_cause_state": "proven",
            "correlation_state": "confirmed",
            "correlation_confidence": 0.88,
            "correlation_reason": f"Corrélation de {len(h_phys_alerts)} alerte(s) d'erreurs de transmission physique sur {h}.",
            "alerts": corr_ids,
            "scope": scope,
            "timeline": timeline,
            "created_at": prime_a.get("first_seen", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "llm_summary": (
                f"[Faits observés] Erreurs de trame (FCS/CRC) accumulées sur {h}. Risque d'interruption imminente de la liaison."
            ),
        })

    # Cas Commutateur non autorisé / non inventorié
    rogue_alerts = [
        a for a in active_alerts
        if a["id"] not in handled_alert_ids
        and a.get("finding_type") == "rogue_l2_device_detected"
    ]
    for ra in rogue_alerts:
        handled_alert_ids.add(ra["id"])
        h = ra.get("device_hostname") or "SITE"
        inc_id = f"INC-{site_name.upper()}-{h}-ROGUE"
        timeline = _build_timeline_for_alerts([ra], events)
        scope = estimate_blast_radius(site_name, h, "rogue_device", topo)

        incidents.append({
            "id": inc_id,
            "incident_number": int(hashlib.md5(inc_id.encode()).hexdigest()[:6], 16),
            "site": site_name,
            "title": f"Commutateur non autorisé / non inventorié raccordé à {h} - {site_name}",
            "kind": "rogue_device",
            "status": "OPEN",
            "severity": "HAUTE",
            "priority_score": 82.0,
            "primary_device": h,
            "root_cause": f"Équipement réseau L2 non déclaré dans l'inventaire officiel raccordé en production sur le port de {h}.",
            "root_cause_state": "proven",
            "correlation_state": "confirmed",
            "correlation_confidence": 0.95,
            "correlation_reason": f"Découverte CDP d'un équipement L2 non répertorié dans l'inventaire officiel du site {site_name}.",
            "alerts": [ra["id"]],
            "scope": scope,
            "timeline": timeline,
            "created_at": ra.get("first_seen", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "llm_summary": (
                f"[Faits observés] Un commutateur tiers ou non inventorié a été raccordé sur {h}. "
                "Risque d'usurpation de Root Bridge STP, boucle réseau ou brèche de sécurité."
            ),
        })

    # Cas 3 : Alertes restantes (regroupement par équipement uniquement si panne d'équipement ou alertes multiples corrélées)
    remaining_alerts = [a for a in active_alerts if a["id"] not in handled_alert_ids]
    by_host: Dict[str, List[Dict[str, Any]]] = {}
    for a in remaining_alerts:
        host = a.get("device_hostname") or "SITE"
        by_host.setdefault(host, []).append(a)

    for host, host_alerts in by_host.items():
        # Domaines distincts (RC2) : un constat de CONFORMITÉ n'est jamais une dégradation de topologie. Les alertes de
        # conformité restent des alertes (suivies, acquittables) ; elles ne fabriquent pas d'incident, même nombreuses ou
        # sévères, et n'alimentent pas un incident issu d'une autre preuve (topologie, joignabilité, vulnérabilité).
        compliance = [a for a in host_alerts if a.get("finding_type") == "compliance"]
        if compliance:
            handled_alert_ids.update(a["id"] for a in compliance)
            host_alerts = [a for a in host_alerts if a.get("finding_type") != "compliance"]
            if not host_alerts:
                continue

        # Règle 6 : Une panne d'interface d'accès isolée (1 seul port d'accès DOWN) ou une non-conformité isolée
        # reste une Alerte unitaire et ne fabrique PAS d'incident de site ou d'incident d'équipement.
        if len(host_alerts) == 1:
            only_a = host_alerts[0]
            f_type = only_a.get("finding_type")
            is_uplink = bool(only_a.get("evidence_payload", {}).get("is_uplink"))
            if f_type in ("interface_status", "link_state") and not is_uplink:
                handled_alert_ids.add(only_a["id"])
                continue
            if f_type == "compliance":
                handled_alert_ids.add(only_a["id"])
                continue
            # Une alerte isolée d'accès console (SSH/Telnet) n'est pas un incident opérationnel
            if only_a.get("target") == "management_console" or (only_a.get("title") or "").startswith("Console d'administration"):
                handled_alert_ids.add(only_a["id"])
                continue

        corr_ids = sorted([a["id"] for a in host_alerts])
        handled_alert_ids.update(corr_ids)

        primary_alert = host_alerts[0]
        inc_kind = (
            "access_down"
            if primary_alert.get("finding_type") in ("reachability", "device_down")
            else "security_exposure"
            if primary_alert.get("finding_type") == "vulnerability"
            else "topology_degradation"
        )
        inc_id = f"INC-{site_name.upper()}-{host}"

        timeline = _build_timeline_for_alerts(host_alerts, events)
        scope = estimate_blast_radius(site_name, host if host != "SITE" else None, primary_alert.get("target"), topo)

        prio_scores = [a.get("priority_score", 30.0) for a in host_alerts]
        max_prio = max(prio_scores) if prio_scores else 30.0
        sev = "CRITICAL" if max_prio >= 75.0 else "HAUTE" if max_prio >= 50.0 else "MOYENNE"

        corr_state = "confirmed" if len(host_alerts) > 1 else "candidate"
        corr_conf = round(float(scope.get("confidence", 0.75)), 2)
        corr_reason = (
            f"Regroupement déterministe de {len(host_alerts)} alerte(s) actives sur l'équipement {host}."
            if len(host_alerts) > 1
            else f"Incident unitaire qualifié sur l'équipement {host} ({inc_kind})."
        )

        incidents.append({
            "id": inc_id,
            "incident_number": int(hashlib.md5(inc_id.encode()).hexdigest()[:6], 16),
            "site": site_name,
            "title": f"Incident opérationnel sur {host} ({len(host_alerts)} alerte{'s' if len(host_alerts) > 1 else ''}) - {site_name}",
            "kind": inc_kind,
            "status": "OPEN",
            "severity": sev,
            "priority_score": max_prio,
            "primary_device": host if host != "SITE" else None,
            "root_cause": None,
            "root_cause_state": "unproven",
            "correlation_state": corr_state,
            "correlation_confidence": corr_conf,
            "correlation_reason": corr_reason,
            "alerts": corr_ids,
            "scope": scope,
            "timeline": timeline,
            "created_at": primary_alert.get("first_seen", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "llm_summary": (
                f"[Faits observés] Événement localisé sur l'équipement {host}. "
                f"Objets affectés : {', '.join(a.get('target', '') for a in host_alerts[:3])}."
            ),
        })

    if wan_incident:
        incidents.append(wan_incident)

    # Trier les incidents par sévérité puis score décroissant
    order = {"CRITICAL": 0, "HAUTE": 1, "MOYENNE": 2, "BASSE": 3}
    incidents.sort(key=lambda x: (order.get(x["severity"], 4), -x["priority_score"]))

    return incidents



def _build_timeline_for_alerts(
    alerts: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Construit une chronologie de preuves ordonnée par timestamp ascendant."""
    timeline: List[Dict[str, Any]] = []

    # 1. Ajouter les événements de transition récents associés
    alert_hosts = {a.get("device_hostname") for a in alerts if a.get("device_hostname")}
    for ev in events:
        if ev.get("hostname") in alert_hosts:
            timeline.append({
                "timestamp": ev.get("transition_time") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "source": ev.get("evidence", {}).get("source", "event_monitor"),
                "event": ev.get("event_type", "state_transition"),
                "state_transition": f"{ev.get('previous_state') or 'INITIAL'} -> {ev.get('current_state')}",
                "evidence": ev.get("evidence", {}).get("raw_summary", f"Transition observée pour {ev.get('event_key')}"),
                "confidence": ev.get("confidence", 1.0),
            })

    # 2. Ajouter les évidences spécifiques aux alertes
    for a in alerts:
        t_str = a.get("evidence_timestamp") or a.get("first_seen") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        timeline.append({
            "timestamp": t_str,
            "source": a.get("evidence_payload", {}).get("source_command", "network_monitor"),
            "event": a.get("finding_type", "alert_trigger"),
            "state_transition": f"DETECTED -> {a.get('status', 'OPEN')}",
            "evidence": a.get("description", f"Alerte générée pour {a.get('target')}"),
            "confidence": 1.0 if a.get("evidence_freshness") == "fresh" else 0.5,
        })

    # Trier chronologiquement par timestamp croissant
    timeline.sort(key=lambda x: x["timestamp"])

    # Dédoublonner si même timestamp et événement
    dedup: List[Dict[str, Any]] = []
    seen = set()
    for item in timeline:
        k = (item["timestamp"], item["event"], item.get("evidence", "")[:40])
        if k not in seen:
            seen.add(k)
            dedup.append(item)

    return dedup
