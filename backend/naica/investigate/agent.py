"""Agent d'investigation déterministe en lecture seule pour NAICA.

Ordonnance les 6 outils lecture seule selon le type de cible résolue (équipement, site
ou cible non résolue), puis synthétise un rapport structuré et auditable qui sépare
strictement :
  - `facts`              : observations vérifiées portant leur état de preuve ;
  - `hypotheses`         : pistes probables à confirmer (jamais présentées comme certitudes) ;
  - `unknowns`           : mesures périmées/absentes, nœuds non vérifiés, restrictions RBAC ;
  - `recommended_checks` : prochaines vérifications humaines concrètes.
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from naica import status as naica_status
from naica.investigate.tools import (
    PROOF_DECLARED,
    PROOF_DEDUCED,
    PROOF_MEASURED,
    PROOF_UNKNOWN,
    STATUS_EMPTY,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_RESTRICTED,
    extract_target_from_question,
    inspect_alerts_and_maintenances,
    inspect_device_reachability,
    inspect_drifts_and_exposure,
    inspect_fleet_hotspots,
    inspect_site_outage_rca,
    inspect_topology_context,
    ollama_tool_schemas,
    resolve_target,
)

_TS_FMT = "%Y-%m-%d %H:%M:%S"
_MAX_LLM_TURNS = 4
_MAX_TOOL_CALLS_PER_TURN = 4

_AGENT_SYSTEM_PROMPT = (
    "Tu es l'Agent d'Investigation Réseau NAICA, strictement en LECTURE SEULE.\n"
    "Règles absolues :\n"
    "1. Utilise UNIQUEMENT les outils lecture seule mis à ta disposition pour collecter des preuves réelles.\n"
    "2. N'énonce QUE des faits retournés par les outils. N'invente JAMAIS d'adresse IP, de hostname, de compteur, de score, de CVE ou d'alerte.\n"
    "3. Si aucune cible précise n'est fournie, commence par `inspect_fleet_hotspots`, puis approfondis le principal site (`inspect_site_outage_rca`, `inspect_alerts_and_maintenances`) ou équipement (`inspect_device_reachability`, `inspect_drifts_and_exposure`).\n"
    "4. Sépare clairement : Faits (mesurés/déclarés), Hypothèses (jamais présentées comme certitudes), Zones d'inconnu / limites RBAC, et Vérifications recommandées.\n"
    "5. Réponds de façon concise, structurée et opérationnelle en français (6 à 8 phrases maximum)."
)


def _public_step(step: Dict[str, Any]) -> Dict[str, Any]:
    """Vue publique compacte d'une étape d'outil pour le rapport d'investigation."""
    return {
        "tool": step["tool"],
        "label": step["label"],
        "view_required": step["view_required"],
        "status": step["status"],
        "proof_state": step["proof_state"],
        "duration_ms": step["duration_ms"],
        "summary": step["summary"],
    }


def _add_fact(facts: List[Dict[str, Any]], text: str, proof_state: str, source_tool: str) -> None:
    facts.append({"text": text, "proof_state": proof_state, "source_tool": source_tool})


def _add_hypothesis(hypotheses: List[Dict[str, Any]], text: str, confidence: str, basis: str) -> None:
    hypotheses.append({"text": text, "confidence": confidence, "basis": basis})


def _add_unknown(unknowns: List[Dict[str, Any]], text: str, reason: str) -> None:
    unknowns.append({"text": text, "reason": reason})


def _add_check(
    checks: List[Dict[str, Any]],
    action: str,
    target: str,
    command_hint: Optional[str] = None,
) -> None:
    item: Dict[str, Any] = {"action": action, "target": target}
    if command_hint:
        item["command_hint"] = command_hint
    checks.append(item)


def _record_rbac_unknowns(step: Dict[str, Any], unknowns: List[Dict[str, Any]]) -> None:
    if step["status"] == STATUS_RESTRICTED:
        _add_unknown(
            unknowns,
            f"Étape « {step['label']} » non exécutée (accès restreint).",
            f"RESTRICTED_BY_RBAC (vue requise : {step['view_required']})",
        )
        return
    restricted_sources = (step.get("data") or {}).get("restricted_sources") or []
    for src in restricted_sources:
        _add_unknown(
            unknowns,
            f"Source « {src} » non consultée dans « {step['label']} ».",
            f"RESTRICTED_BY_RBAC (vue requise : {src})",
        )


def _process_reachability(
    step: Dict[str, Any],
    facts: List[Dict[str, Any]],
    hypotheses: List[Dict[str, Any]],
    unknowns: List[Dict[str, Any]],
    checks: List[Dict[str, Any]],
) -> None:
    _record_rbac_unknowns(step, unknowns)
    if step["status"] != STATUS_OK:
        return

    data = step["data"]
    host = data["hostname"]
    reach = data["reachability"]
    freshness = reach.get("freshness")
    state = reach.get("state")
    status_code = reach.get("status")
    latency = data.get("ping_latency_ms")
    ping_f = (data.get("freshness_by_source") or {}).get("ping") or {}

    if freshness == naica_status.FRESHNESS_FRESH:
        lat_txt = f", latence {round(float(latency), 1)} ms" if latency is not None and reach.get("is_online") else ""
        _add_fact(
            facts,
            f"{host} ({data['ip']}) est mesuré « {data['reachability_label']} » (état {state}{lat_txt}, observé à {reach.get('observed_at')}).",
            PROOF_MEASURED,
            step["tool"],
        )
    elif freshness == naica_status.FRESHNESS_STALE:
        age_min = round((reach.get("age_seconds") or 0) / 60.0, 1)
        _add_unknown(
            unknowns,
            f"L'état de joignabilité actuel de {host} n'est pas prouvé : dernière mesure périmée ({age_min} min, dernière observation {reach.get('observed_at')}).",
            "STALE_MEASUREMENT",
        )
        if status_code == naica_status.STATUS_OFFLINE:
            _add_fact(
                facts,
                f"À sa dernière mesure connue ({reach.get('observed_at')}, désormais périmée), {host} était hors ligne au ping.",
                PROOF_UNKNOWN,
                step["tool"],
            )
        _add_check(
            checks,
            f"Lancer un contrôle ping/collecte frais pour vérifier l'état actuel de {host}.",
            host,
            f"ping {data['ip']}",
        )
    else:
        _add_unknown(
            unknowns,
            f"{host} n'a aucune mesure de ping/console enregistrée (état inconnu, jamais mesuré).",
            "NEVER_MEASURED",
        )
        _add_check(
            checks,
            f"Vérifier l'adresse IP {data['ip']} et exécuter une première collecte/ping sur {host}.",
            host,
            f"ping {data['ip']}",
        )

    if status_code == naica_status.STATUS_ONLINE_UNREACHABLE:
        _add_hypothesis(
            hypotheses,
            f"{host} répond au ping mais sa console d'administration est injoignable : problème probable d'accès SSH/Telnet, ACL VTY ou authentification (pas une coupure réseau L2/L3).",
            "HIGH",
            "is_online=True (ping mesuré) et is_reachable=False (console en échec)",
        )
        _add_check(
            checks,
            f"Tester la connexion SSH/Telnet et vérifier les ACL VTY / AAA sur {host}.",
            host,
            "show line vty 0 15 / show running-config | section line vty",
        )

    transitions = data.get("recent_transitions") or []
    if transitions:
        last_t = transitions[0]
        _add_fact(
            facts,
            f"{len(transitions)} transition(s) d'état récente(s) pour {host} (dernière : {last_t.get('previous_state') or 'INIT'} → {last_t.get('state')} à {last_t.get('changed_at')}).",
            PROOF_MEASURED,
            step["tool"],
        )

    flapping = data.get("flapping")
    if flapping:
        _add_hypothesis(
            hypotheses,
            f"Instabilité probable (flapping) sur {host} : {flapping['transitions']} changements d'état en {flapping['window_minutes']} min (lien instable, alimentation ou routage).",
            "MEDIUM",
            f"device_state_events ({flapping['transitions']} transitions)",
        )
        _add_check(
            checks,
            f"Vérifier les compteurs d'erreurs d'interface, les logs syslog et l'alimentation de {host}.",
            host,
            "show logging | tail 50 ; show interfaces counters errors",
        )

    if ping_f.get("freshness") == naica_status.FRESHNESS_STALE and freshness != naica_status.FRESHNESS_STALE:
        _add_unknown(
            unknowns,
            f"La mesure ping ICMP de {host} est périmée (seuil {ping_f.get('threshold_seconds')} s).",
            "STALE_PING",
        )


def _process_topology(
    step: Dict[str, Any],
    facts: List[Dict[str, Any]],
    unknowns: List[Dict[str, Any]],
) -> None:
    _record_rbac_unknowns(step, unknowns)
    if step["status"] == STATUS_EMPTY:
        host = (step.get("data") or {}).get("hostname") or "l'équipement"
        _add_unknown(
            unknowns,
            f"Aucun lien CDP/LLDP observé pour {host} : son rattachement topologique n'est pas prouvé.",
            "NO_OBSERVED_TOPOLOGY_LINKS",
        )
        return
    if step["status"] != STATUS_OK:
        return

    data = step["data"]
    host = data["hostname"]
    uplinks = data.get("uplinks") or []
    downlinks = data.get("downlinks") or []
    peers = data.get("peers") or []

    if uplinks:
        up_names = ", ".join(
            f"{u['neighbor']} ({u.get('local_port') or '?'} ↔ {u.get('remote_port') or '?'})"
            for u in uplinks[:5]
        )
        _add_fact(
            facts,
            f"Liens amont observés pour {host} : {up_names}.",
            step["proof_state"],
            step["tool"],
        )
    if downlinks:
        down_names = ", ".join(d["neighbor"] for d in downlinks[:6])
        more = f" (+{len(downlinks) - 6})" if len(downlinks) > 6 else ""
        _add_fact(
            facts,
            f"{len(downlinks)} équipement(s) aval rattaché(s) à {host} : {down_names}{more}.",
            step["proof_state"],
            step["tool"],
        )
    if not uplinks and not downlinks and peers:
        peer_names = ", ".join(p["neighbor"] for p in peers[:5])
        _add_fact(
            facts,
            f"Voisins de même niveau observés pour {host} : {peer_names}.",
            step["proof_state"],
            step["tool"],
        )


def _process_site_rca(
    step: Dict[str, Any],
    target_device_hostname: Optional[str],
    facts: List[Dict[str, Any]],
    hypotheses: List[Dict[str, Any]],
    unknowns: List[Dict[str, Any]],
    checks: List[Dict[str, Any]],
) -> None:
    _record_rbac_unknowns(step, unknowns)
    if step["status"] == STATUS_EMPTY:
        site = (step.get("data") or {}).get("site") or "le site"
        _add_unknown(
            unknowns,
            f"Topologie indisponible pour le site {site} : analyse de localisation de panne impossible.",
            "NO_SITE_TOPOLOGY",
        )
        return
    if step["status"] != STATUS_OK:
        return

    data = step["data"]
    site = data["site"]
    rca = data["rca"]
    counts = rca.get("counts") or {}
    state = rca.get("state")

    _add_fact(
        facts,
        f"État ping du site {site} : {counts.get('UP', 0)} UP, {counts.get('DOWN', 0)} DOWN, {counts.get('UNKNOWN', 0)} UNKNOWN (sur {counts.get('total', 0)} nœud(s)).",
        PROOF_MEASURED if counts.get("UNKNOWN", 0) == 0 else PROOF_UNKNOWN,
        step["tool"],
    )

    if state == "NO_OUTAGE":
        _add_fact(
            facts,
            f"Aucune panne réseau localisée au ping sur le site {site}.",
            PROOF_MEASURED if counts.get("UNKNOWN", 0) == 0 else PROOF_DEDUCED,
            step["tool"],
        )
    elif state == "UNKNOWN":
        _add_unknown(
            unknowns,
            f"Aucune mesure de ping récente sur le site {site} : l'état global du site est inconnu.",
            "ALL_NODES_UNKNOWN",
        )
        _add_check(
            checks,
            f"Relancer la collecte de ping sur le site {site} pour rafraîchir les mesures.",
            site,
        )
    elif state == "UNLOCALIZED":
        _add_unknown(
            unknowns,
            f"{len(rca.get('down') or [])} équipement(s) injoignable(s) sur {site} mais sans lien topologique observé vers la racine : cause non localisable.",
            "UNPLACED_DOWN_NODES",
        )
    elif state in ("OUTAGE", "SITE_ISOLATED"):
        for dom in rca.get("domains") or []:
            roots = [c["id"] for c in dom.get("root_candidates") or []]
            root_str = ", ".join(roots)
            conf = dom.get("confidence", "LOW")
            iso_down = dom.get("isolated_down") or []
            iso_unver = dom.get("isolated_unverified") or []
            alive_cut = dom.get("alive_despite_cut") or []

            if state == "SITE_ISOLATED":
                _add_hypothesis(
                    hypotheses,
                    f"Isolement probable du site {site} depuis l'équipement racine {root_str} (WAN : {rca.get('wan') or 'inconnu'}, {dom.get('effective_isolated_count', 0)} équipement(s) potentiellement coupé(s)).",
                    conf,
                    f"outage_rca ({dom.get('confidence_rule', 'topologie + ping')})",
                )
            else:
                _add_hypothesis(
                    hypotheses,
                    f"Cause probable sur le site {site} : {root_str} — {len(iso_down)} équipement(s) aval injoignable(s) par conséquence probable"
                    + (f" ({', '.join(iso_down[:6])})" if iso_down else "") + ".",
                    conf,
                    f"outage_rca (confiance {conf} ; amonts vivants observés)",
                )

            if target_device_hostname:
                if target_device_hostname in iso_down:
                    _add_hypothesis(
                        hypotheses,
                        f"{target_device_hostname} apparaît comme un impact collatéral aval probable de la panne de {root_str}.",
                        conf,
                        "outage_rca.isolated_down",
                    )
                elif target_device_hostname in roots:
                    _add_hypothesis(
                        hypotheses,
                        f"{target_device_hostname} est identifié comme candidat cause racine probable sur le site {site}.",
                        conf,
                        "outage_rca.root_candidates",
                    )

            if iso_unver:
                _add_unknown(
                    unknowns,
                    f"{len(iso_unver)} équipement(s) en aval de {root_str} ont un état non vérifié (mesure périmée ou absente) : {', '.join(iso_unver[:6])}.",
                    "ISOLATED_UNVERIFIED",
                )

            if alive_cut:
                _add_unknown(
                    unknowns,
                    f"Lacune de preuve topologique : {', '.join(alive_cut[:6])} répond(ent) au ping alors que la topologie observée les indique coupés derrière {root_str} (lien redondant non observé).",
                    "ALIVE_DESPITE_CUT",
                )

            # Vérifications recommandées sur le candidat racine et ses amonts vivants
            alive_ups = sorted({
                u for c in (dom.get("root_candidates") or []) for u in (c.get("alive_upstream") or [])
            })
            _add_check(
                checks,
                f"Vérifier l'alimentation électrique, les voyants et la liaison montante de {root_str}.",
                root_str,
            )
            if alive_ups:
                _add_check(
                    checks,
                    f"Vérifier l'état du port descendant et le voisinage CDP/LLDP sur l'amont vivant {', '.join(alive_ups[:3])}.",
                    alive_ups[0],
                    "show interfaces status ; show cdp neighbors ; show logging | tail 30",
                )

    unverified = rca.get("unverified") or []
    if unverified and state != "UNKNOWN":
        _add_unknown(
            unknowns,
            f"{len(unverified)} nœud(s) du site {site} sans mesure ping fraîche : {', '.join(unverified[:6])}"
            + (f" (+{len(unverified) - 6})" if len(unverified) > 6 else "") + ".",
            "UNVERIFIED_SITE_NODES",
        )

    unplaced_down = rca.get("unplaced_down") or []
    if unplaced_down and state != "UNLOCALIZED":
        _add_unknown(
            unknowns,
            f"{len(unplaced_down)} équipement(s) injoignable(s) sans lien observé vers la racine du site : {', '.join(unplaced_down[:6])}.",
            "UNPLACED_DOWN_NODES",
        )


def _process_alerts_and_maintenances(
    step: Dict[str, Any],
    has_outage_or_down: bool,
    facts: List[Dict[str, Any]],
    hypotheses: List[Dict[str, Any]],
    unknowns: List[Dict[str, Any]],
    checks: List[Dict[str, Any]],
) -> None:
    _record_rbac_unknowns(step, unknowns)
    if step["status"] != STATUS_OK:
        return

    data = step["data"]
    naica_alerts = data.get("naica_alerts") or []
    ext_alerts = data.get("external_alerts") or []
    maintenances = data.get("maintenances") or []

    if naica_alerts:
        top = "; ".join(f"[{a.get('severity') or '?'}] {a.get('title')}" for a in naica_alerts[:3])
        _add_fact(
            facts,
            f"{len(naica_alerts)} alerte(s) NAICA ouverte(s) : {top}.",
            PROOF_MEASURED,
            step["tool"],
        )

    if ext_alerts:
        sources = sorted({a.get("source") or "externe" for a in ext_alerts})
        top = "; ".join(f"[{a.get('source')}] {a.get('title')}" for a in ext_alerts[:3])
        _add_fact(
            facts,
            f"{len(ext_alerts)} alerte(s) externe(s) corrélée(s) ({', '.join(sources)}) : {top}.",
            PROOF_MEASURED,
            step["tool"],
        )

    ongoing = [m for m in maintenances if m.get("state") == "ONGOING"]
    upcoming = [m for m in maintenances if m.get("state") == "UPCOMING"]
    for m in ongoing[:3]:
        _add_fact(
            facts,
            f"Maintenance opérateur DÉCLARÉE en cours ({m['operator']}, {m['starts_at']} → {m['ends_at']}) : {m['description']}.",
            PROOF_DECLARED,
            step["tool"],
        )
    if ongoing and has_outage_or_down:
        _add_hypothesis(
            hypotheses,
            f"Lien possible entre l'incident observé et la maintenance opérateur déclarée par {ongoing[0]['operator']} (une maintenance déclarée ne prouve pas à elle seule la cause).",
            "LOW",
            f"operator_maintenances (réf. {ongoing[0].get('reference') or 'non renseignée'})",
        )
        _add_check(
            checks,
            f"Confirmer auprès de l'opérateur {ongoing[0]['operator']} si la maintenance déclarée impacte le périmètre.",
            ongoing[0].get("site") or ongoing[0]["operator"],
        )
    if upcoming:
        _add_fact(
            facts,
            f"{len(upcoming)} maintenance(s) opérateur déclarée(s) à venir sur le périmètre (prochaine : {upcoming[0]['operator']} à {upcoming[0]['starts_at']}).",
            PROOF_DECLARED,
            step["tool"],
        )


def _process_drifts_and_exposure(
    step: Dict[str, Any],
    hostname: str,
    has_issue: bool,
    facts: List[Dict[str, Any]],
    hypotheses: List[Dict[str, Any]],
    unknowns: List[Dict[str, Any]],
    checks: List[Dict[str, Any]],
) -> None:
    _record_rbac_unknowns(step, unknowns)
    if step["status"] != STATUS_OK:
        return

    data = step["data"]
    diffs = data.get("recent_diffs") or []
    findings = data.get("findings") or []
    cves = data.get("cves") or []
    crit_f = data.get("critical_findings_count", 0)
    crit_c = data.get("critical_cves_count", 0)

    if diffs:
        last_d = diffs[0]
        sections = ", ".join(last_d.get("affected_sections") or []) or "sections non précisées"
        _add_fact(
            facts,
            f"{len(diffs)} dérive(s) de configuration récente(s) sur {hostname} (dernière le {last_d.get('detected_at')}, gravité {last_d.get('severity') or '?'}, sections : {sections}).",
            PROOF_MEASURED,
            step["tool"],
        )
        if has_issue:
            _add_hypothesis(
                hypotheses,
                f"Une modification de configuration récente ({last_d.get('detected_at')}, sections : {sections}) pourrait contribuer au comportement observé sur {hostname}.",
                "MEDIUM",
                "config_diffs",
            )
            _add_check(
                checks,
                f"Comparer la configuration courante de {hostname} avec le snapshot précédent.",
                hostname,
                "show archive config differences",
            )

    if findings:
        _add_fact(
            facts,
            f"{len(findings)} non-conformité(s) CIS ouverte(s) sur {hostname} (dont {crit_f} CRITIQUE).",
            PROOF_MEASURED,
            step["tool"],
        )

    if cves:
        top_cves = ", ".join(
            f"{c['cve_id']} (CVSS {c['cvss_score']})" if c.get("cvss_score") is not None else c["cve_id"]
            for c in cves[:3]
        )
        _add_fact(
            facts,
            f"{len(cves)} CVE non résolue(s) sur {hostname} (dont {crit_c} CVSS ≥ 9.0) : {top_cves}.",
            PROOF_MEASURED,
            step["tool"],
        )
        if crit_c > 0:
            _add_check(
                checks,
                f"Planifier l'évaluation et le correctif IOS/firmware pour les {crit_c} CVE critique(s) de {hostname}.",
                hostname,
            )


def _process_fleet_hotspots(
    step: Dict[str, Any],
    facts: List[Dict[str, Any]],
    hypotheses: List[Dict[str, Any]],
    unknowns: List[Dict[str, Any]],
    checks: List[Dict[str, Any]],
) -> None:
    _record_rbac_unknowns(step, unknowns)
    if step["status"] == STATUS_EMPTY:
        _add_fact(
            facts,
            "Aucun point chaud critique détecté sur le parc autorisé (aucun équipement hors ligne, alerte ouverte ou CVE critique).",
            step["proof_state"],
            step["tool"],
        )
        return
    if step["status"] != STATUS_OK:
        return

    data = step["data"]
    offline = data.get("offline_devices") or []
    alert_sites = data.get("top_alert_sites") or []
    worst_comp = data.get("worst_compliance") or []
    crit_cves = data.get("critical_cve_devices") or []
    top_site = data.get("top_hotspot_site")
    top_dev = data.get("top_hotspot_device")

    if offline:
        off_only = [d for d in offline if d.get("issue") == "offline"]
        cons_only = [d for d in offline if d.get("issue") == "console_unreachable"]
        sample = ", ".join(f"{d['hostname']} ({d.get('site') or '?'})" for d in offline[:5])
        more = f" (+{len(offline) - 5})" if len(offline) > 5 else ""
        _add_fact(
            facts,
            f"{len(offline)} équipement(s) en défaut de joignabilité ({len(off_only)} hors ligne ping, "
            f"{len(cons_only)} console injoignable) : {sample}{more}.",
            PROOF_MEASURED,
            step["tool"],
        )

    if alert_sites:
        top_str = ", ".join(
            f"{s['site']} ({s['alert_count']} alerte(s)"
            + (f", {s['critical_count']} critique(s)" if s.get("critical_count") else "")
            + ")"
            for s in alert_sites[:4]
        )
        _add_fact(
            facts,
            f"Sites concentrant le plus d'alertes ouvertes : {top_str}.",
            PROOF_MEASURED,
            step["tool"],
        )

    if crit_cves:
        cve_str = ", ".join(
            f"{c['hostname']} ({c['critical_cve_count']} CVE, max CVSS {c.get('max_cvss')})"
            for c in crit_cves[:4]
        )
        _add_fact(
            facts,
            f"{len(crit_cves)} équipement(s) exposé(s) à des CVE critiques (CVSS ≥ 9.0) : {cve_str}.",
            PROOF_MEASURED,
            step["tool"],
        )
        _add_check(
            checks,
            f"Prioriser l'évaluation des CVE critiques sur {crit_cves[0]['hostname']} ({crit_cves[0]['critical_cve_count']} CVE).",
            crit_cves[0]["hostname"],
        )

    if worst_comp:
        w_str = ", ".join(f"{w['hostname']} ({w['score']}/100)" for w in worst_comp[:4])
        _add_fact(
            facts,
            f"Pires scores de conformité CIS du parc : {w_str}.",
            PROOF_MEASURED,
            step["tool"],
        )

    if top_site and (offline or alert_sites):
        _add_hypothesis(
            hypotheses,
            f"Le site {top_site} concentre les signaux prioritaires du parc et mérite une investigation ciblée en premier.",
            "MEDIUM",
            "inspect_fleet_hotspots (corrélation alertes ouvertes / joignabilité)",
        )
        _add_check(
            checks,
            f"Approfondir la topologie et les alertes actives sur le site {top_site}.",
            top_site,
        )
    elif top_dev and top_dev.get("hostname"):
        _add_check(
            checks,
            f"Vérifier l'état de l'équipement prioritaire {top_dev['hostname']}.",
            top_dev["hostname"],
        )


def _build_executive_summary(
    target: str,
    resolved_kind: str,
    resolved_name: Optional[str],
    site: Optional[str],
    facts: List[Dict[str, Any]],
    hypotheses: List[Dict[str, Any]],
    unknowns: List[Dict[str, Any]],
    steps: List[Dict[str, Any]],
) -> str:
    if resolved_kind == "unknown":
        restricted = any(s["status"] == STATUS_RESTRICTED for s in steps)
        if restricted:
            return (
                f"L'investigation sur « {target} » ne peut pas aboutir car votre profil RBAC ne permet pas "
                f"d'accéder aux vues d'inventaire/cartographie requises. Aucune donnée restreinte n'a été consultée."
            )
        return (
            f"La cible « {target} » n'a pas pu être résolue de manière certaine dans l'inventaire NAICA. "
            f"Aucune hypothèse n'a été inventée ; vérifiez le nom d'hôte, l'adresse IP ou le nom du site."
        )

    if resolved_kind == "fleet":
        subject = "l'ensemble du parc"
    elif resolved_kind == "device":
        subject = f"l'équipement {resolved_name} (site {site})"
    else:
        subject = f"le site {resolved_name}"

    sentences = [
        f"Investigation lecture seule terminée sur {subject} ({len(facts)} fait(s) établi(s), {len(hypotheses)} hypothèse(s) à confirmer, {len(unknowns)} zone(s) d'inconnu)."
    ]
    if facts:
        sentences.append(f"Constat principal : {facts[0]['text']}")
    if hypotheses:
        sentences.append(f"Piste prioritaire (confiance {hypotheses[0]['confidence']}) : {hypotheses[0]['text']}")
    if unknowns:
        sentences.append(f"Point de vigilance / inconnu : {unknowns[0]['text']}")
    return " ".join(sentences[:4])


def _extract_llm_message(resp: Any) -> Tuple[str, List[Dict[str, Any]]]:
    """Extrait `(content, tool_calls)` d'une réponse Ollama (dict ou objet SDK)."""
    msg = resp.get("message") if isinstance(resp, dict) else getattr(resp, "message", None)
    if msg is None:
        return "", []

    content = msg.get("content") if isinstance(msg, dict) else getattr(msg, "content", "")
    raw_calls = msg.get("tool_calls") if isinstance(msg, dict) else getattr(msg, "tool_calls", None)
    calls: List[Dict[str, Any]] = []
    for tc in raw_calls or []:
        fn = tc.get("function") if isinstance(tc, dict) else getattr(tc, "function", None)
        if fn is None:
            continue
        name = fn.get("name") if isinstance(fn, dict) else getattr(fn, "name", "")
        raw_args = fn.get("arguments") if isinstance(fn, dict) else getattr(fn, "arguments", {})
        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args)
            except Exception:
                args = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            args = {}
        if name:
            calls.append({"name": str(name), "arguments": args})
    return str(content or "").strip(), calls


def _coerce_device_id(raw_id: Any, allowed: Any) -> Optional[int]:
    if isinstance(raw_id, bool):
        return None
    if isinstance(raw_id, int):
        return raw_id
    if isinstance(raw_id, str):
        s = raw_id.strip()
        if s.isdigit():
            return int(s)
        if s:
            resolved = resolve_target(s, allowed=allowed)
            if resolved["status"] == STATUS_OK and (resolved.get("data") or {}).get("resolved_kind") == "device":
                return int(resolved["data"]["device_id"])
    return None


def _execute_whitelisted_tool(
    tool_name: str,
    arguments: Dict[str, Any],
    *,
    allowed: Any,
    now: Optional[datetime],
) -> Dict[str, Any]:
    """Exécute un outil de la liste blanche lecture seule en appliquant strictement `allowed` côté serveur."""
    if tool_name == "inspect_fleet_hotspots":
        return inspect_fleet_hotspots(allowed=allowed, now=now)
    if tool_name == "resolve_target":
        return resolve_target(str(arguments.get("target") or ""), allowed=allowed)
    if tool_name == "inspect_device_reachability":
        dev_id = _coerce_device_id(arguments.get("device_id"), allowed)
        if dev_id is None:
            return {
                "tool": tool_name,
                "label": "Joignabilité & fraîcheur équipement",
                "view_required": "parc",
                "status": STATUS_EMPTY,
                "proof_state": PROOF_UNKNOWN,
                "duration_ms": 0.0,
                "summary": "Paramètre device_id manquant ou invalide.",
                "data": {},
            }
        return inspect_device_reachability(dev_id, allowed=allowed, now=now)
    if tool_name == "inspect_topology_context":
        dev_id = _coerce_device_id(arguments.get("device_id"), allowed)
        if dev_id is None:
            return {
                "tool": tool_name,
                "label": "Contexte topologique (CDP/LLDP & L3)",
                "view_required": "cartographie",
                "status": STATUS_EMPTY,
                "proof_state": PROOF_UNKNOWN,
                "duration_ms": 0.0,
                "summary": "Paramètre device_id manquant ou invalide.",
                "data": {},
            }
        return inspect_topology_context(dev_id, allowed=allowed)
    if tool_name == "inspect_site_outage_rca":
        return inspect_site_outage_rca(str(arguments.get("site") or ""), allowed=allowed, now=now)
    if tool_name == "inspect_alerts_and_maintenances":
        raw_dev = arguments.get("device_id")
        dev_id = _coerce_device_id(raw_dev, allowed) if raw_dev is not None else None
        site_arg = str(arguments.get("site") or "").strip() or None
        return inspect_alerts_and_maintenances(dev_id, site_arg, allowed=allowed, now=now)
    if tool_name == "inspect_drifts_and_exposure":
        dev_id = _coerce_device_id(arguments.get("device_id"), allowed)
        if dev_id is None:
            return {
                "tool": tool_name,
                "label": "Dérives de configuration, conformité & CVE",
                "view_required": "vulnerabilites",
                "status": STATUS_EMPTY,
                "proof_state": PROOF_UNKNOWN,
                "duration_ms": 0.0,
                "summary": "Paramètre device_id manquant ou invalide.",
                "data": {},
            }
        return inspect_drifts_and_exposure(dev_id, allowed=allowed)
    return {
        "tool": tool_name,
        "label": tool_name,
        "view_required": "parc",
        "status": STATUS_ERROR,
        "proof_state": PROOF_UNKNOWN,
        "duration_ms": 0.0,
        "summary": f"Outil « {tool_name} » non autorisé.",
        "data": {},
    }


def _compact_tool_payload(step: Dict[str, Any], max_chars: int = 3500) -> str:
    """Sérialise un résultat d'outil en JSON compact pour le contexte LLM."""
    payload = {
        "tool": step["tool"],
        "status": step["status"],
        "proof_state": step["proof_state"],
        "summary": step["summary"],
        "data": step.get("data") or {},
    }
    raw = json.dumps(payload, ensure_ascii=False, default=str)
    if len(raw) <= max_chars:
        return raw
    return raw[: max_chars - 3] + "..."


def _run_llm_tool_loop(
    effective_target: str,
    question: str,
    *,
    allowed: Any,
    now: Optional[datetime],
) -> Optional[Dict[str, Any]]:
    """Exécute la boucle bornée d'appel d'outils natifs Ollama (max 4 tours).

    Retourne `None` si le LLM est désactivé, indisponible, en erreur, ou n'a appelé aucun outil
    (déclenchant alors le repli déterministe automatique).
    """
    try:
        from naica import llm_client

        if not llm_client.is_enabled():
            return None

        schemas = ollama_tool_schemas(allowed)
        if not schemas:
            return None

        client = llm_client.get_client(timeout=45)
        if client is None:
            return None

        model = llm_client.get_model()
        allowed_tool_names = {s["function"]["name"] for s in schemas}

        if effective_target and question:
            user_prompt = f"Cible identifiée : {effective_target}\nQuestion opérateur : {question}"
        elif effective_target:
            user_prompt = f"Investigue la cible suivante en lecture seule : {effective_target}"
        else:
            user_prompt = (
                f"Question opérateur sur l'ensemble du parc : {question}\n"
                "Aucune cible précise n'a été fournie : commence par `inspect_fleet_hotspots`."
            )

        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": _AGENT_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ]

        raw_steps: List[Dict[str, Any]] = []
        final_text = ""

        for _turn in range(_MAX_LLM_TURNS):
            resp = client.chat(model=model, messages=messages, tools=schemas)
            content, tool_calls = _extract_llm_message(resp)
            if tool_calls:
                messages.append({
                    "role": "assistant",
                    "content": content,
                    "tool_calls": [
                        {"function": {"name": tc["name"], "arguments": tc["arguments"]}}
                        for tc in tool_calls[:_MAX_TOOL_CALLS_PER_TURN]
                    ],
                })
                for tc in tool_calls[:_MAX_TOOL_CALLS_PER_TURN]:
                    t_name = tc["name"]
                    t_args = tc["arguments"]
                    if t_name not in allowed_tool_names:
                        messages.append({
                            "role": "tool",
                            "content": json.dumps(
                                {"error": f"Outil '{t_name}' refusé (hors liste blanche ou restreint par RBAC)."},
                                ensure_ascii=False,
                            ),
                        })
                        continue
                    step = _execute_whitelisted_tool(t_name, t_args, allowed=allowed, now=now)
                    raw_steps.append(step)
                    messages.append({
                        "role": "tool",
                        "content": _compact_tool_payload(step),
                    })
            else:
                final_text = content
                break

        if not raw_steps:
            return None

        # Si le modèle a atteint la limite de tours en appelant des outils, demander une synthèse finale sans outils
        if not final_text:
            try:
                final_resp = client.chat(model=model, messages=messages)
                final_text, _ = _extract_llm_message(final_resp)
            except Exception:
                final_text = ""

        return {
            "raw_steps": raw_steps,
            "final_text": final_text,
            "model": model,
            "provider_mode": llm_client.provider_info().get("provider_mode", "local"),
        }
    except Exception:
        return None


def _synthesize_from_llm_steps(
    raw_steps: List[Dict[str, Any]],
    effective_target: str,
) -> Tuple[str, Optional[str], Optional[str], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Transforme les étapes exécutées par l'agent LLM en Faits / Hypothèses / Inconnues / Vérifications auditables."""
    facts: List[Dict[str, Any]] = []
    hypotheses: List[Dict[str, Any]] = []
    unknowns: List[Dict[str, Any]] = []
    checks: List[Dict[str, Any]] = []

    resolved_kind = "fleet" if not effective_target else "unknown"
    resolved_name: Optional[str] = "Parc complet" if not effective_target else None
    site: Optional[str] = None
    target_hostname: Optional[str] = None
    has_issue = False

    for step in raw_steps:
        tool = step["tool"]
        data = step.get("data") or {}
        if tool == "resolve_target":
            _record_rbac_unknowns(step, unknowns)
            if step["status"] == STATUS_OK:
                rk = data.get("resolved_kind", "unknown")
                resolved_kind = rk
                resolved_name = data.get("resolved_name")
                site = data.get("site")
                if rk == "device" and data.get("device"):
                    dev = data["device"]
                    target_hostname = dev["hostname"]
                    _add_fact(
                        facts,
                        f"Équipement résolu : {dev['hostname']} ({dev['ip']}, site {dev['site']}, rôle {dev.get('role') or 'non renseigné'}, modèle {dev.get('model') or 'inconnu'}).",
                        step["proof_state"],
                        tool,
                    )
                elif rk == "site":
                    _add_fact(
                        facts,
                        f"Site résolu : {resolved_name} ({data.get('device_count', 0)} équipement(s) en inventaire).",
                        step["proof_state"],
                        tool,
                    )
        elif tool == "inspect_fleet_hotspots":
            if resolved_kind == "unknown":
                resolved_kind = "fleet"
                resolved_name = "Parc complet"
            if not site and data.get("top_hotspot_site"):
                site = data["top_hotspot_site"]
            _process_fleet_hotspots(step, facts, hypotheses, unknowns, checks)
        elif tool == "inspect_device_reachability":
            if step["status"] == STATUS_OK:
                reach_state = (data.get("reachability") or {}).get("state")
                if reach_state == naica_status.STATE_DOWN:
                    has_issue = True
                if resolved_kind == "unknown" and data.get("hostname"):
                    resolved_kind = "device"
                    resolved_name = data["hostname"]
                    site = data.get("site")
                    target_hostname = data["hostname"]
            _process_reachability(step, facts, hypotheses, unknowns, checks)
        elif tool == "inspect_topology_context":
            _process_topology(step, facts, unknowns)
        elif tool == "inspect_site_outage_rca":
            rca_state = (data.get("rca") or {}).get("state")
            if rca_state in ("OUTAGE", "SITE_ISOLATED"):
                has_issue = True
            if resolved_kind == "unknown" and data.get("site"):
                resolved_kind = "site"
                resolved_name = data["site"]
                site = data["site"]
            _process_site_rca(step, target_hostname, facts, hypotheses, unknowns, checks)
        elif tool == "inspect_alerts_and_maintenances":
            _process_alerts_and_maintenances(step, has_issue, facts, hypotheses, unknowns, checks)
        elif tool == "inspect_drifts_and_exposure":
            host = target_hostname or resolved_name or "l'équipement"
            _process_drifts_and_exposure(step, host, has_issue, facts, hypotheses, unknowns, checks)

    return resolved_kind, resolved_name, site, facts, hypotheses, unknowns, checks


def _optional_llm_synthesis(report: Dict[str, Any], question: str) -> Optional[Dict[str, Any]]:
    """Synthèse LLM optionnelle, strictement bornée au rapport déjà filtré par RBAC."""
    try:
        from naica import llm_client

        if not llm_client.is_enabled():
            return None

        facts_txt = "\n".join(f"- [{f['proof_state']}] {f['text']}" for f in report["facts"][:10]) or "- Aucun"
        hyp_txt = "\n".join(f"- [{h['confidence']}] {h['text']}" for h in report["hypotheses"][:6]) or "- Aucune"
        unk_txt = "\n".join(f"- {u['text']} ({u['reason']})" for u in report["unknowns"][:6]) or "- Aucune"

        prompt = (
            "Tu es un assistant réseau NAICA en lecture seule. Résume en français (4 phrases maximum) "
            "les éléments suivants SANS JAMAIS inventer de fait ni transformer une hypothèse en certitude.\n"
            f"Cible : {report.get('resolved_name') or report.get('target')} ({report.get('resolved_kind')})\n"
            + (f"Question opérateur : {question}\n" if question else "")
            + f"Faits :\n{facts_txt}\nHypothèses :\n{hyp_txt}\nInconnues :\n{unk_txt}\n"
        )
        client = llm_client.get_client()
        model = llm_client.get_model()
        resp = client.chat(model=model, messages=[{"role": "user", "content": prompt}])
        text = ""
        if isinstance(resp, dict):
            text = ((resp.get("message") or {}).get("content") or "").strip()
        elif hasattr(resp, "message") and getattr(resp.message, "content", None):
            text = str(resp.message.content).strip()
        if not text:
            return None
        return {
            "text": text,
            "model": model,
            "grounding_state": "GROUNDING_NOT_VERIFIED",
            "provider_mode": llm_client.provider_info().get("provider_mode", "local"),
        }
    except Exception:
        return None


def run_investigation(
    target: str = "",
    question: str = "",
    *,
    allowed: Any = None,
    use_llm: bool = False,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Exécute une investigation lecture seule (ciblée ou sur l'ensemble du parc).

    - Si `target` est vide et `question` est fournie, tente d'extraire automatiquement un hostname,
      une IP ou un site depuis `question`. Sinon, bascule en découverte globale des points chauds du parc.
    - Si `use_llm=True` et Ollama actif, exécute la boucle d'outils natifs bornée (max 4 tours, RBAC
      strict, rédaction des secrets) avec repli déterministe automatique en cas d'indisponibilité.
    """
    t0 = time.perf_counter()
    started_at = (now or datetime.now()).strftime(_TS_FMT)

    raw_target = (target or "").strip()
    question = (question or "").strip()

    effective_target = raw_target
    if not effective_target and question:
        extracted = extract_target_from_question(question, allowed=allowed)
        if extracted:
            effective_target = extracted

    # Voie 1 : Harnais Agent IA avec appels d'outils natifs Ollama (si demandé et actif)
    orchestration_mode = "deterministic"
    if use_llm:
        llm_res = _run_llm_tool_loop(effective_target, question, allowed=allowed, now=now)
        if llm_res is not None:
            raw_steps = llm_res["raw_steps"]
            resolved_kind, resolved_name, site, facts, hypotheses, unknowns, checks = _synthesize_from_llm_steps(
                raw_steps, effective_target
            )
            public_steps = [_public_step(s) for s in raw_steps]
            summary = _build_executive_summary(
                effective_target or "Parc complet",
                resolved_kind,
                resolved_name,
                site,
                facts,
                hypotheses,
                unknowns,
                public_steps,
            )
            llm_synth = (
                {
                    "text": llm_res["final_text"],
                    "model": llm_res["model"],
                    "grounding_state": "GROUNDED_IN_TOOL_STEPS",
                    "provider_mode": llm_res["provider_mode"],
                }
                if llm_res["final_text"]
                else None
            )
            return {
                "target": raw_target or effective_target,
                "question": question,
                "resolved_kind": resolved_kind,
                "resolved_name": resolved_name,
                "site": site,
                "started_at": started_at,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "read_only": True,
                "orchestration_mode": "llm_tools",
                "steps": public_steps,
                "facts": facts,
                "hypotheses": hypotheses,
                "unknowns": unknowns,
                "recommended_checks": checks,
                "executive_summary": summary,
                "llm_synthesis": llm_synth,
            }
        orchestration_mode = "deterministic_fallback"

    # Voie 2 : Harnais déterministe (ciblé ou découverte globale du parc)
    raw_steps = []
    facts = []
    hypotheses = []
    unknowns = []
    checks = []

    if not effective_target:
        # Investigation globale du parc (sans cible connue)
        resolved_kind = "fleet"
        resolved_name = "Parc complet"
        site = None

        step_fleet = inspect_fleet_hotspots(allowed=allowed, now=now)
        raw_steps.append(step_fleet)
        _process_fleet_hotspots(step_fleet, facts, hypotheses, unknowns, checks)

        if step_fleet["status"] == STATUS_OK:
            fleet_data = step_fleet["data"]
            top_site = fleet_data.get("top_hotspot_site")
            top_dev = fleet_data.get("top_hotspot_device")

            has_site_outage = False
            if top_site:
                site = top_site
                step_rca = inspect_site_outage_rca(top_site, allowed=allowed, now=now)
                raw_steps.append(step_rca)
                rca_state = ((step_rca.get("data") or {}).get("rca") or {}).get("state")
                has_site_outage = rca_state in ("OUTAGE", "SITE_ISOLATED")
                _process_site_rca(step_rca, None, facts, hypotheses, unknowns, checks)

                step_alerts = inspect_alerts_and_maintenances(None, top_site, allowed=allowed, now=now)
                raw_steps.append(step_alerts)
                _process_alerts_and_maintenances(step_alerts, has_site_outage, facts, hypotheses, unknowns, checks)

            if top_dev and top_dev.get("device_id"):
                step_reach = inspect_device_reachability(int(top_dev["device_id"]), allowed=allowed, now=now)
                raw_steps.append(step_reach)
                _process_reachability(step_reach, facts, hypotheses, unknowns, checks)
    else:
        # Étape 1 : Résolution de la cible
        step_resolve = resolve_target(effective_target, allowed=allowed)
        raw_steps.append(step_resolve)

        resolved_kind = (step_resolve.get("data") or {}).get("resolved_kind", "unknown")
        resolved_name = (step_resolve.get("data") or {}).get("resolved_name")
        site = (step_resolve.get("data") or {}).get("site")

        if step_resolve["status"] == STATUS_RESTRICTED:
            _record_rbac_unknowns(step_resolve, unknowns)
        elif resolved_kind == "device":
            dev = step_resolve["data"]["device"]
            device_id = int(dev["id"])
            hostname = dev["hostname"]
            _add_fact(
                facts,
                f"Équipement résolu : {hostname} ({dev['ip']}, site {dev['site']}, rôle {dev.get('role') or 'non renseigné'}, modèle {dev.get('model') or 'inconnu'}).",
                step_resolve["proof_state"],
                step_resolve["tool"],
            )

            # Étape 2 : Joignabilité & fraîcheur
            step_reach = inspect_device_reachability(device_id, allowed=allowed, now=now)
            raw_steps.append(step_reach)
            _process_reachability(step_reach, facts, hypotheses, unknowns, checks)

            reach_state = ((step_reach.get("data") or {}).get("reachability") or {}).get("state")
            has_device_issue = reach_state == naica_status.STATE_DOWN

            # Étape 3 : Contexte topologique
            step_topo = inspect_topology_context(device_id, allowed=allowed)
            raw_steps.append(step_topo)
            _process_topology(step_topo, facts, unknowns)

            # Étape 4 : RCA du site
            has_site_outage = False
            if site:
                step_rca = inspect_site_outage_rca(site, allowed=allowed, now=now)
                raw_steps.append(step_rca)
                rca_state = ((step_rca.get("data") or {}).get("rca") or {}).get("state")
                has_site_outage = rca_state in ("OUTAGE", "SITE_ISOLATED")
                _process_site_rca(step_rca, hostname, facts, hypotheses, unknowns, checks)

            # Étape 5 : Alertes & maintenances
            step_alerts = inspect_alerts_and_maintenances(device_id, site, allowed=allowed, now=now)
            raw_steps.append(step_alerts)
            _process_alerts_and_maintenances(
                step_alerts, has_device_issue or has_site_outage, facts, hypotheses, unknowns, checks
            )

            # Étape 6 : Dérives de configuration, conformité & CVE
            step_drifts = inspect_drifts_and_exposure(device_id, allowed=allowed)
            raw_steps.append(step_drifts)
            _process_drifts_and_exposure(
                step_drifts, hostname, has_device_issue or has_site_outage, facts, hypotheses, unknowns, checks
            )

        elif resolved_kind == "site":
            site_name = str(site or resolved_name)
            dev_count = (step_resolve.get("data") or {}).get("device_count", 0)
            _add_fact(
                facts,
                f"Site résolu : {site_name} ({dev_count} équipement(s) en inventaire).",
                step_resolve["proof_state"],
                step_resolve["tool"],
            )

            # Étape 2 : RCA du site
            step_rca = inspect_site_outage_rca(site_name, allowed=allowed, now=now)
            raw_steps.append(step_rca)
            rca_state = ((step_rca.get("data") or {}).get("rca") or {}).get("state")
            has_site_outage = rca_state in ("OUTAGE", "SITE_ISOLATED")
            _process_site_rca(step_rca, None, facts, hypotheses, unknowns, checks)

            # Étape 3 : Alertes & maintenances sur le site
            step_alerts = inspect_alerts_and_maintenances(None, site_name, allowed=allowed, now=now)
            raw_steps.append(step_alerts)
            _process_alerts_and_maintenances(step_alerts, has_site_outage, facts, hypotheses, unknowns, checks)

        else:
            ambiguous = (step_resolve.get("data") or {}).get("ambiguous_candidates") or []
            if ambiguous:
                cand_names = ", ".join(c.get("name", "?") for c in ambiguous[:5])
                _add_unknown(
                    unknowns,
                    f"Cible « {effective_target} » ambiguë : plusieurs correspondances ({cand_names}).",
                    "AMBIGUOUS_TARGET",
                )
                _add_check(
                    checks,
                    f"Relancer l'investigation avec le nom exact parmi : {cand_names}.",
                    effective_target,
                )
            else:
                _add_unknown(
                    unknowns,
                    f"Cible « {effective_target} » introuvable dans l'inventaire NAICA.",
                    "TARGET_NOT_FOUND",
                )
                _add_check(
                    checks,
                    "Vérifier le nom d'hôte exact, l'adresse IP ou le nom du site dans l'inventaire Parc / Sites.",
                    effective_target,
                )

    public_steps = [_public_step(s) for s in raw_steps]
    summary = _build_executive_summary(
        effective_target or "Parc complet",
        resolved_kind,
        resolved_name,
        site,
        facts,
        hypotheses,
        unknowns,
        public_steps,
    )

    report: Dict[str, Any] = {
        "target": raw_target or effective_target,
        "question": question,
        "resolved_kind": resolved_kind,
        "resolved_name": resolved_name,
        "site": site,
        "started_at": started_at,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "read_only": True,
        "orchestration_mode": orchestration_mode,
        "steps": public_steps,
        "facts": facts,
        "hypotheses": hypotheses,
        "unknowns": unknowns,
        "recommended_checks": checks,
        "executive_summary": summary,
        "llm_synthesis": None,
    }

    return report
