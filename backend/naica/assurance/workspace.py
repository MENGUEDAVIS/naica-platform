"""
NAICA CFAO — Site Assurance Workspace Engine (v1).

Agrège de manière unifiée, additive et factuelle l'intelligence d'assurance pour un site :
- Vérité Réseau (Topologie canonique, VLANs, sous-réseaux, passerelles, FHRP, WAN, évidences)
- Confiance & Couverture gouvernante (AUTHORITATIVE, PARTIAL, LIMITED, UNKNOWN)
- Compteurs de vérité réconciliés (6 compteurs équipements explicites + 6 compteurs liens)
- Provenance multi-sessions traçable (session id, timestamps d'observation, multi_site_map_authoritative=False)
- Conformité v3 corrélée au rôle topo (dégradation des PASS sur preuves obsolètes > 48h en UNKNOWN)
- Vulnérabilités & Applicabilité (distinction stricte confirmed vs possible, expositions critiques confirmed uniquement)
- Cycle de vie dynamique (jalons calculés à l'affichage contre date.today(), inconnus préservés sans inférence d'âge)
- Plan de renouvellement transparent (le rôle topologique contribue à la priorité de renouvellement mais ne la détermine jamais seul)
- État de préparation aux traitements (gating de sécurité : blocage si prérequis inconnu, <PARAM> ouvert, PID non confirmé ou preuve obsolète)
- Prise en charge du tiroir d'évidences (source command/API, session_id, observed_at, stale, confidence, extrait brut)
"""

from datetime import date, datetime, timezone
import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from naica.assurance import service
from naica.assurance.lifecycle_model import presentation, worst_status
from naica.assurance.service import renewal_plan
from naica.compliance import model as M
from naica.compliance.catalog import get_catalog
from naica.compliance.engine import context_for_device, evaluate_all
from naica.compliance.planners import build_treatment_plan, PLANNERS, common, _collector_ip
from naica.compliance.treatment import MET, UNMET, UNKNOWN_P, SiteView
from naica.database import db
from naica.multisite import classify_site_trust, get_site_trust_and_provenance
from naica.netmodel.evidence import get_now
from naica.site_intel import build_site_topology
from naica.assurance.context import SiteAssuranceContext


_PLACEHOLDER = re.compile(r"<[^>\n]{1,40}>")
_ASSURANCE_CACHE: Dict[Any, Tuple[float, Dict[str, Any]]] = {}
_TOPOLOGY_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_COMPLIANCE_CACHE: Dict[str, Tuple[float, Any]] = {}
_RENEWAL_CACHE: Dict[str, Tuple[float, Any]] = {}
_OPERATIONS_CACHE: Dict[str, Tuple[float, Any]] = {}
_ASSURANCE_TTL_S = 45


def clear_assurance_caches(site: Optional[str] = None) -> None:
    from naica.site_intel import clear_topology_cache
    from naica.operational.service import clear_operational_caches
    from naica.multisite import clear_multisite_caches

    if site:
        for k in list(_ASSURANCE_CACHE.keys()):
            if isinstance(k, tuple) and len(k) >= 3 and k[2] == site:
                _ASSURANCE_CACHE.pop(k, None)
            elif k == site:
                _ASSURANCE_CACHE.pop(k, None)
        _TOPOLOGY_CACHE.pop(site, None)
        _COMPLIANCE_CACHE.pop(site, None)
        _RENEWAL_CACHE.pop(site, None)
        _OPERATIONS_CACHE.pop(site, None)
        clear_topology_cache(site=site)
        clear_operational_caches(site=site)
        clear_multisite_caches()
        try:
            service._SITE_CACHE.pop(site, None)
        except Exception:
            pass
    else:
        _ASSURANCE_CACHE.clear()
        _TOPOLOGY_CACHE.clear()
        _COMPLIANCE_CACHE.clear()
        _RENEWAL_CACHE.clear()
        _OPERATIONS_CACHE.clear()
        clear_topology_cache()
        clear_operational_caches()
        clear_multisite_caches()
        try:
            service._SITE_CACHE.clear()
        except Exception:
            pass


def build_site_assurance(
    site_name: str,
    fresh: bool = False,
    include_details: bool = False,
) -> Dict[str, Any]:
    """Construit l'état d'assurance complet et consolidé d'un site.

    Garantit l'absence d'invention de faits, la séparation explicite des dimensions
    (état d'évidence vs fraîcheur), et l'application stricte des garde-fous de sécurité.
    Mémoïsé 45 s pour respecter la latence < 100 ms.
    """
    cache_key = (str(db.DB_PATH), os.environ.get("NAICA_NOW", ""), site_name, bool(include_details))
    if fresh:
        clear_assurance_caches(site=site_name)
    else:
        hit = _ASSURANCE_CACHE.get(cache_key)
        if hit and (time.time() - hit[0]) < _ASSURANCE_TTL_S:
            return hit[1]

    now = get_now()
    today = now.date()

    # 1. Topologie canonique & Vérité Réseau
    topo = build_site_topology(site_name)
    if not topo:
        return {
            "site": site_name,
            "trust_state": "UNKNOWN",
            "trust_reason": f"Aucune topologie ou équipement recensé pour le site {site_name}.",
            "fleet_authoritative": False,
            "devices_by_id": {},
            "provenance": {
                "latest_discovery_session_id": None,
                "latest_live_collection_at": None,
                "evidence_sessions": [],
                "model_generated_at": datetime.now(timezone.utc).isoformat(),
            },
            "counters": {
                "known_devices": 0, "modelled_devices": 0, "live_collected_devices": 0,
                "indirectly_observed_devices": 0, "unreachable_devices": 0, "stale_only_devices": 0,
                "confirmed_links": 0, "fresh_confirmed_links": 0, "stale_confirmed_links": 0,
                "inferred_links": 0, "fresh_inferred_links": 0, "stale_inferred_links": 0,
                "total_links": 0, "total_fresh_links": 0, "stale_links": 0,
            },
            "cards": {},
            "network_truth": {},
            "compliance": {},
            "vulnerabilities": {},
            "lifecycle": {},
            "renewal": {},
            "treatment": {},
        }

    # 2. Contexte d'assurance de site délimité à la requête (request-scoped)
    sctx = SiteAssuranceContext.build(site_name, fresh=fresh, topo=topo)
    site_summary = sctx.provenance

    trust_state = site_summary.get("trust_state")
    trust_reason = site_summary.get("trust_reason")
    if not trust_state:
        trust_state, trust_reason = classify_site_trust(topo)

    # Équipements du site
    devices = sctx.devices
    nodes = topo.get("nodes", [])
    links = topo.get("links", [])
    coverage = topo.get("coverage", {})

    # Mapping nœuds de topologie pour rôle et tier
    node_map = {n.get("id"): n for n in nodes}
    dev_map = {d.get("hostname"): d for d in devices}

    # Récupération / calcul des compteurs réconciliés
    counters = {
        "known_devices": site_summary.get("known_devices", len(devices)),
        "modelled_devices": site_summary.get("modelled_devices", len(nodes)),
        "live_collected_devices": site_summary.get("live_collected_devices", len([n for n in nodes if n.get("known") and not n.get("stale")])),
        "indirectly_observed_devices": site_summary.get("indirectly_observed_devices", len([n for n in nodes if not n.get("known") and not n.get("stale")])),
        "unreachable_devices": site_summary.get("unreachable_devices", 0),
        "stale_only_devices": site_summary.get("stale_only_devices", len([n for n in nodes if n.get("stale")])),
        "confirmed_links": site_summary.get("confirmed_links", len([l for l in links if l.get("evidence", {}).get("state") == "confirmed"])),
        "fresh_confirmed_links": site_summary.get("fresh_confirmed_links", len([l for l in links if l.get("evidence", {}).get("state") == "confirmed" and not l.get("stale") and not l.get("evidence", {}).get("stale")])),
        "stale_confirmed_links": site_summary.get("stale_confirmed_links", len([l for l in links if l.get("evidence", {}).get("state") == "confirmed" and (l.get("stale") or l.get("evidence", {}).get("stale"))])),
        "inferred_links": site_summary.get("inferred_links", len([l for l in links if l.get("evidence", {}).get("state") == "inferred"])),
        "fresh_inferred_links": site_summary.get("fresh_inferred_links", len([l for l in links if l.get("evidence", {}).get("state") == "inferred" and not l.get("stale") and not l.get("evidence", {}).get("stale")])),
        "stale_inferred_links": site_summary.get("stale_inferred_links", len([l for l in links if l.get("evidence", {}).get("state") == "inferred" and (l.get("stale") or l.get("evidence", {}).get("stale"))])),
        "total_links": site_summary.get("total_links", len(links)),
        "total_fresh_links": site_summary.get("total_fresh_links", len([l for l in links if not l.get("stale") and not l.get("evidence", {}).get("stale")])),
        "stale_links": site_summary.get("live_unresolved_or_stale_links", len([l for l in links if l.get("stale") or l.get("evidence", {}).get("stale")])),
    }

    provenance = {
        "latest_discovery_session_id": site_summary.get("latest_discovery_session_id"),
        "latest_live_collection_at": site_summary.get("latest_live_collection_at"),
        "evidence_sessions": site_summary.get("evidence_sessions", []),
        "model_generated_at": site_summary.get("model_generated_at", datetime.now(timezone.utc).isoformat()),
    }

    knowledge_coverage = {
        "governing_score": coverage.get("score", 0),
        "applicable_coverage": coverage.get("applicable_coverage", coverage.get("score", 0)),
        "known_scope_coverage": coverage.get("known_scope_coverage", coverage.get("score", 0)),
        "unresolved_expected_infrastructure": coverage.get("unresolved_expected_infrastructure") or [],
        "active_knowledge_gaps": [
            {
                "code": g.get("code"),
                "subject": g.get("subject"),
                "message": g.get("message"),
                "layer": g.get("layer"),
                "impact": g.get("impact"),
                "suggestions": g.get("suggestions", []),
            }
            for g in topo.get("knowledge_gaps", [])
        ],
        "note": "Les lacunes de connaissance sont des limites d'analyse documentées, et non des alertes de conformité ni des alarmes opérationnelles.",
    }

    # Conflits d'identité inventaire ↔ configuration observée : visibles, jamais résolus automatiquement.
    from naica.assurance.identity_conflict import as_knowledge_gap, detect_identity_conflicts
    identity_conflicts = detect_identity_conflicts(sctx.devices, sctx.latest_configs)
    knowledge_coverage["active_knowledge_gaps"].extend(as_knowledge_gap(c) for c in identity_conflicts)

    # 3. Évaluation de la conformité v3 avec réutilisation du contexte
    cat = get_catalog()
    compliance_findings: List[Dict[str, Any]] = []
    comp_state_counts = {"PASS": 0, "FAIL": 0, "UNKNOWN": 0, "NOT_APPLICABLE": 0}
    comp_sev_counts = {"CRITIQUE": 0, "HAUTE": 0, "MOYENNE": 0}
    stale_evaluations_count = 0
    device_eval_contexts: Dict[int, Any] = {}
    device_eval_map: Dict[int, Dict[str, Any]] = {}

    devices_by_id: Dict[str, Dict[str, Any]] = {}
    for d in devices:
        did = d.get("id")
        if did is not None:
            h_name = d.get("hostname", "")
            r_name = d.get("role", "unknown")
            n_info = node_map.get(h_name, {})
            devices_by_id[str(did)] = {
                "device_id": did,
                "hostname": h_name,
                "role": r_name,
                "tier": n_info.get("tier", r_name.capitalize()),
                "ip": d.get("ip"),
                "model": d.get("model"),
                "ios_version": d.get("ios_version"),
                "site_trust": trust_state,
            }

    for d in devices:
        if (d.get("role") or "") == "server":
            continue
        hostname = d.get("hostname", "")
        role = d.get("role", "unknown")
        node_info = node_map.get(hostname, {})
        tier = node_info.get("tier", role.capitalize())

        did = d.get("id")
        cfg = sctx.latest_configs.get(did)
        ident = sctx.identities.get(did)
        lc = sctx.lifecycles_by_id.get(did)
        st = sctx.assessments_by_id.get(did)
        assur = {"identity": ident, "lifecycle": lc, "assessment": st}

        obs_at = (cfg or {}).get("observed_at") or (cfg or {}).get("collected_at")
        is_dev_stale = False
        if obs_at:
            try:
                obs_dt = datetime.strptime(obs_at.split(".")[0], "%Y-%m-%d %H:%M:%S")
                if (now - obs_dt).total_seconds() > 48 * 3600:
                    is_dev_stale = True
            except Exception:
                is_dev_stale = False
        elif not cfg:
            is_dev_stale = True

        ctx = context_for_device(d, config_row=cfg if cfg is not None else {}, assurance=assur, now=now)
        device_eval_contexts[did] = ctx
        evs = evaluate_all(ctx)
        device_eval_map[did] = {ev.policy_id: ev for ev in evs}

        for ev in evs:
            pol = cat.policy(ev.policy_id)
            if not pol:
                continue

            state = ev.state
            reason = ev.reason or ""
            is_stale = bool(ev.stale or is_dev_stale)

            # Règle de dégradation : un PASS sur une preuve obsolète (> 48h) devient UNKNOWN
            if state == M.PASS and is_stale:
                state = M.UNKNOWN
                reason = "Observation > 48h : preuve requise obsolète, conformité non attestable."
            elif state == M.FAIL and is_stale:
                is_stale = True

            comp_state_counts[state] = comp_state_counts.get(state, 0) + 1
            if state == M.FAIL:
                comp_sev_counts[pol.severity] = comp_sev_counts.get(pol.severity, 0) + 1
            if is_stale:
                stale_evaluations_count += 1

            compliance_findings.append({
                "policy_id": pol.id,
                "title": pol.title,
                "severity": pol.severity,
                "family": pol.family,
                "state": state,
                "original_state": ev.state,
                "governance_status": "none",
                "stale": is_stale,
                "reason": reason,
                "evidence_items": [
                    {
                        "kind": item.kind,
                        "summary": item.summary,
                        "excerpt": item.excerpt[:300] if item.excerpt and len(item.excerpt) > 300 else item.excerpt,
                        "collected_at": item.collected_at or obs_at,
                    }
                    for item in ev.evidence
                ],
                "device_id": d.get("id"),
                "hostname": hostname,
                "role": role,
                "tier": tier,
                "site_trust": trust_state,
                "evaluated_at": ev.evaluated_at,
            })

    # 4. Vulnérabilités & Applicabilité (strict: possible != confirmed)
    cve_rows = sctx.vulnerability_records
    vuln_summary = {
        "total_advisories": len({r["cve_id"] for r in cve_rows}),
        "confirmed_exposures": 0,
        "possible_exposures": 0,
        "critical_exposures": 0,
        "not_applicable": 0,
        "unknown": 0,
    }

    cves_grouped: Dict[str, Dict[str, Any]] = {}
    for r in cve_rows:
        cid = r["cve_id"]
        cvss = float(r["cvss_score"] or 0.0)
        h = r["hostname"]

        app_state = r["applicability"]
        if not app_state:
            app_state = "possible"

        if app_state == "confirmed":
            vuln_summary["confirmed_exposures"] += 1
            if cvss >= 9.0:
                vuln_summary["critical_exposures"] += 1
        elif app_state == "possible":
            vuln_summary["possible_exposures"] += 1
        elif app_state == "not_applicable":
            vuln_summary["not_applicable"] += 1
        else:
            vuln_summary["unknown"] += 1

        if cid not in cves_grouped:
            severity = "CRITIQUE" if cvss >= 9.0 else "HAUTE" if cvss >= 7.0 else "MOYENNE"
            cves_grouped[cid] = {
                "cve_id": cid,
                "advisory_id": r["advisory_id"] or cid,
                "title": r["description"] or cid,
                "severity": severity,
                "cvss_score": cvss,
                "applicability_state": app_state,
                # Confiance d'APPLICABILITÉ : constante HEURISTIQUE dérivée de l'état d'applicabilité
                # (possible=0.5, sinon 0.9). Ce n'est PAS une confiance de preuve observée (aucune mesure
                # ni horodatage derrière) : ne jamais l'afficher comme « confiance de la preuve ».
                # `confidence` est conservé pour compatibilité ; lire `applicability_confidence`.
                "applicability_confidence": 0.5 if app_state == "possible" else 0.9,
                "confidence": 0.5 if app_state == "possible" else 0.9,
                "confidence_kind": "heuristic_applicability",
                "affected_devices": [],
                "advisory_url": r["advisory_url"] or "",
                "first_fixed": None,
                "workaround_available": False,
            }
        cves_grouped[cid]["affected_devices"].append({
            "device_id": r["device_id"],
            "hostname": h,
            "applicability_state": app_state,
        })
        if app_state == "confirmed":
            cves_grouped[cid]["applicability_state"] = "confirmed"
            cves_grouped[cid]["confidence"] = 0.9
            cves_grouped[cid]["applicability_confidence"] = 0.9

    vuln_items = list(cves_grouped.values())

    # 5. Cycle de vie dynamique (calcul à l'affichage contre date.today())
    lifecycle_assets: List[Dict[str, Any]] = []
    lc_status_counts = {"past_eol": 0, "past_eos": 0, "approaching_eos": 0, "supported": 0, "unknown": 0}

    for d in devices:
        if (d.get("role") or "") == "server":
            continue
        h = d.get("hostname", "")
        role = d.get("role", "unknown")
        node_info = node_map.get(h, {})
        tier = node_info.get("tier", role.capitalize())

        did = d.get("id")
        ident = sctx.identities.get(did)
        exact_pid = (ident or {}).get("product", {}).get("exact_pid", {}).get("value") or d.get("model") or "Inconnu"
        pid_state = (ident or {}).get("product", {}).get("exact_pid", {}).get("state") or "unknown"
        serial = (ident or {}).get("product", {}).get("serial", {}).get("value") or d.get("serial") or "Inconnu"

        hw_status = "unknown"
        sw_status = "unknown"
        overall_st = "unknown"
        milestones_dict = {
            "end_of_sale": {"date": None, "state": "unknown", "confidence": 0.0},
            "end_of_software_maintenance": {"date": None, "state": "unknown", "confidence": 0.0},
            "security_support_end": {"date": None, "state": "unknown", "confidence": 0.0},
            "end_of_support": {"date": None, "state": "unknown", "confidence": 0.0},
        }
        unknown_milestones = ["end_of_sale", "end_of_software_maintenance", "security_support_end", "end_of_support"]
        notes = "Aucun jalon constructeur daté disponible : inconnu (aucune date déduite d'un âge ou d'une version logicielle)."
        reliability = "none"
        stale_lc = False

        if ident:
            lc = sctx.lifecycles_by_id.get(did) or service.lifecycle_view(ident)
            hw_pres = lc.get("hardware", {}).get("presentation", {})
            sw_pres = lc.get("software", {}).get("presentation", {})
            overall_st = lc.get("overall_status", "unknown")
            hw_status = hw_pres.get("status", "unknown")
            sw_status = sw_pres.get("status", "unknown")
            reliability = hw_pres.get("reliability", "none")
            stale_lc = bool(hw_pres.get("stale") or sw_pres.get("stale"))

            rec = lc.get("software", {}).get("record") or lc.get("hardware", {}).get("record")
            if rec and isinstance(rec, dict) and "milestones" in rec:
                ms = rec["milestones"]
                for k, v in ms.items():
                    if k in milestones_dict:
                        milestones_dict[k] = {
                            "date": v.get("date"),
                            "state": v.get("state", "unknown"),
                            "confidence": v.get("confidence", 0.0),
                        }
                        if v.get("date"):
                            if k in unknown_milestones:
                                unknown_milestones.remove(k)
            if hw_pres.get("note") or sw_pres.get("note"):
                notes = hw_pres.get("note") or sw_pres.get("note")

        if overall_st == "end_of_support":
            lc_status_counts["past_eol"] += 1
        elif overall_st in ("end_of_security_support", "end_of_maintenance", "end_of_sale"):
            lc_status_counts["past_eos"] += 1
        elif overall_st == "approaching_end_of_support":
            lc_status_counts["approaching_eos"] += 1
        elif overall_st in ("supported", "in_sale"):
            lc_status_counts["supported"] += 1
        else:
            lc_status_counts["unknown"] += 1

        lifecycle_assets.append({
            "hostname": h,
            "role": role,
            "tier": tier,
            "pid": exact_pid,
            "pid_state": pid_state,
            "serial": serial,
            "hardware_status": hw_status,
            "software_status": sw_status,
            "overall_status": overall_st,
            "milestones": milestones_dict,
            "unknown_milestones": unknown_milestones,
            "reliability": reliability,
            "stale": stale_lc,
            "notes": notes,
        })

    # 6. Plan de renouvellement transparent (réutilisation du contexte)
    renewal_data: Dict[str, Any] = {}
    try:
        renewal_data = renewal_plan(
            site=site_name,
            devices=sctx.devices,
            identities=sctx.identities,
            lifecycles=sctx.lifecycles_by_id,
            assessments=sctx.assessments_by_id,
            contexts=sctx.contexts_by_id,
        )
    except Exception:
        renewal_data = {"summary": {"total": 0, "by_horizon": {}}, "items": []}

    # 7. État de préparation aux traitements & Gating de sécurité
    treatment_plans: List[Dict[str, Any]] = []
    treatment_summary = {
        "total_plans": 0,
        "total_options": 0,
        "ready_count": 0,
        "blocked_count": 0,
        "approval_required_count": 0,
        "assisted_count": 0,
        "advisory_count": 0,
        "submittable_count": 0,
    }

    site_view = SiteView(topo)
    collector_ip = _collector_ip()

    for d in devices:
        if (d.get("role") or "") == "server":
            continue
        h = d.get("hostname", "")
        role = d.get("role", "unknown")
        node_info = node_map.get(h, {})
        tier = node_info.get("tier", role.capitalize())

        did = d.get("id")
        ident = sctx.identities.get(did)
        exact_pid_state = (ident or {}).get("product", {}).get("exact_pid", {}).get("state", "unknown")
        cfg = sctx.latest_configs.get(did)
        obs_at = (cfg or {}).get("observed_at") or (cfg or {}).get("collected_at")
        is_stale_target = False
        if obs_at:
            try:
                obs_dt = datetime.strptime(obs_at.split(".")[0], "%Y-%m-%d %H:%M:%S")
                if (now - obs_dt).total_seconds() > 48 * 3600:
                    is_stale_target = True
            except Exception:
                is_stale_target = False
        elif not cfg:
            is_stale_target = True

        ctx = device_eval_contexts.get(did) or context_for_device(
            d,
            config_row=cfg if cfg is not None else {},
            assurance={"identity": ident, "lifecycle": sctx.lifecycles_by_id.get(did), "assessment": sctx.assessments_by_id.get(did)},
        )
        cur_evals = device_eval_map.get(did, {})
        pi = common.PlanInput(
            device=d,
            ctx=ctx,
            evaluations=cur_evals,
            site=site_view,
            attestations={},
            collector_ip=collector_ip,
        )

        for pol_id in ["NAICA-MGMT-001", "NAICA-MGMT-005"]:
            try:
                tp = build_treatment_plan(h, pol_id, plan_input=pi)
            except Exception:
                tp = None
            if not tp or not tp.options:
                continue

            treatment_summary["total_plans"] += 1
            options_out = []

            for opt in tp.options:
                treatment_summary["total_options"] += 1
                auto_lvl = opt.automation_level
                if auto_lvl == "advisory":
                    treatment_summary["advisory_count"] += 1
                elif auto_lvl == "assisted":
                    treatment_summary["assisted_count"] += 1
                elif auto_lvl == "approval_required":
                    treatment_summary["approval_required_count"] += 1

                has_unmet_or_unknown_prereqs = any(p.status in (UNMET, UNKNOWN_P) for p in opt.prerequisites)
                has_open_params = bool(opt.guardrails and opt.guardrails.get("open_parameters"))
                identity_unconfirmed = (exact_pid_state != "confirmed")
                live_stale_or_unreachable = is_stale_target or (d.get("is_online") == 0) or (d.get("is_reachable") == 0)

                submission_blockers = []
                for p in opt.prerequisites:
                    if p.status == UNKNOWN_P:
                        submission_blockers.append(f"Prérequis inconnu (validation fraîche/live requise) : {p.description}")
                    elif p.status == UNMET:
                        submission_blockers.append(f"Prérequis non satisfait : {p.description}")

                if has_open_params:
                    submission_blockers.append(f"Paramètres ouverts non renseignés : {', '.join(opt.guardrails.get('open_parameters', []))}")
                if identity_unconfirmed:
                    submission_blockers.append("Identité de l'équipement non confirmée (PID exact non établi par preuve matérielle).")
                if live_stale_or_unreachable:
                    submission_blockers.append(
                        "Preuve live requise obsolète (> 48h) ou équipement injoignable : validation fraîche/live requise."
                    )

                is_submittable = (
                    opt.ready
                    and not has_unmet_or_unknown_prereqs
                    and not has_open_params
                    and not identity_unconfirmed
                    and not live_stale_or_unreachable
                    and auto_lvl != "advisory"
                )

                if is_submittable:
                    treatment_summary["submittable_count"] += 1
                    treatment_summary["ready_count"] += 1
                    status = "ready"
                elif auto_lvl == "advisory":
                    status = "advisory"
                else:
                    treatment_summary["blocked_count"] += 1
                    status = "blocked"

                opt_entry: Dict[str, Any] = {
                    "treatment_id": f"{pol_id}:{h}:{opt.id}",
                    "id": opt.id,
                    "title": opt.title,
                    "target_device": h,
                    "readiness": status,
                    "status": status,
                    "ready": opt.ready,
                    "submittable": is_submittable,
                    "blockers": submission_blockers,
                    "submission_blockers": submission_blockers,
                    "automation_level": auto_lvl,
                    "risk": opt.risk_reduction,
                    "risk_reduction": opt.risk_reduction,
                    "open_parameters": opt.guardrails.get("open_parameters", []) if opt.guardrails else [],
                }
                if include_details:
                    opt_entry.update({
                        "objective": opt.objective,
                        "operational_impact": opt.operational_impact,
                        "prerequisites": [
                            {
                                "id": p.id,
                                "description": p.description,
                                "status": p.status,
                                "evidence": p.evidence,
                                "source": p.source,
                                "how_to_establish": p.how_to_establish,
                            }
                            for p in opt.prerequisites
                        ],
                        "commands": [cb.to_dict() for cb in opt.commands],
                        "guardrails": opt.guardrails,
                    })
                options_out.append(opt_entry)

            pol_title = cat.policy(pol_id).title if cat.policy(pol_id) else pol_id
            treatment_plans.append({
                "policy_id": pol_id,
                "policy_title": pol_title,
                "target_device": h,
                "device_id": did,
                "role": role,
                "tier": tier,
                "options": options_out,
            })

    # 8. Opérations & Alertes
    operations_data = sctx.operations
    alert_map = {
        (a.get("device_hostname"), a.get("target")): a
        for a in operations_data.get("open_alerts", []) + operations_data.get("acknowledged_alerts", []) + operations_data.get("suppressed", [])
    }
    for f in compliance_findings:
        matched = alert_map.get((f["hostname"], f["policy_id"]))
        f["alert_id"] = matched["id"] if matched else None
        f["alert_status"] = matched["status"] if matched else None
        f["has_alert"] = matched is not None

    # 9. Cartes de synthèse d'assurance (chacune avec état, volume, répartition, fraîcheur)
    cards = {
        "operations": {
            "title": "Opérations & Alertes",
            "status": "critical" if operations_data["summary"]["critical_alerts_count"] > 0 else "warning" if operations_data["summary"]["open_alerts_count"] > 0 else "healthy",
            "count": operations_data["summary"]["open_alerts_count"],
            "unit": "alerte(s) active(s)",
            "distribution": {
                "open": operations_data["summary"]["open_alerts_count"],
                "acknowledged": operations_data["summary"]["acknowledged_alerts_count"],
                "incidents": operations_data["summary"]["active_incidents_count"],
                "suppressed": operations_data["summary"]["suppressed_count"],
                "resolved_7d": operations_data["summary"]["recently_resolved_count"],
            },
            "freshness": "évaluation continue",
        },
        "truth": {
            "title": "Vérité Réseau",
            "status": "healthy" if trust_state == "AUTHORITATIVE" else "degraded" if trust_state == "PARTIAL" else "limited",
            "count": counters["total_links"],
            "unit": "liens observés",
            "details": {
                "nodes": counters["modelled_devices"],
                "links": counters["total_links"],
                "confirmed_links": counters["confirmed_links"],
                "inferred_links": counters["inferred_links"],
                "stale_links": counters["stale_links"],
                "vlans": len(topo.get("vlans", [])),
                "subnets": len(topo.get("subnets", [])),
                "fhrp_groups": len(topo.get("fhrp", [])),
                "wan_state": topo.get("wan", {}).get("state", "unknown"),
                "knowledge_gaps": len(topo.get("knowledge_gaps", [])),
            },
            "freshness": "fraîche" if counters["stale_links"] == 0 else f"{counters['stale_links']} lien(s) obsolète(s)",
        },
        "compliance": {
            "title": "Conformité Technique",
            "status": "non_compliant" if comp_state_counts["FAIL"] > 0 else "compliant",
            "count": len(compliance_findings),
            "unit": "évaluations",
            "distribution": {
                "PASS": comp_state_counts["PASS"],
                "FAIL": comp_state_counts["FAIL"],
                "UNKNOWN": comp_state_counts["UNKNOWN"],
                "NOT_APPLICABLE": comp_state_counts["NOT_APPLICABLE"],
            },
            "severities": comp_sev_counts,
            "stale_count": stale_evaluations_count,
            "freshness": "fraîche" if stale_evaluations_count == 0 else f"{stale_evaluations_count} évaluation(s) obsolète(s)",
        },
        "vulnerabilities": {
            "title": "Vulnérabilités & PSIRT",
            "status": "critical" if vuln_summary["critical_exposures"] > 0 else "warning" if vuln_summary["possible_exposures"] > 0 else "clean",
            "count": vuln_summary["total_advisories"],
            "unit": "avis CVE",
            "distribution": {
                "confirmed": vuln_summary["confirmed_exposures"],
                "possible": vuln_summary["possible_exposures"],
                "critical_confirmed": vuln_summary["critical_exposures"],
                "not_applicable": vuln_summary["not_applicable"],
            },
            "freshness": "catalogue local PSIRT",
        },
        "lifecycle": {
            "title": "Cycle de Vie Matériel & Logiciel",
            "status": "obsolete" if lc_status_counts["past_eol"] > 0 else "attention" if lc_status_counts["past_eos"] > 0 else "current",
            "count": len(lifecycle_assets),
            "unit": "actifs évalués",
            "distribution": lc_status_counts,
            "freshness": "calcul dynamique (date du jour)",
        },
        "renewal": {
            "title": "Plan de Renouvellement",
            "status": "urgent" if renewal_data.get("summary", {}).get("by_horizon", {}).get("immediate", 0) > 0 else "normal",
            "count": len(renewal_data.get("items", [])),
            "unit": "actifs scorés",
            "distribution": renewal_data.get("summary", {}).get("by_horizon", {}),
            "freshness": "modèle transparent à composantes visibles",
        },
        "treatment": {
            "title": "Préparation aux Traitements",
            "status": "ready" if treatment_summary["ready_count"] > 0 else "blocked",
            "count": treatment_summary["total_options"],
            "unit": "options d'action",
            "distribution": {
                "ready": treatment_summary["ready_count"],
                "blocked": treatment_summary["blocked_count"],
                "approval_required": treatment_summary["approval_required_count"],
                "assisted": treatment_summary["assisted_count"],
                "advisory": treatment_summary["advisory_count"],
            },
            "freshness": "garde-fous appliqués à la volée",
        },
    }

    # 9. Assemblage de la réponse consolidée du Workspace
    result = {
        "site": site_name,
        "trust_state": trust_state,
        "trust_reason": trust_reason,
        "fleet_authoritative": False,  # multi_site_map_authoritative == False à l'échelle de la flotte
        "devices_by_id": devices_by_id,
        "provenance": provenance,
        "counters": counters,
        "knowledge_coverage": knowledge_coverage,
        "cards": cards,
        "network_truth": {
            "nodes": [
                {
                    "id": n.get("id"),
                    "label": n.get("label", n.get("id")),
                    "kind": n.get("kind"),
                    "role": n.get("role"),
                    "tier": n.get("tier"),
                    "ip": n.get("ip"),
                    "model": n.get("model"),
                    "known": n.get("known", True),
                    "stale": n.get("stale", False),
                }
                for n in nodes
            ],
            "links": [
                {
                    "id": l.get("id"),
                    "from": l.get("from"),
                    "to": l.get("to"),
                    "from_port": l.get("from_port"),
                    "to_port": l.get("to_port"),
                    "state": l.get("evidence", {}).get("state", "unknown"),
                    "confidence": l.get("evidence", {}).get("confidence", 0.0),
                    "stale": bool(l.get("stale") or l.get("evidence", {}).get("stale")),
                    "source_session_id": l.get("source_session_id"),
                    "source_device": l.get("source_device"),
                    "source_observation_at": l.get("source_observation_at"),
                    "provenance": l.get("provenance", []),
                }
                for l in links
            ],
            "vlans": [
                {
                    "id": v.get("id"),
                    "name": v.get("name"),
                    "subnets": v.get("subnets", []),
                    "gateway": v.get("gateway"),
                    "fhrp_groups": v.get("fhrp_groups", []),
                    "ports_count": len(v.get("ports", [])),
                }
                for v in topo.get("vlans", [])
            ],
            "subnets": topo.get("subnets", []),
            "fhrp": topo.get("fhrp", []),
            "wan": topo.get("wan", {}),
            "firewalls": topo.get("firewalls", []),
            "critical_stale_evidence": site_summary.get("critical_stale_evidence", []),
            "knowledge_gaps": knowledge_coverage["active_knowledge_gaps"],
        },
        "compliance": {
            "catalog_version": cat.version,
            "counts": comp_state_counts,
            "severities": comp_sev_counts,
            "stale_evaluations_count": stale_evaluations_count,
            "findings": compliance_findings,
        },
        "vulnerabilities": {
            "summary": vuln_summary,
            "items": vuln_items,
        },
        "lifecycle": {
            "summary": lc_status_counts,
            "assets": lifecycle_assets,
        },
        "renewal": {
            "summary": renewal_data.get("summary", {}),
            "assets": renewal_data.get("items", []),
        },
        "treatment": {
            "summary": treatment_summary,
            "plans": treatment_plans,
        },
        "operations": operations_data,
        "identity_conflicts": identity_conflicts,
    }
    _ASSURANCE_CACHE[cache_key] = (time.time(), result)
    return result


def build_site_treatment_detail(
    site_name: str,
    hostname: str,
    policy_id: str,
) -> Optional[Dict[str, Any]]:
    """Construit à la demande le détail complet d'un plan de traitement (commandes générées,
    preuves complètes des prérequis, garde-fous, et gating de sécurité) pour un équipement."""
    d = db.get_device_by_hostname(hostname)
    if not d or (d.get("site") or "") != site_name:
        return None
    topo = build_site_topology(site_name)
    if not topo:
        return None
    now = get_now()
    did = d.get("id")
    cfg = db.get_latest_config(did) if did is not None else None
    ident = service.identity_for(d, cfg=cfg) if did is not None else None
    exact_pid_state = (ident or {}).get("product", {}).get("exact_pid", {}).get("state", "unknown")
    obs_at = (cfg or {}).get("observed_at") or (cfg or {}).get("collected_at")
    is_stale_target = False
    if obs_at:
        try:
            obs_dt = datetime.strptime(obs_at.split(".")[0], "%Y-%m-%d %H:%M:%S")
            if (now - obs_dt).total_seconds() > 48 * 3600:
                is_stale_target = True
        except Exception:
            is_stale_target = False
    elif not cfg:
        is_stale_target = True

    lc = service.lifecycle_view(ident) if ident else None
    st = service.stored_assessment(d) if did is not None else None
    assur = {"identity": ident, "lifecycle": lc, "assessment": st}
    ctx = context_for_device(d, config_row=cfg if cfg is not None else {}, assurance=assur)
    evs = evaluate_all(ctx)
    cur_evals = {ev.policy_id: ev for ev in evs}
    pi = common.PlanInput(
        device=d,
        ctx=ctx,
        evaluations=cur_evals,
        site=SiteView(topo),
        attestations={},
        collector_ip=_collector_ip(),
    )
    tp = build_treatment_plan(hostname, policy_id, plan_input=pi)
    if not tp:
        return None

    cat = get_catalog()
    pol_title = cat.policy(policy_id).title if cat.policy(policy_id) else policy_id
    role = d.get("role", "unknown")
    node_map = {n.get("id"): n for n in topo.get("nodes", [])}
    tier = node_map.get(hostname, {}).get("tier", role.capitalize())

    options_out = []
    for opt in tp.options:
        auto_lvl = opt.automation_level
        has_unmet_or_unknown_prereqs = any(p.status in (UNMET, UNKNOWN_P) for p in opt.prerequisites)
        has_open_params = bool(opt.guardrails and opt.guardrails.get("open_parameters"))
        identity_unconfirmed = (exact_pid_state != "confirmed")
        live_stale_or_unreachable = is_stale_target or (d.get("is_online") == 0) or (d.get("is_reachable") == 0)

        submission_blockers = []
        for p in opt.prerequisites:
            if p.status == UNKNOWN_P:
                submission_blockers.append(f"Prérequis inconnu (validation fraîche/live requise) : {p.description}")
            elif p.status == UNMET:
                submission_blockers.append(f"Prérequis non satisfait : {p.description}")
        if has_open_params:
            submission_blockers.append(f"Paramètres ouverts non renseignés : {', '.join(opt.guardrails.get('open_parameters', []))}")
        if identity_unconfirmed:
            submission_blockers.append("Identité de l'équipement non confirmée (PID exact non établi par preuve matérielle).")
        if live_stale_or_unreachable:
            submission_blockers.append(
                "Preuve live requise obsolète (> 48h) ou équipement injoignable : validation fraîche/live requise."
            )

        is_submittable = (
            opt.ready
            and not has_unmet_or_unknown_prereqs
            and not has_open_params
            and not identity_unconfirmed
            and not live_stale_or_unreachable
            and auto_lvl != "advisory"
        )
        status = "ready" if is_submittable else ("advisory" if auto_lvl == "advisory" else "blocked")

        options_out.append({
            "treatment_id": f"{policy_id}:{hostname}:{opt.id}",
            "id": opt.id,
            "title": opt.title,
            "target_device": hostname,
            "objective": opt.objective,
            "risk": opt.risk_reduction,
            "risk_reduction": opt.risk_reduction,
            "operational_impact": opt.operational_impact,
            "automation_level": auto_lvl,
            "ready": opt.ready,
            "submittable": is_submittable,
            "readiness": status,
            "status": status,
            "blockers": submission_blockers,
            "submission_blockers": submission_blockers,
            "prerequisites": [
                {
                    "id": p.id,
                    "description": p.description,
                    "status": p.status,
                    "evidence": p.evidence,
                    "source": p.source,
                    "how_to_establish": p.how_to_establish,
                }
                for p in opt.prerequisites
            ],
            "commands": [cb.to_dict() for cb in opt.commands],
            "open_parameters": opt.guardrails.get("open_parameters", []) if opt.guardrails else [],
            "guardrails": opt.guardrails,
        })

    return {
        "site": site_name,
        "policy_id": policy_id,
        "policy_title": pol_title,
        "target_device": hostname,
        "device_id": did,
        "role": role,
        "tier": tier,
        "options": options_out,
    }


