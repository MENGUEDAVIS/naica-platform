"""
NAICA — Decision Intelligence : moteur DÉTERMINISTE de synthèse exécutive (DSI / Direction).

Ce module est PUR : il consomme un dictionnaire de « faits » (voir `facts.gather_facts`) déjà produits par les
moteurs et projections existants (renewal, lifecycle, CVE/applicabilité, incidents, WAN, conformité, lacunes de
connaissance) et n'invente aucune vérité concurrente. Aucun LLM ne décide ici de severity, decision_required,
risque, échéance ou action recommandée.

Principes :
  - UNKNOWN est un état valide : l'absence de donnée n'est JAMAIS convertie en LOW / STABLE.
  - Aucun chiffre fabriqué : budget, échéance, impact financier, utilisateurs touchés restent `null` +
    un état explicite (`UNAVAILABLE`) tant qu'aucune source ne les fournit.
  - Chaque DecisionItem porte `why` (facts / evidence / rule / impact / recommendation) et `source_refs`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

# --------------------------------------------------------------------------- constantes

EXEC_STATES = ("STABLE", "WATCH", "AT_RISK", "CRITICAL", "UNKNOWN")
RISK_LEVELS = ("LOW", "MODERATE", "HIGH", "CRITICAL", "UNKNOWN")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
DECISION_CLASSES = ("DECIDE", "MONITOR", "INFORM")
NO_ACTION = "NO EXECUTIVE ACTION REQUIRED"

_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_CLASS_RANK = {c: i for i, c in enumerate(DECISION_CLASSES)}
_STATE_RANK = {"CRITICAL": 4, "AT_RISK": 3, "WATCH": 2, "STABLE": 1, "UNKNOWN": 0}
_RISK_RANK = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "LOW": 1, "UNKNOWN": 0}

CRITICAL_ROLES = ("core", "firewall")
STRUCTURAL_ROLES = ("core", "firewall", "distribution")
URGENT_HORIZONS = ("immediate",)
NEAR_HORIZONS = ("0-6 months",)
YEAR_HORIZONS = ("6-12 months",)
PLANNED_HORIZONS = ("12-24 months",)
REPLACE_HORIZONS = URGENT_HORIZONS + NEAR_HORIZONS + YEAR_HORIZONS + PLANNED_HORIZONS
HORIZON_LABEL = {"immediate": "Immédiat", "0-6 months": "0–6 mois", "6-12 months": "6–12 mois",
                 "12-24 months": "12–24 mois", "monitor": "Surveillance"}
CRITICAL_CVSS = 9.0
WAVE_THRESHOLD = 10          # nombre d'équipements non-cœur à renouveler < 12 mois au-delà duquel un arbitrage CAPEX est requis
MAJOR_SEVERITIES = ("CRITICAL",)
SITE_WIDE_KINDS = ("site_isolation", "core_down")
NOT_ENOUGH_HISTORY = "NOT_ENOUGH_HISTORY"
MIN_TREND_SPAN_DAYS = 7


def _worse(a: str, b: str, rank: Dict[str, int]) -> str:
    return a if rank.get(a, 0) >= rank.get(b, 0) else b


def _sev(raw: Any) -> str:
    s = str(raw or "").upper()
    return s if s in _SEV_RANK else ("CRITICAL" if s == "CRITIQUE" else "HIGH" if s == "HAUTE" else "MEDIUM")


def _unavailable_money() -> Dict[str, Any]:
    return {"budget_estimate": None, "budget_state": "UNAVAILABLE", "budget_label": "Budget estimate unavailable"}


# --------------------------------------------------------------------------- synthèse parc & renouvellement

def renewal_synthesis(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Synthèse DSI du plan de renouvellement (dérivée de naica.assurance.renewal ; aucun re-scoring).

    - à confirmer : cycle de vie matériel inconnu (jamais classé « à maintenir » par défaut) ;
    - à remplacer : horizon connu ≤ 24 mois ; à maintenir : horizon `monitor` avec cycle de vie connu.
    """
    def _hw_known(i: Dict[str, Any]) -> bool:
        return "lifecycle_hardware" not in (i.get("unknown_components") or [])

    to_confirm = [i for i in items if not _hw_known(i) and i.get("horizon") not in REPLACE_HORIZONS]
    to_replace = [i for i in items if i.get("horizon") in REPLACE_HORIZONS]
    to_keep = [i for i in items if i not in to_confirm and i not in to_replace]
    urgent = [i for i in to_replace if i["horizon"] in URGENT_HORIZONS]
    lt12 = [i for i in to_replace if i["horizon"] in NEAR_HORIZONS + YEAR_HORIZONS]
    planned = [i for i in to_replace if i["horizon"] in PLANNED_HORIZONS]

    by_site: Dict[str, Dict[str, int]] = {}
    for i in items:
        s = by_site.setdefault(i.get("site") or "Inconnu", {"devices": 0, "to_replace": 0, "to_keep": 0, "to_confirm": 0, "critical": 0})
        s["devices"] += 1
        if i in to_replace:
            s["to_replace"] += 1
        elif i in to_confirm:
            s["to_confirm"] += 1
        else:
            s["to_keep"] += 1
        if i.get("horizon") in URGENT_HORIZONS + NEAR_HORIZONS and (i.get("role") or "").lower() in STRUCTURAL_ROLES:
            s["critical"] += 1
    return {
        "analyzed": len(items), "to_replace": len(to_replace), "to_keep": len(to_keep), "to_confirm": len(to_confirm),
        "urgent": len(urgent), "under_12_months": len(lt12), "planned": len(planned),
        "by_site": [{"site": k, **v} for k, v in sorted(by_site.items())],
        **_unavailable_money(),
        "detail_available_in": "/cycle-de-vie",
    }


# --------------------------------------------------------------------------- état exécutif d'un site

def site_executive_state(sf: Dict[str, Any]) -> Dict[str, Any]:
    """État exécutif d'un site — DISTINCT du trust_state technique.

    `sf` : trust_state, critical_incident, high_incident, renewal_urgent_structural, renewal_near_structural,
    renewal_any_near, confirmed_critical_cve_structural, wan_state ('ok'|'degraded'|'down'|'unknown'), compliance_fail_ratio.

    Règles (ordre de précédence, documentées et testées) :
      1. Signal défavorable CONNU ⇒ jamais masqué par un manque de connaissance :
           CRITICAL : incident critique ouvert | WAN totalement coupé | cœur/pare-feu en fin de support (immediate)
           AT_RISK  : incident élevé ouvert | cœur/pare-feu à renouveler < 6 mois | CVE critique CONFIRMÉE sur rôle structurant | lien WAN dégradé/partiel
      2. Sans signal défavorable : trust UNKNOWN/LIMITED ⇒ UNKNOWN (on ne prétend pas que le site va bien) ;
         trust PARTIAL ⇒ WATCH au mieux (jamais STABLE sur connaissance partielle) ;
      3. Signaux mineurs (renouvellement proche, conformité dégradée, WAN inconnu) ⇒ WATCH ;
      4. STABLE uniquement si trust AUTHORITATIVE et aucun signal.
    """
    trust = str(sf.get("trust_state") or "UNKNOWN").upper()
    reasons: List[str] = []
    state = "UNKNOWN"

    if sf.get("critical_incident"):
        state = "CRITICAL"; reasons.append("incident critique ouvert")
    if sf.get("wan_state") == "down":
        state = _worse(state, "CRITICAL", _STATE_RANK); reasons.append("tous les liens WAN observés sont coupés")
    if sf.get("renewal_urgent_structural"):
        state = _worse(state, "CRITICAL", _STATE_RANK); reasons.append("équipement structurant en fin de support")
    if state != "CRITICAL":
        if sf.get("high_incident"):
            state = _worse(state, "AT_RISK", _STATE_RANK); reasons.append("incident de priorité élevée ouvert")
        if sf.get("renewal_near_structural"):
            state = _worse(state, "AT_RISK", _STATE_RANK); reasons.append("équipement structurant à renouveler sous 6 mois")
        if sf.get("confirmed_critical_cve_structural"):
            state = _worse(state, "AT_RISK", _STATE_RANK); reasons.append("vulnérabilité critique confirmée sur un équipement structurant")
        if sf.get("wan_state") == "degraded":
            state = _worse(state, "AT_RISK", _STATE_RANK); reasons.append("redondance WAN réduite")
    adverse = state in ("CRITICAL", "AT_RISK")

    if not adverse:
        minor = bool(sf.get("renewal_any_near")) or (sf.get("compliance_fail_ratio") or 0) >= 0.3 or sf.get("wan_state") == "unknown"
        if trust in ("UNKNOWN", "LIMITED"):
            state = "UNKNOWN"; reasons.append(f"connaissance insuffisante (trust_state={trust})")
        elif trust == "PARTIAL":
            state = "WATCH"; reasons.append("connaissance partielle du site")
        elif minor:
            state = "WATCH"
        else:
            state = "STABLE"
        if minor and state in ("WATCH", "UNKNOWN") and trust in ("AUTHORITATIVE", "PARTIAL"):
            if sf.get("renewal_any_near"):
                reasons.append("renouvellements à anticiper")
            if (sf.get("compliance_fail_ratio") or 0) >= 0.3:
                reasons.append("conformité dégradée")
    return {"state": state, "reasons": reasons}


# --------------------------------------------------------------------------- candidats de décision

def _item(**kw: Any) -> Dict[str, Any]:
    base = {
        "id": None, "category": None, "title": None, "executive_summary": None,
        "decision_class": "INFORM", "decision_required": False, "executive_action": NO_ACTION,
        "severity": "INFO", "business_impact": None, "business_impact_state": "UNAVAILABLE",
        "operational_impact": None, "recommendation": None, "expected_decision": None,
        "deadline": None, "deadline_state": "UNAVAILABLE", "horizon": None,
        "domain": None, "site": None, "affected_assets_count": 0,
        "confidence": "medium", "evidence_state": "confirmed", "freshness": "unknown",
        "source_refs": [], "related_incidents": [], "related_findings": [], "related_renewal_plan": None,
        "owner": None, "status": "open", "created_at": None, "updated_at": None,
        "technical_action": None, "why": {"facts": [], "evidence": [], "rule": None, "impact": None, "recommendation": None},
        **_unavailable_money(),
    }
    base.update(kw)
    if base["decision_required"]:
        base["decision_class"] = "DECIDE"
        base["executive_action"] = base.get("expected_decision") or "Décision requise"
    return base


def _renewal_candidates(items: List[Dict[str, Any]], now: str, wave_threshold: int = WAVE_THRESHOLD) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    by_site: Dict[str, List[Dict[str, Any]]] = {}
    for i in items:
        by_site.setdefault(i.get("site") or "Inconnu", []).append(i)

    # R1 — cœur / pare-feu sur plateforme en fin de support ou proche ⇒ décision budgétaire
    for site, its in sorted(by_site.items()):
        core = [i for i in its if (i.get("role") or "").lower() in CRITICAL_ROLES and i.get("horizon") in URGENT_HORIZONS + NEAR_HORIZONS]
        if not core:
            continue
        immediate = any(i["horizon"] in URGENT_HORIZONS for i in core)
        hosts = [i["hostname"] for i in core]
        roles = sorted({(i.get("role") or "").lower() for i in core})
        out.append(_item(
            id=f"renewal-core:{site}", category="renewal", domain="technology_debt", site=site,
            title=f"Renouvellement de l'infrastructure structurante — {site}",
            executive_summary=f"{len(core)} équipement(s) structurant(s) ({', '.join(roles)}) en fin de support ou proches de l'être.",
            decision_required=True, severity="CRITICAL" if immediate else "HIGH",
            operational_impact="Risque d'interruption structurante du site si un équipement défaille sans support constructeur.",
            recommendation="Planifier le remplacement des équipements structurants listés ; modèle cible à arbitrer avec l'équipe réseau.",
            expected_decision="Validation budgétaire", horizon="immediate" if immediate else "0-6 months",
            affected_assets_count=len(core), related_renewal_plan=f"/api/v1/renewal-plan?site={site}",
            source_refs=[{"kind": "renewal_item", "ref": h} for h in hosts[:20]],
            evidence_state="confirmed" if all("lifecycle_hardware" not in (i.get("unknown_components") or []) for i in core) else "inferred",
            confidence="high" if immediate else "medium", created_at=now, updated_at=now,
            why={"facts": [f"{i['hostname']} — rôle {i.get('role')}, horizon {i['horizon']}, score {i.get('score')}" for i in core[:10]],
                 "evidence": [r for i in core[:3] for r in (i.get("rationale") or [])[:2]],
                 "rule": "Infrastructure structurante (cœur/pare-feu) en fin de support ou < 6 mois ⇒ risque de renouvellement critique ⇒ décision budgétaire.",
                 "impact": "Interruption potentielle d'un site ; impact financier non chiffré (aucune source budgétaire).",
                 "recommendation": "Valider l'enveloppe et le calendrier de remplacement."},
        ))

    # R2 — vague de renouvellement des équipements non structurants < 12 mois ⇒ arbitrage CAPEX au-delà du seuil
    wave = [i for i in items if (i.get("role") or "").lower() not in CRITICAL_ROLES and i.get("horizon") in URGENT_HORIZONS + NEAR_HORIZONS + YEAR_HORIZONS]
    if wave:
        need = len(wave) >= wave_threshold
        sites = sorted({i.get("site") or "Inconnu" for i in wave})
        out.append(_item(
            id="renewal-wave:fleet", category="renewal", domain="technology_debt", site=None,
            title=f"{len(wave)} équipements d'accès/distribution à renouveler sous 12 mois",
            executive_summary="Vague de renouvellement à planifier." if need else "Renouvellements à suivre ; sous le seuil d'arbitrage.",
            decision_required=need, severity="HIGH" if need else "MEDIUM",
            operational_impact="Perte progressive de support constructeur sur le parc d'accès.",
            recommendation="Arbitrer la répartition en vagues (par site, par risque)." if need else "Intégrer au plan annuel.",
            expected_decision="Arbitrage CAPEX" if need else None, horizon="6-12 months",
            affected_assets_count=len(wave), related_renewal_plan="/api/v1/renewal-plan",
            source_refs=[{"kind": "renewal_item", "ref": i["hostname"]} for i in wave[:20]],
            decision_class="DECIDE" if need else "MONITOR", created_at=now, updated_at=now,
            technical_action=None if need else "Suivi par l'équipe réseau",
            why={"facts": [f"{len(wave)} équipements sur {len(sites)} site(s) avec horizon < 12 mois"],
                 "evidence": [f"{s}: {sum(1 for i in wave if (i.get('site') or 'Inconnu') == s)}" for s in sites[:10]],
                 "rule": f"≥ {wave_threshold} équipements non structurants à renouveler < 12 mois ⇒ arbitrage CAPEX ; sinon surveillance.",
                 "impact": "Impact financier non chiffré (aucune source budgétaire).", "recommendation": "Définir les vagues de renouvellement."},
        ))
    return out


def _security_candidates(cves: List[Dict[str, Any]], incidents: List[Dict[str, Any]], now: str) -> List[Dict[str, Any]]:
    """R3 — CVE critique d'applicabilité CONFIRMÉE sur rôle structurant ⇒ décision sécurité.
    Une CVE critique sans applicabilité confirmée (possible/unknown/legacy) n'est JAMAIS une urgence exécutive."""
    out: List[Dict[str, Any]] = []
    live = [c for c in cves if not c.get("resolved")]
    conf = [c for c in live if c.get("applicability") == "confirmed" and (c.get("cvss") or 0) >= CRITICAL_CVSS]
    struct = [c for c in conf if (c.get("role") or "").lower() in STRUCTURAL_ROLES]
    if struct:
        hosts = sorted({c["hostname"] for c in struct})
        sites = sorted({c.get("site") or "Inconnu" for c in struct})
        rel_inc = [i["id"] for i in incidents if i.get("primary_device") in hosts]
        out.append(_item(
            id="security-critical-confirmed", category="cyber", domain="cyber", site=sites[0] if len(sites) == 1 else None,
            title=f"{len({c['cve_id'] for c in struct})} vulnérabilité(s) critique(s) confirmée(s) sur équipement structurant",
            executive_summary=f"{len(hosts)} équipement(s) structurant(s) concerné(s) sur {len(sites)} site(s).",
            decision_required=True, severity="CRITICAL", operational_impact="Exposition confirmée d'un équipement structurant.",
            recommendation="Autoriser la correction (mise à jour ou contournement) y compris avec interruption de service planifiée.",
            expected_decision="Validation d'une intervention / fenêtre de maintenance", horizon="immediate",
            affected_assets_count=len(hosts), related_incidents=rel_inc,
            related_findings=[{"cve_id": c["cve_id"], "hostname": c["hostname"], "cvss": c.get("cvss")} for c in struct[:20]],
            source_refs=[{"kind": "cve_finding", "ref": f"{c['cve_id']}@{c['hostname']}"} for c in struct[:20]],
            confidence="high", created_at=now, updated_at=now,
            why={"facts": [f"{c['cve_id']} (CVSS {c.get('cvss')}) confirmée sur {c['hostname']} ({c.get('role')})" for c in struct[:10]],
                 "evidence": ["applicabilité = confirmed (moteur d'applicabilité PSIRT)"],
                 "rule": f"CVE CVSS ≥ {CRITICAL_CVSS} d'applicabilité confirmée + rôle structurant ⇒ décision de sécurité.",
                 "impact": "Compromission ou indisponibilité d'un équipement structurant.", "recommendation": "Valider le traitement."},
        ))
    non_struct = [c for c in conf if c not in struct]
    if non_struct:
        hosts = sorted({c["hostname"] for c in non_struct})
        out.append(_item(
            id="security-critical-access", category="cyber", domain="cyber",
            title=f"{len(hosts)} équipement(s) d'accès avec vulnérabilité critique confirmée",
            executive_summary="Traitement planifiable par l'équipe réseau.", decision_class="MONITOR", severity="HIGH",
            recommendation="Traiter dans le cycle de correctifs.", affected_assets_count=len(hosts),
            technical_action="Planifier le correctif", related_findings=[{"cve_id": c["cve_id"], "hostname": c["hostname"]} for c in non_struct[:20]],
            source_refs=[{"kind": "cve_finding", "ref": f"{c['cve_id']}@{c['hostname']}"} for c in non_struct[:20]],
            why={"facts": [f"{len(non_struct)} constats confirmés sur rôles non structurants"], "evidence": [],
                 "rule": "CVE critique confirmée hors rôle structurant ⇒ surveillance, pas de décision de direction.", "impact": None, "recommendation": None},
            created_at=now, updated_at=now,
        ))
    return out


def _incident_candidates(incidents: List[Dict[str, Any]], now: str) -> List[Dict[str, Any]]:
    """R5 — incidents actifs majeurs uniquement (critique ou site-wide). Les incidents résolus sont exclus."""
    out = []
    for inc in major_incidents(incidents):
        crit = inc["severity"] == "CRITICAL"
        out.append(_item(
            id=f"incident:{inc['id']}", category="incident", domain="availability", site=inc.get("site"),
            title=f"{inc.get('site')} — {inc.get('title')}", executive_summary=inc["impact"],
            decision_required=crit, severity=inc["severity"], operational_impact=inc["impact"],
            expected_decision="Escalade / arbitrage de priorité" if crit else None,
            recommendation="Suivre la résolution avec l'exploitation réseau." if not crit else "Escalader auprès de l'exploitation et du prestataire.",
            decision_class="DECIDE" if crit else "MONITOR", technical_action=None if crit else "Prise en charge par l'exploitation réseau",
            owner=inc.get("owner") or "Network Operations", related_incidents=[inc["id"]],
            source_refs=[{"kind": "incident_projection", "ref": inc["id"]}], created_at=inc.get("created_at") or now, updated_at=now,
            why={"facts": [f"incident {inc['id']} ouvert — type {inc.get('kind')}, sévérité {inc['severity']}"], "evidence": [f"{inc.get('alert_count', 0)} alerte(s) corrélée(s)"],
                 "rule": "Incident ouvert critique ou à portée site ⇒ remonté ; critique ⇒ candidat à l'escalade.", "impact": inc["impact"], "recommendation": None},
        ))
    return out


def _knowledge_candidates(site_facts: Dict[str, Dict[str, Any]], gaps: List[Dict[str, Any]], now: str) -> List[Dict[str, Any]]:
    """R4 — lacune de connaissance. Décision DSI : aucune par défaut (action technique). Escalade seulement si
    infrastructure critique concernée ET incident actif sur le site."""
    out = []
    by_site: Dict[str, List[Dict[str, Any]]] = {}
    for g in gaps:
        if g.get("site"):
            by_site.setdefault(g["site"], []).append(g)
    for site, gs in sorted(by_site.items()):
        sf = site_facts.get(site, {})
        trust = str(sf.get("trust_state") or "UNKNOWN").upper()
        if trust == "AUTHORITATIVE":
            continue
        escalate = bool(sf.get("has_structural_devices")) and bool(sf.get("open_incidents")) and trust in ("LIMITED", "UNKNOWN")
        out.append(_item(
            id=f"knowledge:{site}", category="knowledge", domain="knowledge_quality", site=site,
            title=f"Inventaire / connaissance incomplète — {site}",
            executive_summary=(gs[0].get("message") or "Connaissance du site incomplète.") + (f" (+{len(gs) - 1} autre(s))" if len(gs) > 1 else ""),
            decision_required=escalate, severity="HIGH" if escalate else "MEDIUM",
            expected_decision="Arbitrer une mission de vérification terrain" if escalate else None,
            decision_class="DECIDE" if escalate else "MONITOR",
            technical_action=None if escalate else "Vérification terrain / session de découverte lecture seule",
            recommendation="Compléter l'inventaire avant toute décision de renouvellement.", affected_assets_count=0,
            evidence_state="unknown", confidence="low", source_refs=[{"kind": "knowledge_gap", "ref": g.get("code") or "gap"} for g in gs[:10]],
            created_at=now, updated_at=now,
            why={"facts": [f"trust_state={trust}", f"{len(gs)} lacune(s) ouverte(s)"], "evidence": [g.get("message") for g in gs[:3] if g.get("message")],
                 "rule": "Lacune de connaissance ⇒ action technique ; décision DSI seulement si infrastructure structurante + incident actif + confiance limitée.",
                 "impact": "Priorités de renouvellement potentiellement sous-estimées.", "recommendation": "Compléter la collecte."},
        ))
    return out


def _wan_candidates(wan: Dict[str, List[Dict[str, Any]]], now: str) -> List[Dict[str, Any]]:
    out = []
    for site, links in sorted(wan.items()):
        st = wan_site_state(links)
        if st == "down":
            out.append(_item(
                id=f"wan-isolated:{site}", category="wan", domain="wan_resilience", site=site,
                title=f"{site} — tous les liens WAN observés sont coupés", executive_summary="Site potentiellement isolé.",
                decision_required=True, severity="CRITICAL", expected_decision="Escalade opérateur", horizon="immediate",
                operational_impact="Perte de connectivité inter-sites.", recommendation="Escalader auprès des opérateurs.",
                source_refs=[{"kind": "wan_probe", "ref": f"{site}/{l.get('operator')}"} for l in links], created_at=now, updated_at=now,
                why={"facts": [f"{l.get('operator')}: {l.get('status')}" for l in links], "evidence": ["dernière mesure par lien (wan_probes)"],
                     "rule": "Tous les liens WAN d'un site observés coupés ⇒ escalade.", "impact": "Isolement du site.", "recommendation": None}))
        elif st == "degraded":
            out.append(_item(
                id=f"wan-degraded:{site}", category="wan", domain="wan_resilience", site=site,
                title=f"{site} — redondance WAN réduite", executive_summary="Service toujours opérationnel, redondance réduite.",
                decision_class="MONITOR", severity="MEDIUM", owner="Network Operations", technical_action="Suivi opérateur",
                recommendation="Aucune action de direction.", source_refs=[{"kind": "wan_probe", "ref": f"{site}/{l.get('operator')}"} for l in links],
                created_at=now, updated_at=now,
                why={"facts": [f"{l.get('operator')}: {l.get('status')}" for l in links], "evidence": [],
                     "rule": "Au moins un lien dégradé/coupé mais pas tous ⇒ surveillance.", "impact": "Redondance réduite.", "recommendation": None}))
    return out


def sort_decisions(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """DECIDE d'abord, puis MONITOR, puis INFORM ; puis sévérité ; échéance connue avant inconnue ; impact (équipements)."""
    return sorted(items, key=lambda d: (_CLASS_RANK.get(d["decision_class"], 9), _SEV_RANK.get(d["severity"], 9),
                                        d["deadline"] is None, d["deadline"] or "", -(d.get("affected_assets_count") or 0), d["id"]))


# --------------------------------------------------------------------------- incidents, WAN, cyber

def wan_site_state(links: List[Dict[str, Any]]) -> str:
    """'ok' | 'degraded' | 'down' | 'unknown' — 'down' = TOUS les liens observés coupés ; aucune donnée ⇒ 'unknown'."""
    if not links:
        return "unknown"
    sts = [str(l.get("status") or "").lower() for l in links]
    if all(s == "down" for s in sts):
        return "down"
    if any(s in ("down", "degraded") for s in sts):
        return "degraded"
    if all(s == "ok" for s in sts):
        return "ok"
    return "unknown"


def major_incidents(incidents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for i in incidents:
        if str(i.get("status") or "").upper() != "OPEN":
            continue            # résolu / fermé ⇒ retiré
        sev = _sev(i.get("severity"))
        site_wide = i.get("kind") in SITE_WIDE_KINDS
        if sev in MAJOR_SEVERITIES or site_wide:
            impact = ("Isolement ou perte du cœur du site" if site_wide else "Dégradation majeure de service")
            out.append({**i, "severity": sev, "site_wide": site_wide, "impact": impact})
    return sorted(out, key=lambda x: (_SEV_RANK.get(x["severity"], 9), x["id"]))


def cyber_exposure(cves: List[Dict[str, Any]], incidents: List[Dict[str, Any]], decisions: List[Dict[str, Any]]) -> Dict[str, Any]:
    live = [c for c in cves if not c.get("resolved")]
    if not live:
        return {"state": "UNKNOWN", "reason": "Aucun constat de vulnérabilité exploitable (pipeline d'applicabilité non exécuté ou vide).",
                "known": 0, "potentially_applicable": 0, "confirmed_applicable": 0, "actionable": 0, "decision_requiring": 0,
                "critical_applicable": 0, "devices_concerned": 0, "critical_assets": 0, "associated_incidents": 0}
    conf = [c for c in live if c.get("applicability") == "confirmed"]
    poss = [c for c in live if c.get("applicability") == "possible"]
    crit = [c for c in conf if (c.get("cvss") or 0) >= CRITICAL_CVSS]
    hosts = sorted({c["hostname"] for c in crit})
    crit_assets = sorted({c["hostname"] for c in crit if (c.get("role") or "").lower() in STRUCTURAL_ROLES})
    dec = [d for d in decisions if d["category"] == "cyber" and d["decision_required"]]
    rel = [i for i in incidents if str(i.get("status")).upper() == "OPEN" and i.get("primary_device") in hosts]
    state = "CRITICAL" if crit_assets else "HIGH" if crit else "MODERATE" if (conf or poss) else "LOW"
    unknown_app = sum(1 for c in live if c.get("applicability") not in ("confirmed", "possible", "not_applicable"))
    return {"state": state, "known": len(live), "potentially_applicable": len(poss), "confirmed_applicable": len(conf),
            "actionable": len(conf), "decision_requiring": len(dec), "critical_applicable": len(crit),
            "devices_concerned": len(hosts), "critical_assets": len(crit_assets), "associated_incidents": len(rel),
            "unknown_applicability": unknown_app, "decision_required": bool(dec),
            "decision_reason": dec[0]["executive_summary"] if dec else None,
            "treatment_status": None, "treatment_status_state": "NOT_TRACKED"}


# --------------------------------------------------------------------------- risques stratégiques

def _risk(state: str, explanation: str, driver: Optional[str], action_required: bool, trend: Any = None) -> Dict[str, Any]:
    return {"state": state, "trend": trend or {"direction": None, "state": NOT_ENOUGH_HISTORY},
            "explanation": explanation, "main_driver": driver, "action_required": action_required}


def strategic_risks(facts: Dict[str, Any], renewal: Dict[str, Any], cyber: Dict[str, Any], majors: List[Dict[str, Any]],
                    decisions: List[Dict[str, Any]], compliance_trend: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    dec_by_dom: Dict[str, int] = {}
    for d in decisions:
        if d["decision_required"] and d.get("domain"):
            dec_by_dom[d["domain"]] = dec_by_dom.get(d["domain"], 0) + 1

    # Disponibilité
    wan = facts.get("wan") or {}
    n_inc = len(majors)
    if not facts.get("incidents_known", True) and not wan:
        av = _risk("UNKNOWN", "Ni incidents ni mesures WAN exploitables.", None, False)
    else:
        crit_inc = any(m["severity"] == "CRITICAL" for m in majors)
        av_state = "CRITICAL" if crit_inc else "HIGH" if n_inc else "LOW"
        av = _risk(av_state, f"{n_inc} incident(s) majeur(s) actif(s).", majors[0]["title"] if majors else None, dec_by_dom.get("availability", 0) > 0)

    # Technologie
    if renewal["analyzed"] == 0 or renewal["to_confirm"] == renewal["analyzed"]:
        td = _risk("UNKNOWN", "Cycle de vie du parc inconnu ou plan de renouvellement non calculé.", None, False)
    else:
        cr = sum(s["critical"] for s in renewal["by_site"])
        ratio = renewal["to_replace"] / max(1, renewal["analyzed"])
        st = "CRITICAL" if renewal["urgent"] and cr else "HIGH" if renewal["urgent"] or ratio >= 0.3 else "MODERATE" if renewal["to_replace"] else "LOW"
        if renewal["to_confirm"] and st == "LOW":
            st = "MODERATE"      # une part inconnue interdit de conclure LOW
        td = _risk(st, f"{renewal['to_replace']} équipement(s) à remplacer, {renewal['to_confirm']} à confirmer.",
                   f"{renewal['urgent']} urgent(s)" if renewal["urgent"] else None, dec_by_dom.get("technology_debt", 0) > 0)

    # Cyber
    cy = _risk(cyber["state"], (f"{cyber['confirmed_applicable']} vulnérabilité(s) confirmée(s), {cyber['potentially_applicable']} possible(s)."
                                 if cyber["state"] != "UNKNOWN" else cyber["reason"]),
               f"{cyber['critical_applicable']} critique(s) applicable(s)" if cyber.get("critical_applicable") else None,
               dec_by_dom.get("cyber", 0) > 0)

    # Conformité
    comp = facts.get("compliance") or {}
    p = sum(v.get("pass", 0) for v in comp.values()); f = sum(v.get("fail", 0) for v in comp.values())
    if p + f == 0:
        co = _risk("UNKNOWN", "Aucune évaluation de conformité exploitable.", None, False)
    else:
        pct = p / (p + f)
        co = _risk("LOW" if pct >= 0.9 else "MODERATE" if pct >= 0.75 else "HIGH" if pct >= 0.5 else "CRITICAL",
                   f"{round(pct * 100)} % des contrôles évalués sont conformes.", f"{f} contrôle(s) en échec", False, compliance_trend)

    # WAN
    if not wan:
        wr = _risk("UNKNOWN", "Aucune mesure WAN disponible.", None, False)
    else:
        sts = {s: wan_site_state(l) for s, l in wan.items()}
        down = [s for s, v in sts.items() if v == "down"]; deg = [s for s, v in sts.items() if v == "degraded"]
        st = "CRITICAL" if down else "HIGH" if len(deg) >= 2 else "MODERATE" if deg else ("UNKNOWN" if all(v == "unknown" for v in sts.values()) else "LOW")
        wr = _risk(st, f"{len(down)} site(s) isolé(s), {len(deg)} en redondance réduite.", ", ".join((down + deg)[:3]) or None, bool(down))

    # Qualité de connaissance
    sites = facts.get("sites") or {}
    if not sites:
        kq = _risk("UNKNOWN", "Aucun site connu.", None, False)
    else:
        weak = [s for s, v in sites.items() if str(v.get("trust_state") or "UNKNOWN").upper() in ("LIMITED", "UNKNOWN")]
        part = [s for s, v in sites.items() if str(v.get("trust_state") or "").upper() == "PARTIAL"]
        st = "HIGH" if len(weak) * 2 >= len(sites) else "MODERATE" if (weak or part) else "LOW"
        kq = _risk(st, f"{len(weak)} site(s) à connaissance limitée, {len(part)} partielle(s) sur {len(sites)}.",
                   ", ".join(weak[:3]) or None, dec_by_dom.get("knowledge_quality", 0) > 0)

    return {"availability": av, "cyber": cy, "technology_debt": td, "compliance": co, "wan_resilience": wr, "knowledge_quality": kq}


# --------------------------------------------------------------------------- priorités 30 / 90 / 365

def priorities(decisions: List[Dict[str, Any]], renewal: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {"30d": [], "90d": [], "365d": []}
    for d in decisions:
        if d["decision_class"] == "INFORM":
            continue
        h = d.get("horizon")
        if d["category"] in ("knowledge", "incident", "wan") or h == "immediate":
            bucket = "30d"
        elif h == "0-6 months":
            bucket = "90d"
        elif h in ("6-12 months", "12-24 months"):
            bucket = "365d"
        elif d["category"] == "cyber":
            bucket = "90d"
        else:
            bucket = "90d"
        out[bucket].append({"id": d["id"], "label": d["title"], "decision_class": d["decision_class"], "site": d.get("site"),
                            "action": d.get("expected_decision") or d.get("technical_action") or NO_ACTION})
    if renewal["planned"]:
        out["365d"].append({"id": "renewal-planned", "label": f"Préparer le budget : {renewal['planned']} équipement(s) à 12–24 mois",
                            "decision_class": "MONITOR", "site": None, "action": "Anticiper la vague suivante"})
    return out


# --------------------------------------------------------------------------- tendances

def compliance_trend(history: List[Dict[str, Any]]) -> Dict[str, Any]:
    """history : [{day:'YYYY-MM-DD', avg:float}] croissant. Pas de fausse tendance : span < 7 j ⇒ NOT_ENOUGH_HISTORY."""
    pts = [h for h in history if h.get("avg") is not None and h.get("day")]
    if len(pts) < 2:
        return {"direction": None, "state": NOT_ENOUGH_HISTORY}
    try:
        span = (datetime.fromisoformat(pts[-1]["day"]) - datetime.fromisoformat(pts[0]["day"])).days
    except ValueError:
        return {"direction": None, "state": NOT_ENOUGH_HISTORY}
    if span < MIN_TREND_SPAN_DAYS:
        return {"direction": None, "state": NOT_ENOUGH_HISTORY}
    delta = pts[-1]["avg"] - pts[0]["avg"]
    direction = "improving" if delta >= 2 else "worsening" if delta <= -2 else "stable"
    return {"direction": direction, "state": "OK", "delta": round(delta, 1), "span_days": span}


def trends(history: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    none = {"direction": None, "state": NOT_ENOUGH_HISTORY}
    return {"compliance": compliance_trend(history), "infrastructure_assurance": dict(none), "technology_debt": dict(none),
            "critical_exposure": dict(none), "wan_incidents": dict(none), "knowledge_coverage": dict(none)}


# --------------------------------------------------------------------------- actions

def action_plans(tickets: List[Dict[str, Any]], decisions: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Plans d'action dérivés des seules sources existantes : tickets opérationnels (cycle de vie local) et décisions en attente.
    `blocked` et owner/progress/deadline ne sont pas suivis par NAICA aujourd'hui : explicitement NOT_TRACKED."""
    def _t(t: Dict[str, Any]) -> Dict[str, Any]:
        return {"id": t.get("id"), "title": t.get("title"), "site": t.get("site"), "status": t.get("status"), "owner": t.get("created_by"),
                "progress": None, "deadline": None, "blocker": None, "decision_needed": False, "link": t.get("incident_id")}
    inprog = [t for t in tickets if t.get("status") in ("OPEN", "RECOVERY_OBSERVED")]
    done = [t for t in tickets if t.get("status") in ("RESOLVED_LOCALLY", "CLOSED")]
    waiting = [d for d in decisions if d["decision_required"]]
    return {"in_progress": {"count": len(inprog), "items": [_t(t) for t in inprog[:10]]},
            "blocked": {"count": None, "state": "NOT_TRACKED"},
            "waiting_for_decision": {"count": len(waiting), "items": [{"id": d["id"], "title": d["title"], "site": d.get("site")} for d in waiting[:10]]},
            "completed": {"count": len(done), "items": [_t(t) for t in done[:5]]},
            "fields_not_tracked": ["owner", "progress", "deadline", "blocker"]}


# --------------------------------------------------------------------------- assemblage

def build_overview(facts: Dict[str, Any]) -> Dict[str, Any]:
    from naica.executive.governance import ExecutivePolicy, rule_contract
    policy = ExecutivePolicy.from_mapping(facts.get("governance_policy"))
    now = facts.get("generated_at") or datetime.now().isoformat(timespec="seconds")
    sites_in: Dict[str, Dict[str, Any]] = facts.get("sites") or {}
    items = facts.get("renewal_items") or []
    incidents = facts.get("incidents") or []
    cves = facts.get("cves") or []
    gaps = facts.get("gaps") or []
    wan = facts.get("wan") or {}

    renewal = renewal_synthesis(items)
    majors = major_incidents(incidents)

    decisions = (_renewal_candidates(items, now, policy.renewal_wave_threshold) + _security_candidates(cves, incidents, now) + _incident_candidates(incidents, now)
                 + _knowledge_candidates(sites_in, gaps, now) + _wan_candidates(wan, now))
    for d in decisions:
        d["freshness"] = facts.get("freshness") or "unknown"
        d["governance_rule"] = rule_contract(d, policy)
    decisions = sort_decisions(decisions)

    cyber = cyber_exposure(cves, incidents, decisions)
    comp_tr = compliance_trend(facts.get("compliance_history") or [])
    risks = strategic_risks(facts, renewal, cyber, majors, decisions, comp_tr)

    # sites
    site_rows = []
    for name in sorted(sites_in):
        s = sites_in[name]
        its = [i for i in items if (i.get("site") or "") == name]
        struct = [i for i in its if (i.get("role") or "").lower() in STRUCTURAL_ROLES]
        crit_inc = any(m["site"] == name and m["severity"] == "CRITICAL" for m in majors)
        high_inc = any(str(i.get("status")).upper() == "OPEN" and i.get("site") == name and _sev(i.get("severity")) == "HIGH" for i in incidents)
        site_cves = [c for c in cves if c.get("site") == name and not c.get("resolved")]
        comp = (facts.get("compliance") or {}).get(name) or {}
        cp, cf = comp.get("pass", 0), comp.get("fail", 0)
        wstate = wan_site_state(wan.get(name, []))
        sf = {"trust_state": s.get("trust_state"),
              "critical_incident": crit_inc, "high_incident": high_inc,
              "renewal_urgent_structural": any(i["horizon"] in URGENT_HORIZONS for i in struct),
              "renewal_near_structural": any(i["horizon"] in NEAR_HORIZONS for i in struct),
              "renewal_any_near": any(i["horizon"] in URGENT_HORIZONS + NEAR_HORIZONS + YEAR_HORIZONS for i in its),
              "confirmed_critical_cve_structural": any(c.get("applicability") == "confirmed" and (c.get("cvss") or 0) >= CRITICAL_CVSS
                                                       and (c.get("role") or "").lower() in STRUCTURAL_ROLES for c in site_cves),
              "wan_state": wstate, "compliance_fail_ratio": (cf / (cp + cf)) if (cp + cf) else None}
        es = site_executive_state(sf)
        site_decisions = [d for d in decisions if d.get("site") == name]
        main = next((d for d in site_decisions if d["decision_class"] != "INFORM"), None)
        site_rows.append({
            "site": name, "executive_state": es["state"], "state_reasons": es["reasons"], "trust_state": s.get("trust_state") or "UNKNOWN",
            "devices_total": s.get("devices_total", 0),
            "devices_online": s.get("devices_online", 0),
            "avg_latency_ms": s.get("avg_latency_ms"),
            "security_score": s.get("security_score"),
            "main_risk": ({"domain": main["domain"], "label": main["title"]} if main else None),
            "open_major_incident": any(m["site"] == name for m in majors),
            "renewal_exposure": {"critical": renewal_site(renewal, name).get("critical", 0), "to_replace": renewal_site(renewal, name).get("to_replace", 0)},
            "wan_state": wstate.upper() if wstate != "unknown" else "UNKNOWN",
            "executive_action": next((d["expected_decision"] for d in site_decisions if d["decision_required"]), NO_ACTION),
            "technical_action_required": any(d.get("technical_action") for d in site_decisions) or es["state"] == "UNKNOWN",
            "decisions": [d["id"] for d in site_decisions if d["decision_class"] != "INFORM"],
        })

    # état global : le pire état connu ; des sites inconnus interdisent « STABLE »
    states = [r["executive_state"] for r in site_rows]
    if not states:
        overall = "UNKNOWN"
    else:
        known = [s for s in states if s != "UNKNOWN"]
        overall = "UNKNOWN" if not known else max(known, key=lambda s: _STATE_RANK[s])
        if overall == "STABLE" and len(known) < len(states):
            overall = "WATCH"
    stable = sum(1 for s in states if s == "STABLE")

    comp = facts.get("compliance") or {}
    cp = sum(v.get("pass", 0) for v in comp.values()); cf = sum(v.get("fail", 0) for v in comp.values())
    comp_avg = facts.get("compliance_avg_score")
    comp_val = round(float(comp_avg), 1) if comp_avg is not None else (round(100 * cp / (cp + cf)) if (cp + cf) else None)
    comp_state = "OK" if comp_val is not None else "UNKNOWN"
    links = [l for ls in wan.values() for l in ls]
    kpis = {
        "infrastructure": {"value": overall, "link": "/direction#sites"},
        "sites_nominal": {"value": stable, "total": len(states), "link": "/direction#sites"},
        "major_incidents": {"value": len(majors), "link": "/direction#incidents"},
        "decisions_required": {"value": sum(1 for d in decisions if d["decision_required"]), "link": "/direction#decisions"},
        "cyber_exposure": {"value": cyber["state"], "link": "/direction#cyber"},
        "technology_debt": {"value": risks["technology_debt"]["state"], "link": "/direction#renewal"},
        # NB : « liens actifs » (dernier état observé), PAS une disponibilité calculée sur l'historique.
        "wan_links_up": {"value": round(100 * sum(1 for l in links if str(l.get("status")).lower() == "ok") / len(links), 1) if links else None,
                         "state": "OK" if links else "UNKNOWN", "label": "Liens WAN actifs (dernier état)", "link": "/direction#risks"},
        "compliance": {"value": comp_val, "state": comp_state, "link": "/direction#risks"},
    }

    major_view = [{"id": m["id"], "site": m.get("site"), "title": m.get("title"), "impact": m["impact"], "severity": m["severity"],
                   "service": "Surveillance requise", "decision": (NO_ACTION if m["severity"] != "CRITICAL" else "Escalade à arbitrer"),
                   "technical_owner": m.get("owner") or "Network Operations", "created_at": m.get("created_at")} for m in majors]

    return {
        "state": overall, "generated_at": now, "freshness": facts.get("freshness") or "unknown",
        "kpis": kpis, "decisions": decisions, "risks": risks, "priorities": priorities(decisions, renewal),
        "renewal": renewal, "sites": site_rows, "major_incidents": major_view, "cyber_exposure": cyber,
        "actions": action_plans(facts.get("tickets") or [], decisions), "trends": trends(facts.get("compliance_history") or []),
        "data_gaps": facts.get("data_gaps") or [],
        "review_export": {"format_ready": False, "sections": ["executive_summary", "key_decisions", "major_risks", "renewal",
                                                              "cyber_exposure", "major_incidents", "actions", "next_90_days"],
                          "note": "Structure prête pour un futur export « DSI Review » (PDF non implémenté)."},
        "watch": _watch_projection(facts),
        # Contract key kept for API consumers; its content now states the real source status (it used to say NOT_IMPLEMENTED).
        "watch_sources": {"state": _watch_projection(facts)["state"], "live_validated": ["fortinet_rss", "fortinet_csaf", "cisa_kev", "first_epss"],
                          "configured_not_validated": ["cisco_psirt", "cisco_eox"], "not_implemented": ["nvd"], "detail": "watch"},
    }


def _watch_projection(facts: Dict[str, Any]) -> Dict[str, Any]:
    from naica.executive.watch_signals import project
    return project(facts.get("watch"))


def renewal_site(renewal: Dict[str, Any], site: str) -> Dict[str, Any]:
    return next((s for s in renewal["by_site"] if s["site"] == site), {})
