"""
Publics des rapports NAICA : filtrage par audience + synthèse IA optionnelle et bornée.

Le moteur n'est pas dupliqué : `project()` ne fait que SÉLECTIONNER, ORDONNER et ÉLAGUER les sections du
rapport structuré (`structured.build_structured_report`) selon le public. Les valeurs ne sont jamais
recalculées ici, et l'IA n'écrit jamais dans les sections chiffrées.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional

from naica.ai_meta import AI_DISCLAIMER, ai_metadata

OPERATOR = "OPERATOR"
IT_MANAGER = "IT_MANAGER"
MANAGEMENT = "MANAGEMENT"
AUDITOR = "AUDITOR"
AUDIENCES = (OPERATOR, IT_MANAGER, MANAGEMENT, AUDITOR)

AUDIENCE_LABELS = {
    OPERATOR: "Opérateur", IT_MANAGER: "Responsable IT", MANAGEMENT: "Direction", AUDITOR: "Auditeur",
}
AUDIENCE_SLUGS = {OPERATOR: "operateur", IT_MANAGER: "responsable-it", MANAGEMENT: "direction", AUDITOR: "audit"}
AUDIENCE_PURPOSE = {
    OPERATOR: "Que dois-je traiter maintenant ? Prochaines actions, blocages et preuves à rafraîchir.",
    IT_MANAGER: "Où en est le parc ? Santé des sites, WAN, conformité, CVE, cycle de vie, backlog et tickets.",
    MANAGEMENT: "Que dois-je savoir et décider ? Synthèse courte, sans détail technique.",
    AUDITOR: "Que peut-on prouver ? Périmètre, fraîcheur des preuves, contrôles, exceptions, piste d'audit.",
}

DETERMINISTIC_LABEL = "Synthèse déterministe — construite par le code à partir des données, sans IA."

AUDIENCE_ALIASES = {
    "operator": OPERATOR, "operateur": OPERATOR, "opérateur": OPERATOR,
    "it_manager": IT_MANAGER, "it-manager": IT_MANAGER, "itmanager": IT_MANAGER, "responsable-it": IT_MANAGER,
    "management": MANAGEMENT, "direction": MANAGEMENT,
    "auditor": AUDITOR, "auditeur": AUDITOR, "audit": AUDITOR,
}


def normalize_audience(value: Optional[str], default: str = IT_MANAGER) -> str:
    if not value:
        return default
    v = str(value).strip()
    if v.upper() in AUDIENCES:
        return v.upper()
    return AUDIENCE_ALIASES.get(v.lower(), default)


# ------------------------------------------------------------------ projections par public

def _next_actions(s: Dict[str, Any]) -> List[str]:
    """Actions déterministes, dans l'ordre de priorité opérateur. Aucune action n'est exécutée par NAICA."""
    actions: List[str] = []
    for i in s["operations"]["active_incidents"]:
        label = f"#{i['number']}" if i.get("number") is not None else i["id"]
        if not i["tickets"]:
            actions.append(f"Incident {label} ({i['site']}) : aucun ticket local — évaluer l'ouverture d'un ticket.")
        else:
            actions.append(f"Incident {label} ({i['site']}) : suivre — {i['title']}.")
    for t in s["tickets"]["delivery_failures"]:
        actions.append(f"Ticket {t['local_reference']} : envoi en échec ({t.get('failure_reason') or 'raison non enregistrée'}) — relancer l'envoi.")
    crit = [a for a in s["operations"]["alerts_requiring_action"] if a["severity"] == "CRITIQUE" and not a.get("incident_id")]
    for a in crit[:10]:
        actions.append(f"Alerte critique {a['id']} ({a['site']}, {a.get('hostname') or '—'}) : acquitter ou traiter.")
    for b in s["treatments"]["blocked"][:10]:
        actions.append(f"Traitement bloqué {b['policy_id']} sur {b['device']} : lever {len(b['blockers'])} bloqueur(s).")
    n = s["devices_to_verify"]["count"]
    if n:
        actions.append(f"Vérifier {n} équipement(s) hors ligne, injoignable(s) ou jamais mesuré(s).")
    return actions


def _stale_evidence(s: Dict[str, Any]) -> Dict[str, Any]:
    stale_alerts = [a for a in s["operations"]["alerts_requiring_action"] if (a.get("evidence_freshness") or "") != "fresh"]
    return {
        "alerts": [{"id": a["id"], "site": a["site"], "hostname": a.get("hostname"),
                    "freshness": a.get("evidence_freshness") or "unknown"} for a in stale_alerts],
        "sites": [{"site": r["site"], "compliance_stale": r.get("compliance_stale", 0),
                   "latest_live_collection_at": r.get("latest_live_collection_at")}
                  for r in s["sites"] if r.get("compliance_stale") or r.get("assurance_available") is False],
    }


def _op_view(s: Dict[str, Any], r: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "next_actions": _next_actions(s),
        "active_incidents": s["operations"]["active_incidents"],
        "alerts_requiring_action": s["operations"]["alerts_requiring_action"],
        "failed_deliveries": {"tickets": s["tickets"]["delivery_failures"], "notifications": s["notifications"]["failures"]},
        "blocked_treatments": s["treatments"]["blocked"],
        "stale_evidence": _stale_evidence(s),
        "knowledge_gaps": s["knowledge_gaps"],
        "recent_changes": s["changes"],
        "devices_to_verify": s["devices_to_verify"],
        "tickets": s["tickets"],
    }


def _it_view(s: Dict[str, Any], r: Dict[str, Any]) -> Dict[str, Any]:
    comp = s.get("compliance") or {}
    return {
        "fleet_health": s["sites"],
        "operational_incidents": s["operations"]["active_incidents"],
        "wan": s["wan"],
        "compliance": {"totals": comp.get("totals"), "families": comp.get("families"),
                       "exceptions_summary": comp.get("exceptions_summary")} if comp else None,
        "vulnerability_applicability": s["vulnerabilities"],
        "lifecycle": s["lifecycle"],
        "treatment_backlog": {"backlog": s["treatments"]["backlog"], "by_status": s["treatments"]["backlog_by_status"],
                              "blocked": len(s["treatments"]["blocked"])},
        "tickets": s["tickets"],
        "knowledge_coverage": {"count": s["knowledge_gaps"]["count"], "by_site": s["knowledge_gaps"]["by_site"],
                               "site_coverage": [{"site": x["site"], "trust_state": x["trust_state"], "coverage": x.get("coverage")}
                                                 for x in s["sites"]]},
        "important_changes": s["changes"],
    }


def _mgmt_view(s: Dict[str, Any], r: Dict[str, Any]) -> Dict[str, Any]:
    """Concis, sans commande ni bruit réseau : pas d'hôte, de port, de diff ni de liste d'alertes unitaires."""
    comp = s.get("compliance") or {}
    significant = [i for i in s["operations"]["active_incidents"] if i.get("severity") in ("CRITIQUE", "CRITICAL", "HAUTE", "HIGH")]
    lc = s["lifecycle"]
    unknown_compliance = (comp.get("totals") or {}).get("UNKNOWN", 0)
    return {
        "sites_requiring_attention": [{"site": x["site"], "reasons": x["attention_reasons"], "trust_state": x["trust_state"]}
                                      for x in s["sites"] if x["requires_attention"]],
        "critical_operational_risks": {
            "critical_alerts": s["operations"]["counts"]["alerts_critical"],
            "incidents": [{"site": i["site"], "title": i["title"], "severity": i["severity"], "since": i["since"]}
                          for i in significant[:5]]},
        "confirmed_security_risks": {
            "confirmed_cves": s["vulnerabilities"]["summary"]["confirmed"],
            "critical_confirmed_cves": s["vulnerabilities"]["summary"]["critical_confirmed"],
            "top": [{"cve_id": c["cve_id"], "cvss": c["cvss"], "site": c["site"]} for c in s["vulnerabilities"]["confirmed"][:5]],
            "possible_not_counted": s["vulnerabilities"]["summary"]["possible"],
            "compliance_failures": (comp.get("totals") or {}).get("FAIL", 0)},
        "lifecycle_exposure": {"summary": lc["summary"], "renewal_horizons": lc["renewal_horizons"],
                               "exposed_assets": len(lc["exposed_assets"])},
        "open_significant_incidents": len(significant),
        "actions_pending": {"tickets_active": len(s["tickets"]["active"]),
                            "ticket_delivery_failures": len(s["tickets"]["delivery_failures"]),
                            "treatments_in_backlog": len(s["treatments"]["backlog"]),
                            "treatments_blocked": len(s["treatments"]["blocked"])},
        "evidence_insufficient": {
            "limited_sites": [x["site"] for x in s["sites"] if x["trust_state"] in ("LIMITED", "UNKNOWN")],
            "compliance_unknown": unknown_compliance,
            "knowledge_gaps": s["knowledge_gaps"]["count"]},
    }


def _audit_view(s: Dict[str, Any], r: Dict[str, Any]) -> Dict[str, Any]:
    comp = s.get("compliance") or {}
    return {
        "trust_and_coverage": [{"site": x["site"], "trust_state": x["trust_state"], "trust_reason": x.get("trust_reason"),
                                "coverage": x.get("coverage"), "latest_live_collection_at": x.get("latest_live_collection_at")}
                               for x in s["sites"]],
        "controls": {"totals": comp.get("totals"), "catalog_version": comp.get("catalog_version"),
                     "items": comp.get("controls", [])} if comp else None,
        "accepted_exceptions": comp.get("accepted_exceptions", []) if comp else [],
        "expired_exceptions": comp.get("expired_exceptions", []) if comp else [],
        "evidence_references": {
            "alerts": [{"id": a["id"], "site": a["site"], "freshness": a.get("evidence_freshness"), "state": a.get("evidence_state"),
                        "status": a["status"]} for a in s["operations"]["alerts_requiring_action"]],
            "tickets": [t for a in s["operations"]["active_incidents"] for t in a["tickets"]] + s["tickets"]["active"],
            "freshness": r["provenance"]["evidence_freshness"]},
        "tickets": s["tickets"],
        "audit_trail": s["audit_trail"],
        "knowledge_gaps": s["knowledge_gaps"],
    }


_VIEWS: Dict[str, Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = {
    OPERATOR: _op_view, IT_MANAGER: _it_view, MANAGEMENT: _mgmt_view, AUDITOR: _audit_view,
}
# Les tendances sont affichées là où elles aident la décision ; l'opérateur n'en a pas besoin.
_WITH_TRENDS = (IT_MANAGER, MANAGEMENT, AUDITOR)


def project(report: Dict[str, Any], audience: str) -> Dict[str, Any]:
    """Vue d'un rapport structuré pour un public. Ne recalcule rien : sélectionne et élague."""
    aud = normalize_audience(audience)
    sections = _VIEWS[aud](report["sections"], report)
    return {
        "audience": aud, "audience_label": AUDIENCE_LABELS[aud], "purpose": AUDIENCE_PURPOSE[aud],
        "meta": report["meta"],
        "provenance": report["provenance"],
        "summary_lines": report["sections"]["summary_lines"],
        "sections": sections, "section_order": list(sections),
        "trends": report["trends"] if aud in _WITH_TRENDS else None,
        "ai_summary": no_ai("Synthèse IA non demandée."),
    }


# ------------------------------------------------------------------ IA : optionnelle, étiquetée, bornée

def no_ai(reason: str) -> Dict[str, Any]:
    meta = ai_metadata(llm_used=False, fallback=True, fallback_reason=reason)
    return {"ai_generated": False, "label": None, "text": None, "deterministic_label": DETERMINISTIC_LABEL,
            "fallback": True, "fallback_reason": reason, "metadata": meta}


_NUM = re.compile(r"\d+(?:[.,]\d+)?")


def _numbers(text: str) -> set:
    return {n.replace(",", ".") for n in _NUM.findall(text or "")}


def _prompt(projected: Dict[str, Any]) -> str:
    facts = "\n".join(f"- {l}" for l in projected["summary_lines"])
    return (
        f"Tu rédiges un paragraphe de contexte pour un rapport de supervision réseau destiné au public « {projected['audience_label']} ».\n"
        "Règles strictes : reformule UNIQUEMENT les faits ci-dessous ; n'introduis AUCUN chiffre, site, équipement ou "
        "cause qui n'y figure pas ; ne qualifie jamais une cause « possible » de confirmée ; n'affirme jamais qu'un "
        "ticket est clos côté GLPI ; 4 phrases maximum, en français.\n"
        f"Faits (valeurs déterministes, non modifiables) :\n{facts}"
    )


def _default_llm(prompt: str) -> Optional[str]:
    from naica.llm_client import get_client, is_enabled
    from config.loader import load_settings
    if not is_enabled():
        return None
    client = get_client()
    if not client:
        return None
    model = (load_settings().raw().get("ollama", {}) or {}).get("model", "qwen2.5-coder:7b")
    resp = client.chat(model=model, messages=[{"role": "user", "content": prompt}],
                       options={"temperature": 0.2, "num_predict": 300})
    return (resp.get("message", {}).get("content", "") or "").strip() or None


def attach_ai_summary(projected: Dict[str, Any], enabled: bool = True,
                      llm: Optional[Callable[[str], Optional[str]]] = None) -> Dict[str, Any]:
    """Ajoute (jamais ne remplace) une synthèse IA étiquetée. Repli déterministe dans tous les autres cas.

    Garde-fou : tout nombre cité par l'IA doit figurer dans les faits déterministes ; sinon le texte est rejeté.
    """
    if not enabled:
        projected["ai_summary"] = no_ai("Synthèse IA désactivée pour ce rapport.")
        return projected
    allowed = _numbers(" ".join(projected["summary_lines"]))
    try:
        text = (llm or _default_llm)(_prompt(projected))
    except Exception as e:  # noqa: BLE001 - l'IA ne doit jamais bloquer un rapport
        projected["ai_summary"] = no_ai(f"IA indisponible ({type(e).__name__}).")
        return projected
    if not text:
        projected["ai_summary"] = no_ai("IA indisponible ou sans réponse.")
        return projected
    foreign = sorted(_numbers(text) - allowed)
    if foreign:
        projected["ai_summary"] = no_ai(
            "Texte IA rejeté : il cite des valeurs absentes des faits déterministes (" + ", ".join(foreign[:5]) + ").")
        return projected
    meta = ai_metadata(llm_used=True)
    projected["ai_summary"] = {"ai_generated": True, "label": AI_DISCLAIMER, "text": text,
                               "deterministic_label": DETERMINISTIC_LABEL, "fallback": False,
                               "fallback_reason": None, "metadata": meta}
    return projected


def build_audience_report(audience: str, period: str = "weekly", days: Optional[int] = None,
                          sites: Optional[List[str]] = None, now=None, include_ai: bool = True,
                          llm: Optional[Callable[[str], Optional[str]]] = None) -> Dict[str, Any]:
    from naica.reports.structured import build_structured_report
    projected = project(build_structured_report(period=period, days=days, sites=sites, now=now), audience)
    return attach_ai_summary(projected, enabled=include_ai, llm=llm)


def save_audience_report(audience: str, period: str = "weekly", fmt: str = "html", days: Optional[int] = None,
                         sites: Optional[List[str]] = None, include_ai: Optional[bool] = None,
                         data: Optional[Dict[str, Any]] = None, now=None,
                         llm: Optional[Callable[[str], Optional[str]]] = None):
    """Enregistre un rapport par public (HTML, ou PDF si xhtml2pdf est disponible ; sinon HTML).

    Si `data` est fourni (projection déjà construite), il est rendu tel quel : pas de second calcul ni de second appel IA.
    """
    from datetime import datetime
    from naica.reports.renderer import render_audience_html, render_weekly_pdf
    from naica.reports.weekly_activity import PERIODS, period_settings, reports_dir, resolve_period

    aud = normalize_audience(audience)
    period_key, _n, _t, _l, slug = resolve_period(period, days)
    if data is None:
        if include_ai is None:
            include_ai = bool(period_settings(period_key).get("include_llm_summary", True))
        data = build_audience_report(aud, period=period_key, days=days, sites=sites, now=now,
                                     include_ai=include_ai, llm=llm)
    out_dir = reports_dir(period_key)
    out_dir.mkdir(parents=True, exist_ok=True)
    base = f"NAICA_rapport_{PERIODS[period_key][3]}_{AUDIENCE_SLUGS[aud]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    html = render_audience_html(data)
    html_path = out_dir / f"{base}.html"
    html_path.write_text(html, encoding="utf-8")
    if fmt == "pdf":
        pdf = render_weekly_pdf(html)
        if pdf:
            pdf_path = out_dir / f"{base}.pdf"
            pdf_path.write_bytes(pdf)
            return pdf_path
    return html_path
