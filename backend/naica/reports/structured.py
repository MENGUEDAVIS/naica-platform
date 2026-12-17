"""
Rapport structuré partagé (RC2 Reporting & Decision Support).

Une SEULE construction de données pour tous les publics : `build_structured_report()` lit le modèle
opérationnel canonique (alertes, incidents, tickets, notifications), l'assurance de site (confiance,
conformité, CVE, cycle de vie, traitements, lacunes) et la conformité, puis expose des sections plus un
bloc de provenance. Les publics (OPERATOR / IT_MANAGER / MANAGEMENT / AUDITOR) ne dupliquent pas ce
moteur : `audiences.project()` sélectionne et ordonne les sections, `audience_renderer` les met en page.

Règles :
  - lecture seule : aucune écriture, aucune évaluation, aucune vérité opérationnelle recalculée ;
  - toute donnée est bornée par `data_cutoff` (rien d'ultérieur n'est compté) ;
  - l'inconnu reste inconnu (jamais converti en « sain » ni en « conforme ») ;
  - aucune tendance fabriquée : sans historique persisté, la comparaison est déclarée indisponible ;
  - le statut local d'un ticket (RESOLVED_LOCALLY…) n'est jamais présenté comme une clôture GLPI.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from naica.database import db

REPORT_SCHEMA_VERSION = "rc2-reporting/1"
_TS = "%Y-%m-%d %H:%M:%S"

# Clés d'états conservées telles quelles (pas de renommage « rassurant »)
TREATMENT_BACKLOG_STATUSES = ("proposed", "planned", "in_progress")
GLPI_NOTE = (
    "Les statuts de ticket (OPEN, RECOVERY_OBSERVED, RESOLVED_LOCALLY…) sont des états LOCAUX NAICA. "
    "NAICA n'a pas de retour GLPI : aucune clôture externe n'est impliquée tant qu'une référence "
    "externe réelle n'est pas enregistrée."
)


# ------------------------------------------------------------------ utilitaires

def _fmt(dt: datetime) -> str:
    return dt.strftime(_TS)


def _parse(s: Any) -> Optional[datetime]:
    """Horodatage DB (« 2026-10-14 15:50:20 », ISO avec T/Z/fraction) -> datetime naïf, sinon None."""
    if not s:
        return None
    txt = str(s).strip().replace("T", " ")[:19]
    try:
        return datetime.strptime(txt, _TS)
    except ValueError:
        try:
            return datetime.strptime(txt[:10], "%Y-%m-%d")
        except ValueError:
            return None


def _between(ts: Any, lo: datetime, hi: datetime) -> bool:
    """lo < ts <= hi (fenêtre ouverte à gauche : deux fenêtres adjacentes ne comptent jamais deux fois)."""
    d = _parse(ts)
    return d is not None and lo < d <= hi


def _upto(ts: Any, hi: datetime) -> bool:
    d = _parse(ts)
    return d is not None and d <= hi


def _rows(sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
    with db.get_conn() as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]


class _Collector:
    """Capture les échecs de lecture d'une section : une section illisible est déclarée, jamais devinée."""

    def __init__(self) -> None:
        self.limitations: List[str] = []
        self.failed_sections: List[str] = []

    def run(self, name: str, fn: Callable[[], Any], default: Any) -> Any:
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - section isolée par conception
            self.failed_sections.append(name)
            self.limitations.append(f"Section « {name} » indisponible ({type(e).__name__}) : aucune valeur n'est déduite.")
            return default


# ------------------------------------------------------------------ assurance de site (point d'injection testable)

def _site_assurance(site: str) -> Dict[str, Any]:
    from naica.assurance.workspace import build_site_assurance
    return build_site_assurance(site)


def _wan_current() -> Dict[str, Dict[str, Any]]:
    from naica.analyze.wan_monitor import site_wan_state
    return site_wan_state()


# ------------------------------------------------------------------ sections

def _known_sites(only: Optional[Sequence[str]]) -> List[str]:
    sites = {d.get("site") for d in db.list_devices() if d.get("site")}
    for tbl, col in (("operational_alerts", "site"), ("operational_incidents", "site")):
        try:
            sites |= {r[col] for r in _rows(f"SELECT DISTINCT {col} FROM {tbl}") if r[col]}
        except Exception:
            pass
    if only:
        wanted = {s for s in only if s}
        return sorted(s for s in sites if s in wanted) + sorted(s for s in wanted if s not in sites)
    return sorted(sites)


def _tickets_by_entity(cutoff: datetime) -> List[Dict[str, Any]]:
    from naica.operational import tickets as T
    rows = _rows("SELECT * FROM operational_tickets ORDER BY created_at DESC")
    return [T._public(r) for r in rows if _upto(r.get("created_at"), cutoff)]


def _ticket_view(t: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "local_reference": t["local_reference"], "incident_id": t.get("incident_id"), "alert_id": t.get("alert_id"),
        "site": t.get("site"), "ticket_type": t.get("ticket_type"), "title": t.get("title"),
        "severity": t.get("severity"), "status": t.get("status"), "delivery_state": t.get("delivery_state"),
        "delivery_mode": t.get("delivery_mode"), "send_attempts": t.get("send_attempts"),
        "failure_reason": t.get("failure_reason"), "created_at": t.get("created_at"),
        "sent_at": t.get("sent_at"), "resolved_at": t.get("resolved_at"),
        "external_reference": t.get("external_reference"),
    }


def _section_operations(cutoff: datetime, start: datetime, prev_start: datetime, sites: Sequence[str]) -> Dict[str, Any]:
    from naica.operational import queries as Q
    site_set = set(sites)
    alerts = [a for a in Q.list_alerts(None, limit=100000) if _upto(a.get("first_seen"), cutoff) and a["site"] in site_set]
    incidents = [i for i in Q.list_incidents(None, limit=100000) if _upto(i.get("created_at"), cutoff) and i["site"] in site_set]
    # Un incident/une alerte résolu APRÈS la coupure était encore actif à la coupure : on ne le lit pas résolu.
    def _active_at_cutoff(status: str, resolved_at: Any, active: Tuple[str, ...]) -> bool:
        if status in active:
            return True
        return bool(resolved_at) and not _upto(resolved_at, cutoff)

    open_alerts = [a for a in alerts if a["status"] in Q.OPEN_STATUSES]
    ack_alerts = [a for a in alerts if a["status"] == "ACKNOWLEDGED"]
    suppressed = [a for a in alerts if a["status"] == "SUPPRESSED"]
    active_incidents = [i for i in incidents if _active_at_cutoff(i["status"], i.get("resolved_at"), ("OPEN",))]

    tickets = _tickets_by_entity(cutoff)
    tickets_by_incident: Dict[str, List[Dict[str, Any]]] = {}
    tickets_by_alert: Dict[str, List[Dict[str, Any]]] = {}
    for t in tickets:
        if t.get("incident_id"):
            tickets_by_incident.setdefault(t["incident_id"], []).append(_ticket_view(t))
        if t.get("alert_id"):
            tickets_by_alert.setdefault(t["alert_id"], []).append(_ticket_view(t))

    def _inc(i: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": i["id"], "number": i.get("incident_number"), "site": i["site"], "title": i.get("title"),
            "kind": i.get("kind"), "severity": i.get("severity"), "since": i.get("created_at"),
            "primary_device": i.get("primary_device"), "alert_count": i.get("alert_count"),
            # corrélation : « confirmed » seulement si l'état canonique le dit ; sinon candidat
            "correlation_state": i.get("correlation_state"), "root_cause": i.get("root_cause"),
            "root_cause_candidate": i.get("root_cause_candidate"), "root_cause_state": i.get("root_cause_state"),
            "tickets": tickets_by_incident.get(i["id"], []),
        }

    def _alert(a: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": a["id"], "site": a["site"], "hostname": a.get("hostname"), "title": a.get("title"),
            "type": a.get("finding_type"), "severity": a.get("severity"), "status": a["status"],
            "since": a.get("first_seen"), "last_seen": a.get("last_seen"), "occurrences": a.get("occurrence_count"),
            "evidence_state": a.get("evidence_state"), "evidence_freshness": a.get("evidence_freshness"),
            "site_trust": a.get("site_trust"), "incident_id": a.get("incident_id"),
            "tickets": tickets_by_alert.get(a["id"], []),
        }

    # Activité de période (faits), indépendante de toute comparaison
    activity = {
        "alerts_new": sum(1 for a in alerts if _between(a.get("first_seen"), start, cutoff)),
        "alerts_resolved": sum(1 for a in alerts if _between(a.get("resolved_at"), start, cutoff)),
        "incidents_new": sum(1 for i in incidents if _between(i.get("created_at"), start, cutoff)),
        "incidents_resolved": sum(1 for i in incidents if _between(i.get("resolved_at"), start, cutoff)),
    }
    prev_activity = {
        "alerts_new": sum(1 for a in alerts if _between(a.get("first_seen"), prev_start, start)),
        "alerts_resolved": sum(1 for a in alerts if _between(a.get("resolved_at"), prev_start, start)),
        "incidents_new": sum(1 for i in incidents if _between(i.get("created_at"), prev_start, start)),
        "incidents_resolved": sum(1 for i in incidents if _between(i.get("resolved_at"), prev_start, start)),
    }
    return {
        "active_incidents": [_inc(i) for i in active_incidents],
        "alerts_requiring_action": [_alert(a) for a in open_alerts],
        "counts": {
            "active_incidents": len(active_incidents), "alerts_open": len(open_alerts),
            "alerts_acknowledged": len(ack_alerts), "alerts_suppressed": len(suppressed),
            "alerts_critical": sum(1 for a in open_alerts if (a.get("operational_priority") or "").upper() in ("CRITICAL", "CRITIQUE")),
        },
        "activity": activity, "previous_activity": prev_activity,
        "_alerts_raw": alerts, "_incidents_raw": incidents,   # retirés avant sortie (voir build)
    }


def _section_tickets(cutoff: datetime, sites: Sequence[str]) -> Dict[str, Any]:
    site_set = set(sites)
    tickets = [t for t in _tickets_by_entity(cutoff) if t.get("site") in site_set]
    by_status = Counter((t.get("status") or "UNKNOWN") for t in tickets)
    by_delivery = Counter((t.get("delivery_state") or "UNKNOWN") for t in tickets)
    failed = [_ticket_view(t) for t in tickets if t.get("delivery_state") == "FAILED"]
    active = [_ticket_view(t) for t in tickets if t.get("status") in ("OPEN", "RECOVERY_OBSERVED")]
    return {
        "total": len(tickets), "by_status": dict(by_status), "by_delivery_state": dict(by_delivery),
        "delivery_failures": failed, "active": active,
        "local_recovery": [_ticket_view(t) for t in tickets if t.get("status") in ("RECOVERY_OBSERVED", "RESOLVED_LOCALLY")],
        "with_external_reference": sum(1 for t in tickets if t.get("external_reference")),
        "external_closure_note": GLPI_NOTE,
    }


def _section_notifications(cutoff: datetime, start: datetime) -> Dict[str, Any]:
    rows = [r for r in _rows("SELECT * FROM notification_audit_log ORDER BY sent_at DESC")
            if _between(r.get("sent_at"), start, cutoff)]
    by_status = Counter(r["status"] for r in rows)
    failures = [{"entity_id": r["entity_id"], "channel": r["channel"], "subject": r["subject"],
                 "status": r["status"], "error": r.get("error_message"), "at": r["sent_at"]}
                for r in rows if r["status"] == "FAILED"]
    return {"total": len(rows), "by_status": dict(by_status), "failures": failures[:50],
            "mock_deliveries": sum(1 for r in rows if "MOCK" in (r["status"] or "").upper())}


def _compliance_block(days: int, cutoff: datetime, sites: Optional[Sequence[str]]) -> Dict[str, Any]:
    from naica.compliance.report import build_report
    rep = build_report(days, now=cutoff, sites=list(sites) if sites is not None else None)
    accepted, expired = [], []
    for fam in rep["families"]:
        accepted += [{**e, "family": fam["id"]} for e in fam["accepted_exceptions"]]
        expired += [{**e, "family": fam["id"]} for e in fam["expired_exceptions"]]
    return {
        "catalog_version": rep["catalog_version"], "totals": rep["totals"],
        "families": [{"id": f["id"], "title": f["title"], "counts": f["counts"],
                      "systemic_impact": f["systemic_impact"],
                      "change_since_previous": f["change_since_previous"],
                      "next_actions": f["recommended_next_actions"], "note": f["note"]} for f in rep["families"]],
        "controls": [{"policy_id": p["policy_id"], "title": p["title"], "family": p["family"], "severity": p["severity"],
                      "objective": p["control_objective"], "counts": p["counts"], "evidence": p["evidence"],
                      "treatment_status": p["treatment_status"], "frameworks": p["frameworks"]}
                     for p in rep["policies"]],
        "accepted_exceptions": accepted, "expired_exceptions": expired,
        "exceptions_summary": {"accepted_on_current_failures": len(accepted), "expired": len(expired)},
    }


def _per_site(sites: Sequence[str], col: _Collector, assurance: Dict[str, Optional[Dict[str, Any]]],
              ops: Dict[str, Any], wan: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    scores = col.run("scores par site", db.get_latest_scores_by_site, {})
    inc_by_site = Counter(i["site"] for i in ops["active_incidents"])
    open_by_site = Counter(a["site"] for a in ops["alerts_requiring_action"])
    crit_by_site = Counter(a["site"] for a in ops["alerts_requiring_action"] if a["severity"] == "CRITIQUE")
    for site in sites:
        sa = assurance.get(site)
        row: Dict[str, Any] = {
            "site": site, "score": scores.get(site),
            "active_incidents": inc_by_site.get(site, 0), "alerts_open": open_by_site.get(site, 0),
            "alerts_critical": crit_by_site.get(site, 0),
            "wan_state": (wan.get(site) or {}).get("state", "unknown"),
        }
        if not sa:
            row.update({"trust_state": "UNKNOWN", "trust_reason": "Assurance du site indisponible.",
                        "assurance_available": False})
        else:
            comp = sa.get("compliance", {}) or {}
            vuln = (sa.get("vulnerabilities", {}) or {}).get("summary", {}) or {}
            lc = (sa.get("lifecycle", {}) or {}).get("summary", {}) or {}
            ren = ((sa.get("renewal", {}) or {}).get("summary", {}) or {}).get("by_horizon", {}) or {}
            trt = (sa.get("treatment", {}) or {}).get("summary", {}) or {}
            cov = sa.get("knowledge_coverage", {}) or {}
            row.update({
                "assurance_available": True,
                "trust_state": sa.get("trust_state") or "UNKNOWN", "trust_reason": sa.get("trust_reason"),
                "coverage": cov.get("governing_score"),
                "compliance": comp.get("counts", {}), "compliance_stale": comp.get("stale_evaluations_count", 0),
                "vulnerabilities": vuln, "lifecycle": lc, "renewal_horizons": ren, "treatment": trt,
                "knowledge_gaps": len(cov.get("active_knowledge_gaps") or []),
                "latest_live_collection_at": (sa.get("provenance") or {}).get("latest_live_collection_at"),
                "critical_stale_evidence": (sa.get("network_truth") or {}).get("critical_stale_evidence", []),
            })
        reasons = []
        if row["active_incidents"]:
            reasons.append(f"{row['active_incidents']} incident(s) actif(s)")
        if row["alerts_critical"]:
            reasons.append(f"{row['alerts_critical']} alerte(s) critique(s) ouverte(s)")
        if row["trust_state"] in ("LIMITED", "UNKNOWN"):
            reasons.append("connaissance du site limitée : l'absence d'alerte n'implique PAS un site sain")
        if (row.get("vulnerabilities") or {}).get("critical_exposures"):
            reasons.append("exposition CVE critique confirmée")
        row["attention_reasons"] = reasons
        row["requires_attention"] = bool(reasons)
        out.append(row)
    return out


def _section_vulnerabilities(assurance: Dict[str, Optional[Dict[str, Any]]], sites: Sequence[str]) -> Dict[str, Any]:
    """Confirmé ≠ possible ≠ inconnu : trois comptes distincts, jamais additionnés sous « exposé »."""
    confirmed: List[Dict[str, Any]] = []
    possible: List[Dict[str, Any]] = []
    totals = Counter()
    for site in sites:
        sa = assurance.get(site)
        if not sa:
            continue
        vs = (sa.get("vulnerabilities", {}) or {}).get("summary", {}) or {}
        for k in ("confirmed_exposures", "possible_exposures", "critical_exposures", "not_applicable", "unknown"):
            totals[k] += int(vs.get(k, 0) or 0)
        for it in (sa.get("vulnerabilities", {}) or {}).get("items", []) or []:
            entry = {"cve_id": it["cve_id"], "site": site, "severity": it.get("severity"), "cvss": it.get("cvss_score"),
                     "applicability": it.get("applicability_state"),
                     "devices": sorted({d["hostname"] for d in it.get("affected_devices", [])})}
            (confirmed if it.get("applicability_state") == "confirmed" else
             possible if it.get("applicability_state") == "possible" else []).append(entry)
    confirmed.sort(key=lambda e: -(e["cvss"] or 0))
    possible.sort(key=lambda e: -(e["cvss"] or 0))
    return {
        "summary": {"confirmed": totals["confirmed_exposures"], "possible": totals["possible_exposures"],
                    "critical_confirmed": totals["critical_exposures"], "not_applicable": totals["not_applicable"],
                    "unknown": totals["unknown"]},
        "confirmed": confirmed, "possible": possible,
        "note": ("« Possible » signifie applicabilité non établie par la preuve : ce n'est PAS un risque confirmé. "
                 "Seules les expositions « confirmées » constituent un risque de sécurité établi."),
    }


def _section_lifecycle(assurance: Dict[str, Optional[Dict[str, Any]]], sites: Sequence[str]) -> Dict[str, Any]:
    summary = Counter()
    horizons = Counter()
    exposed: List[Dict[str, Any]] = []
    for site in sites:
        sa = assurance.get(site)
        if not sa:
            continue
        for k, v in ((sa.get("lifecycle", {}) or {}).get("summary", {}) or {}).items():
            summary[k] += int(v or 0)
        for k, v in (((sa.get("renewal", {}) or {}).get("summary", {}) or {}).get("by_horizon", {}) or {}).items():
            horizons[k] += int(v or 0)
        for a in (sa.get("lifecycle", {}) or {}).get("assets", []) or []:
            if a.get("overall_status") in ("end_of_support", "end_of_security_support", "end_of_maintenance"):
                exposed.append({"site": site, "hostname": a["hostname"], "pid": a.get("pid"),
                                "status": a["overall_status"], "reliability": a.get("reliability")})
    return {"summary": dict(summary), "renewal_horizons": dict(horizons), "exposed_assets": exposed[:50],
            "note": "Un jalon constructeur inconnu reste « inconnu » : aucune date n'est déduite d'un âge ou d'une version."}


def _section_treatments(assurance: Dict[str, Optional[Dict[str, Any]]], sites: Sequence[str], col: _Collector) -> Dict[str, Any]:
    from naica.compliance import store as cstore
    backlog = [t for t in col.run("suivi des traitements", cstore.list_treatments, [])
               if t.get("status") in TREATMENT_BACKLOG_STATUSES]
    blocked: List[Dict[str, Any]] = []
    for site in sites:
        sa = assurance.get(site)
        if not sa:
            continue
        for plan in (sa.get("treatment", {}) or {}).get("plans", []) or []:
            for opt in plan.get("options", []):
                if opt.get("status") == "blocked":
                    blocked.append({"site": site, "device": plan.get("target_device"), "policy_id": plan.get("policy_id"),
                                    "option": opt.get("title"), "blockers": opt.get("blockers", [])})
    return {
        "backlog": [{"policy_id": t["policy_id"], "scope": f"{t['scope_type']}:{t['scope_value']}",
                     "status": t["status"], "owner": t.get("owner"), "updated_at": t.get("updated_at")} for t in backlog],
        "backlog_by_status": dict(Counter(t["status"] for t in backlog)),
        "blocked": blocked,
        "live_apply_note": "Aucune application live n'est exécutée par NAICA : tout traitement reste soumis à décision humaine.",
    }


def _section_knowledge(cutoff: datetime, sites: Sequence[str]) -> Dict[str, Any]:
    from naica.assurance import store as astore
    site_set = set(sites)
    gaps = [g for g in astore.list_gaps(include_resolved=True)
            if _upto(g.get("first_seen"), cutoff) and (g.get("site") in site_set or not g.get("site"))
            and (not g.get("resolved_at") or not _upto(g.get("resolved_at"), cutoff))]
    return {
        "open": [{"code": g["code"], "site": g.get("site"), "subject": g.get("subject"), "message": g.get("message"),
                  "impact": g.get("impact"), "since": g.get("first_seen")} for g in gaps],
        "count": len(gaps), "by_site": dict(Counter((g.get("site") or "—") for g in gaps)),
        "note": "Une lacune de connaissance est une limite d'analyse, pas une alerte ni un constat de non-conformité.",
    }


def _section_changes(cutoff: datetime, start: datetime, sites: Sequence[str]) -> Dict[str, Any]:
    site_set = set(sites)
    diffs = [d for d in _rows("SELECT d.*, dev.hostname AS hostname, dev.site AS site FROM config_diffs d "
                              "JOIN devices dev ON dev.id = d.device_id ORDER BY d.detected_at DESC")
             if _between(d.get("detected_at"), start, cutoff) and d.get("site") in site_set]
    return {
        "config_drifts": [{"hostname": d["hostname"], "site": d["site"], "detected_at": d["detected_at"],
                           "severity": d.get("severity"), "sections": d.get("affected_sections")} for d in diffs[:30]],
        "config_drifts_count": len(diffs),
    }


def _section_devices_to_verify(sites: Sequence[str]) -> Dict[str, Any]:
    from naica.status import classify_reachability
    site_set = set(sites)
    rows = []
    for d in db.list_devices():
        if d.get("site") not in site_set or (d.get("role") or "") == "server":
            continue
        is_online, is_reachable, status = classify_reachability(d)
        reason = None
        if is_online is None:
            reason = "jamais mesuré (inconnu)"
        elif is_online is False:
            reason = "hors ligne (ping)"
        elif is_reachable is False:
            reason = "en ligne, console injoignable"
        if reason:
            rows.append({"hostname": d.get("hostname"), "site": d.get("site"), "reason": reason, "status": status})
    return {"items": rows, "count": len(rows)}


def _section_wan(cutoff: datetime, start: datetime, prev_start: datetime, sites: Sequence[str],
                 wan_now: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """État WAN courant + pannes OBSERVÉES (transitions persistées). Aucun pourcentage de disponibilité n'est
    inventé : la couverture de sonde n'est pas persistée, donc aucun dénominateur fiable n'existe."""
    site_set = set(sites)
    events = [e for e in _rows("SELECT * FROM operational_events WHERE event_type = 'wan_link_state' ORDER BY transition_time")
              if e["site"] in site_set and _upto(e.get("transition_time"), cutoff)]
    per_site: Dict[str, Dict[str, Any]] = {}
    for s in sites:
        evs = [e for e in events if e["site"] == s]
        outages = [e for e in evs if (e.get("current_state") or "").upper() in ("DOWN", "OUTAGE")]
        per_site[s] = {
            "current_state": (wan_now.get(s) or {}).get("state", "unknown"),
            "links": [{"operator": l.get("operator"), "status": l.get("status")} for l in (wan_now.get(s) or {}).get("links", [])],
            "outages_period": sum(1 for e in outages if _between(e.get("transition_time"), start, cutoff)),
            "outages_previous": sum(1 for e in outages if _between(e.get("transition_time"), prev_start, start)),
            "transitions_recorded": len(evs),
        }
    return {"sites": per_site,
            "availability_note": "Pourcentage de disponibilité non calculé : aucune couverture de sonde persistée (pas de dénominateur fiable)."}


def _section_audit(cutoff: datetime, start: datetime) -> Dict[str, Any]:
    rows = [r for r in _rows("SELECT * FROM operational_audit_log ORDER BY timestamp DESC")
            if _between(r.get("timestamp"), start, cutoff)]
    return {"count": len(rows), "by_action": dict(Counter(r["action"] for r in rows)),
            "entries": [{"at": r["timestamp"], "entity": f"{r['entity_type']}:{r['entity_id']}", "action": r["action"],
                         "actor": r["actor"], "from": r.get("previous_state"), "to": r.get("new_state"),
                         "reason": r.get("reason")} for r in rows[:60]]}


# ------------------------------------------------------------------ preuve : fraîcheur

def _evidence_freshness(ops: Dict[str, Any], compliance_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Comptes fresh/stale/unknown, par source (aucun mélange : chaque source garde son propre compte)."""
    alert_c = Counter()
    for a in ops["alerts_requiring_action"] + [x for x in ops["_alerts_raw"] if x["status"] == "ACKNOWLEDGED"]:
        f = (a.get("evidence_freshness") or "").lower()
        alert_c[f if f in ("fresh", "stale") else "unknown"] += 1
    comp_c = Counter()
    for r in compliance_rows:
        if r.get("state") == "UNKNOWN":
            comp_c["unknown"] += 1
        elif r.get("stale"):
            comp_c["stale"] += 1
        else:
            comp_c["fresh"] += 1
    total = Counter()
    total.update(alert_c)
    total.update(comp_c)
    return {
        "fresh": total["fresh"], "stale": total["stale"], "unknown": total["unknown"],
        "by_source": {"active_alerts": {k: alert_c[k] for k in ("fresh", "stale", "unknown")},
                      "compliance_evaluations": {k: comp_c[k] for k in ("fresh", "stale", "unknown")}},
        "basis": "alertes actives (evidence_freshness) + évaluations de conformité (stale / état UNKNOWN)",
    }


# ------------------------------------------------------------------ tendances

def _history_start() -> Optional[datetime]:
    """Plus ancienne trace persistée exploitable pour une comparaison (None si aucune)."""
    candidates: List[Optional[datetime]] = []
    for sql in (
        "SELECT MIN(first_seen) AS t FROM operational_alerts",
        "SELECT MIN(created_at) AS t FROM operational_incidents",
        "SELECT MIN(at) AS t FROM policy_evaluation_history",
        "SELECT MIN(scored_at) AS t FROM compliance_scores",
        "SELECT MIN(timestamp) AS t FROM operational_audit_log",
    ):
        try:
            candidates.append(_parse(_rows(sql)[0]["t"]))
        except Exception:
            continue
    present = [c for c in candidates if c]
    return min(present) if present else None


def _score_at(site: str, ts: datetime) -> Optional[float]:
    r = _rows("SELECT score FROM compliance_scores WHERE site = ? AND scored_at <= ? ORDER BY scored_at DESC LIMIT 1",
              (site, _fmt(ts)))
    return r[0]["score"] if r and r[0]["score"] is not None else None


def _build_trends(ops: Dict[str, Any], sites: Sequence[str], start: datetime, prev_start: datetime,
                  cutoff: datetime, compliance: Optional[Dict[str, Any]], col: _Collector) -> Dict[str, Any]:
    hist = _history_start()
    if hist is None or hist > start:
        status, reason = "unavailable", (
            "Aucun historique persisté antérieur à la période : comparaison impossible (aucune tendance fabriquée)."
            if hist is None else
            f"Historique persisté disponible seulement depuis {_fmt(hist)} (après le début de la période) : "
            "aucune période précédente à comparer.")
    elif hist > prev_start:
        status, reason = "partial", (
            f"Historique persisté depuis {_fmt(hist)} : la période précédente est tronquée, "
            "les variations sont à lire avec cette réserve.")
    else:
        status, reason = "full", None

    out: Dict[str, Any] = {"status": status, "reason": reason,
                           "history_start": _fmt(hist) if hist else None,
                           "current_window": {"start": _fmt(start), "end": _fmt(cutoff)},
                           "previous_window": {"start": _fmt(prev_start), "end": _fmt(start)}}
    if status == "unavailable":
        return out

    cur, prev = ops["activity"], ops["previous_activity"]
    reopened = 0
    try:
        reopened = sum(1 for r in _rows("SELECT timestamp FROM operational_audit_log WHERE action = 'reopen'")
                       if _between(r["timestamp"], start, cutoff))
    except Exception:
        pass
    out["operations"] = {"current": cur, "previous": prev, "reopened": reopened}

    comp_trend: Dict[str, Any] = {"available": False}
    try:
        from naica.compliance import store as cstore
        before = cstore.states_at(_fmt(start))
        if before:
            now_rows = [r for r in cstore.list_current() if r["site"] in set(sites)]
            improved = degraded = 0
            for r in now_rows:
                prev_state = before.get((r["device_id"], r["policy_id"]))
                if prev_state is None or prev_state == r["state"]:
                    continue
                if r["state"] == "PASS":
                    improved += 1
                elif prev_state == "PASS" or (prev_state == "UNKNOWN" and r["state"] == "FAIL"):
                    degraded += 1
                # FAIL -> UNKNOWN : perte de preuve, ni amélioration ni dégradation affirmée
            fam_new = sum(len(f["change_since_previous"]["new_failures"]) for f in (compliance or {}).get("families", []))
            fam_res = sum(len(f["change_since_previous"]["resolved"]) for f in (compliance or {}).get("families", []))
            comp_trend = {"available": True, "improved": improved, "degraded": degraded,
                          "new_failures": fam_new, "resolved_failures": fam_res}
    except Exception as e:  # noqa: BLE001
        col.limitations.append(f"Tendance de conformité indisponible ({type(e).__name__}).")
    out["compliance"] = comp_trend

    improved_sites, degraded_sites = [], []
    for s in sites:
        try:
            a, b = _score_at(s, start), _score_at(s, cutoff)
        except Exception:
            continue
        if a is None or b is None or a == b:
            continue
        (improved_sites if b > a else degraded_sites).append({"site": s, "from": a, "to": b, "delta": b - a})
    out["site_scores"] = {"improved": improved_sites, "degraded": degraded_sites}
    return out


# ------------------------------------------------------------------ résumé déterministe

def _summary_lines(sec: Dict[str, Any]) -> List[str]:
    """Faits chiffrés, construits par le code. Seule source des valeurs : l'IA ne les réécrit jamais."""
    c = sec["operations"]["counts"]
    v = sec["vulnerabilities"]["summary"]
    lines = [
        f"{c['active_incidents']} incident(s) actif(s), {c['alerts_open']} alerte(s) ouverte(s) "
        f"dont {c['alerts_critical']} critique(s).",
        f"Conformité : {sec['compliance']['totals'].get('PASS', 0)} PASS, {sec['compliance']['totals'].get('FAIL', 0)} FAIL, "
        f"{sec['compliance']['totals'].get('UNKNOWN', 0)} UNKNOWN." if sec.get("compliance") else "Conformité : indisponible.",
        f"CVE : {v['confirmed']} confirmée(s), {v['possible']} possible(s) (non confirmées).",
        f"Tickets : {sec['tickets']['total']} au total, {len(sec['tickets']['delivery_failures'])} échec(s) d'envoi.",
    ]
    limited = [s["site"] for s in sec["sites"] if s["trust_state"] in ("LIMITED", "UNKNOWN")]
    if limited:
        lines.append(f"Site(s) à connaissance limitée : {', '.join(limited)} — l'absence d'alerte n'y implique pas la santé.")
    return lines


# ------------------------------------------------------------------ construction

def build_structured_report(period: str = "weekly", days: Optional[int] = None,
                            sites: Optional[Sequence[str]] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    from naica.reports.weekly_activity import resolve_period
    key, n_days, title, label, _slug = resolve_period(period, days)
    generated = datetime.now()
    cutoff = (now or generated).replace(microsecond=0)
    generated = generated.replace(microsecond=0)
    start, prev_start = cutoff - timedelta(days=n_days), cutoff - timedelta(days=2 * n_days)
    col = _Collector()

    site_list = _known_sites(sites)
    ops = col.run("opérations", lambda: _section_operations(cutoff, start, prev_start, site_list), None)
    if ops is None:  # sans le modèle canonique, aucun rapport honnête n'est possible : structure vide, déclarée
        ops = {"active_incidents": [], "alerts_requiring_action": [], "counts": {
            "active_incidents": 0, "alerts_open": 0, "alerts_acknowledged": 0, "alerts_suppressed": 0, "alerts_critical": 0},
            "activity": {}, "previous_activity": {}, "_alerts_raw": [], "_incidents_raw": []}

    wan_now = col.run("état WAN", _wan_current, {})
    tickets = col.run("tickets", lambda: _section_tickets(cutoff, site_list), {
        "total": 0, "by_status": {}, "by_delivery_state": {}, "delivery_failures": [], "active": [],
        "local_recovery": [], "with_external_reference": 0, "external_closure_note": GLPI_NOTE})
    compliance = col.run("conformité", lambda: _compliance_block(n_days, cutoff, site_list if sites else None), None)
    assurance = {s: col.run(f"assurance du site {s}", lambda s=s: _site_assurance(s), None) for s in site_list}
    site_rows = _per_site(site_list, col, assurance, ops, wan_now)
    vulns = _section_vulnerabilities(assurance, site_list)
    compliance_rows: List[Dict[str, Any]] = []
    try:
        from naica.compliance import store as cstore
        compliance_rows = [r for r in cstore.list_current() if r["site"] in set(site_list)]
    except Exception:
        pass

    sections: Dict[str, Any] = {
        "operations": {k: v for k, v in ops.items() if not k.startswith("_")},
        "tickets": tickets,
        "notifications": col.run("notifications", lambda: _section_notifications(cutoff, start),
                                 {"total": 0, "by_status": {}, "failures": [], "mock_deliveries": 0}),
        "sites": site_rows,
        "wan": col.run("WAN", lambda: _section_wan(cutoff, start, prev_start, site_list, wan_now), {"sites": {}, "availability_note": ""}),
        "compliance": compliance,
        "vulnerabilities": vulns,
        "lifecycle": _section_lifecycle(assurance, site_list),
        "treatments": _section_treatments(assurance, site_list, col),
        "knowledge_gaps": col.run("lacunes de connaissance", lambda: _section_knowledge(cutoff, site_list),
                                  {"open": [], "count": 0, "by_site": {}, "note": ""}),
        "changes": col.run("changements", lambda: _section_changes(cutoff, start, site_list),
                           {"config_drifts": [], "config_drifts_count": 0}),
        "devices_to_verify": col.run("équipements à vérifier", lambda: _section_devices_to_verify(site_list),
                                     {"items": [], "count": 0}),
        "audit_trail": col.run("journal d'audit", lambda: _section_audit(cutoff, start), {"count": 0, "by_action": {}, "entries": []}),
    }
    evidence = _evidence_freshness(ops, compliance_rows)
    trends = _build_trends(ops, site_list, start, prev_start, cutoff, compliance, col)

    limitations = list(col.limitations)
    no_assurance = [s for s in site_list if not assurance.get(s)]
    if no_assurance and not any(f.startswith("assurance du site") for f in col.failed_sections):
        limitations.append("Assurance du site indisponible pour : " + ", ".join(no_assurance)
                           + " — confiance, conformité, CVE et cycle de vie inconnus (non déduits).")
    limited_sites = [s["site"] for s in site_rows if s["trust_state"] in ("LIMITED", "UNKNOWN")]
    if limited_sites:
        limitations.append("Sites à connaissance limitée ou inconnue : " + ", ".join(limited_sites)
                           + ". L'absence d'alerte n'y implique pas une infrastructure saine.")
    if trends["status"] != "full":
        limitations.append(trends["reason"])
    if abs((generated - cutoff).total_seconds()) > 60:
        limitations.append("La coupure des données précède la génération : les sections d'état courant "
                           "(conformité, CVE, cycle de vie, traitements) reflètent l'état à la génération, "
                           "pas à la coupure.")
    if not site_list:
        limitations.append("Aucun site connu dans le périmètre.")
    limitations.append(GLPI_NOTE)

    try:
        from naica.events.envelope import CURRENT_SCHEMA_VERSION as EVENT_SCHEMA
    except Exception:
        EVENT_SCHEMA = None
    latest_collection = col.run("dernière collecte", db.get_last_collection_time, None)

    sections["summary_lines"] = []
    report = {
        "meta": {"title": title, "period_key": key, "period_label": label, "period_days": n_days,
                 "organization": str((load_settings().raw() if callable(globals().get("load_settings")) else {}).get("organization") or "NAICA"),
                 "generator": "NAICA"},
        "provenance": {
            "generated_at": _fmt(generated),
            "data_cutoff": _fmt(cutoff),
            "latest_evidence_at": str(latest_collection) if latest_collection else None,
            "period": {"start": _fmt(start), "end": _fmt(cutoff), "days": n_days},
            "scope": {"kind": "sites" if sites else "fleet", "sites": site_list, "site_count": len(site_list)},
            "source_model": {"report_schema": REPORT_SCHEMA_VERSION, "event_schema_version": EVENT_SCHEMA,
                             "compliance_catalog_version": (compliance or {}).get("catalog_version")},
            "evidence_freshness": evidence,
            "known_limitations": limitations,
            "failed_sections": col.failed_sections,
        },
        "sections": sections,
        "trends": trends,
    }
    sections["summary_lines"] = _summary_lines(sections)
    return report
