"""
Modèle de lecture CANONIQUE des alertes et incidents (RC2 Phase 1).

Une seule définition de « alerte ouverte / active / critique » et d'« incident actif », lue dans
`operational_alerts` / `operational_incidents`. Toutes les surfaces (Overview, /alertes, /incidents,
opérations de site, rapports, notifications, Prometheus) passent par ici : aucune page ne recalcule
sa propre vérité opérationnelle, et rien ici n'évalue ni n'écrit (lecture seule, indépendante du rendu).

Définitions :
  ouverte      OPEN | REOPENED               (appelle une action)
  acquittée    ACKNOWLEDGED                  (prise en charge)
  active       ouverte + acquittée           (= filtre « active » de /alertes)
  supprimée    SUPPRESSED                    (fenêtre de maintenance / exception : observée, non escaladée)
  critique     ouverte avec operational_priority = CRITICAL
  incident actif   operational_incidents.status = 'OPEN'
"""

import json
import sqlite3
from typing import Any, Dict, List, Optional, Sequence

from naica.database import db

# Accès base : naica.persistence.repositories.operational_read (SQLAlchemy Core, identique sur SQLite et PostgreSQL ; test
# différentiel contre la copie figée de ce module). Ce module garde TOUTE la logique de conversion, qui est pure.

OPEN_STATUSES = ("OPEN", "REOPENED")
ACTIVE_STATUSES = ("OPEN", "REOPENED", "ACKNOWLEDGED")


def severity_fr(priority: Optional[str]) -> str:
    """Priorité opérationnelle -> libellé historique CRITIQUE/HAUTE/MOYENNE (compatibilité d'affichage)."""
    p = (priority or "").upper()
    if p in ("CRITICAL", "CRITIQUE"):
        return "CRITIQUE"
    if p in ("HIGH", "HAUTE"):
        return "HAUTE"
    return "MOYENNE"


def _pj(raw: Any, default: Any) -> Any:
    if raw in (None, ""):
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _repo():
    from naica.persistence.repositories.operational_read import OperationalReadRepository
    return OperationalReadRepository()


def _trust_map(rows) -> Dict[str, Dict[str, Any]]:
    return {site: {"trust": _pj(payload, {}).get("trust_state"), "evaluated_at": at} for site, payload, at in rows}


def current_site_trust_map(conn: Any) -> Dict[str, Dict[str, Any]]:
    """{site: {trust, evaluated_at}} d'après le DERNIER cycle d'évaluation de chaque site (instantané persisté).
    Sert à exposer `current_site_trust` à côté de `trust_at_detection` sans jamais les confondre."""
    out: Dict[str, Dict[str, Any]] = {}
    try:
        for site, payload, at in conn.execute("SELECT site, payload_json, evaluated_at FROM operational_site_snapshots").fetchall():
            out[site] = {"trust": _pj(payload, {}).get("trust_state"), "evaluated_at": at}
    except sqlite3.OperationalError:
        pass
    return out


def alert_to_dict(r: Dict[str, Any], trust_map: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Ligne operational_alerts -> dictionnaire riche (superset des champs historiques).

    SÉMANTIQUE DE LA CONFIANCE DE SITE (RC2) : `site_trust` / `trust_at_detection` = confiance du site AU MOMENT de la
    détection (immuable, jamais réécrite : contexte de détection historique). `current_site_trust` = confiance du site
    au dernier cycle d'évaluation (peut différer) ; `None` si le site n'a jamais été évalué. Ne jamais présenter l'un
    pour l'autre."""
    ep = _pj(r.get("evidence_payload_json"), {})
    cur = (trust_map or {}).get(r.get("site")) or {}
    return {
        "trust_at_detection": r.get("site_trust"),
        "current_site_trust": cur.get("trust"),
        "current_site_trust_evaluated_at": cur.get("evaluated_at"),
        # Fournisseur WAN STRUCTURÉ avec provenance (jamais relu dans un titre) — voir operational/wan.py
        "provider": ep.get("provider"), "provider_source": ep.get("provider_source"),
        "provider_confidence": ep.get("provider_confidence"),
        "id": r["id"], "fingerprint": r["fingerprint"], "site": r["site"],
        "device_hostname": r.get("device_hostname"), "hostname": r.get("device_hostname"),
        "device_role": r.get("device_role"), "role": r.get("device_role"),
        "finding_type": r["finding_type"], "alert_type": r["finding_type"], "target": r.get("target"),
        "title": r.get("title"), "description": r.get("description"),
        "source_severity": r.get("source_severity"), "severity": severity_fr(r.get("operational_priority")),
        "operational_priority": r.get("operational_priority"), "priority_score": r.get("priority_score"),
        "priority_components": _pj(r.get("priority_components_json"), {}),
        "status": r["status"], "is_acked": 1 if r["status"] == "ACKNOWLEDGED" else 0,
        "evidence_state": r.get("evidence_state"), "evidence_timestamp": r.get("evidence_timestamp"),
        "evidence_freshness": r.get("evidence_freshness"), "site_trust": r.get("site_trust"),
        "eligibility_reason": r.get("eligibility_reason"),
        "suppression_reason": r.get("suppression_reason"), "suppression_note": r.get("suppression_note"),
        "suppressed_until": r.get("suppressed_until"),
        "first_seen": r.get("first_seen"), "created_at": r.get("first_seen"), "last_seen": r.get("last_seen"),
        "occurrence_count": r.get("occurrence_count"),
        "acknowledged_at": r.get("acknowledged_at"), "acked_at": r.get("acknowledged_at"),
        "acknowledged_by": r.get("acknowledged_by"),
        "resolved_at": r.get("resolved_at"), "resolved_by": r.get("resolved_by"),
        "resolution_reason": r.get("resolution_reason"),
        "blast_radius": _pj(r.get("blast_radius_json"), {}),
        "change_correlation": _pj(r.get("change_correlation_json"), {}),
        "evidence_payload": _pj(r.get("evidence_payload_json"), {}),
        "incident_id": r.get("incident_id"),
        "notified_mail": r.get("notified_mail") or 0, "notified_teams": r.get("notified_teams") or 0,
        "remediation": None,
    }


def list_alerts(statuses: Optional[Sequence[str]] = ACTIVE_STATUSES, site: Optional[str] = None,
                severity: Optional[str] = None, finding_type: Optional[str] = None,
                since: Optional[str] = None, limit: int = 1000) -> List[Dict[str, Any]]:
    # le filtre historique par libellé français passe par la priorité
    rows, snaps = _repo().alerts(statuses, site, severity, severity_fr(severity) if severity else None, finding_type, since, limit)
    tm = _trust_map(snaps)
    return [alert_to_dict(r, tm) for r in rows]


def count_alerts(site: Optional[str] = None) -> Dict[str, int]:
    """Comptes canoniques (globaux ou d'un site). open + acknowledged == active."""
    out = {"open": 0, "acknowledged": 0, "suppressed": 0, "resolved": 0, "critical": 0, "active": 0}
    try:
        rows = _repo().alert_count_rows(site)
    except Exception:
        return out
    for st, prio, n in rows:
        if st in OPEN_STATUSES:
            out["open"] += n
            if (prio or "").upper() in ("CRITICAL", "CRITIQUE"):
                out["critical"] += n
        elif st == "ACKNOWLEDGED":
            out["acknowledged"] += n
        elif st == "SUPPRESSED":
            out["suppressed"] += n
        elif st == "RESOLVED":
            out["resolved"] += n
    out["active"] = out["open"] + out["acknowledged"]
    return out


def active_by_site() -> Dict[str, Dict[str, int]]:
    """{site: {CRITIQUE|HAUTE|MOYENNE: n}} des alertes actives (ouvertes + acquittées)."""
    out: Dict[str, Dict[str, int]] = {}
    try:
        rows = _repo().active_alert_rows_by_site()
    except Exception:
        return out
    for site, prio, n in rows:
        sev = severity_fr(prio)
        out.setdefault(site, {})
        out[site][sev] = out[site].get(sev, 0) + n
    return out


def count_by_type_since(since: str) -> Dict[str, int]:
    return _repo().count_by_type_since(since)


def incident_to_dict(r: Dict[str, Any], alert_ids: List[str]) -> Dict[str, Any]:
    scope = _pj(r.get("scope_json"), {})
    return {
        "id": r["id"], "incident_number": r.get("incident_number"), "site": r["site"],
        "title": r.get("title"), "kind": r.get("kind"), "status": r["status"],
        "severity": r.get("severity"), "priority_score": r.get("priority_score"),
        "primary_device": r.get("primary_device"),
        "first_seen": r.get("created_at"), "last_seen": r.get("updated_at"),
        "created_at": r.get("created_at"), "updated_at": r.get("updated_at"),
        "resolved_at": r.get("resolved_at"), "resolution_reason": r.get("resolution_reason"),
        "resolution_summary": r.get("resolution_summary"),
        # Corrélation : « candidate » n'est JAMAIS une cause racine confirmée.
        "correlation_state": r.get("correlation_state") or "candidate",
        "correlation_confidence": r.get("correlation_confidence"),
        "correlation_reason": r.get("correlation_reason"),
        "root_cause": r.get("root_cause") if r.get("root_cause_state") == "confirmed" else None,
        "root_cause_candidate": r.get("root_cause") if r.get("root_cause_state") != "confirmed" else None,
        "root_cause_state": r.get("root_cause_state") or "unproven",
        "blast_radius": scope, "scope": scope,
        "alerts": alert_ids, "alert_count": len(alert_ids),
    }


def list_incidents(statuses: Optional[Sequence[str]] = ("OPEN",), site: Optional[str] = None,
                   limit: int = 500) -> List[Dict[str, Any]]:
    rows, links = _repo().incidents(statuses, site, limit)
    return [incident_to_dict(r, links[r["id"]]) for r in rows]


def count_incidents(site: Optional[str] = None) -> Dict[str, int]:
    out = {"active": 0, "resolved": 0}
    try:
        for st, n in _repo().incident_count_rows(site):
            if st == "OPEN":
                out["active"] += n
            elif st == "RESOLVED":
                out["resolved"] += n
    except Exception:
        pass
    return out


def recent_alerts(limit: int = 8) -> List[Dict[str, Any]]:
    return list_alerts(ACTIVE_STATUSES, limit=limit)


def get_alerts_by_ids(ids: Sequence[str]) -> List[Dict[str, Any]]:
    ids = [i for i in ids if i]
    if not ids:
        return []
    rows, snaps = _repo().alerts_by_ids(ids)
    tm = _trust_map(snaps)
    return [alert_to_dict(r, tm) for r in rows]


def get_alert(alert_id: str) -> Optional[Dict[str, Any]]:
    r = get_alerts_by_ids([alert_id])
    return r[0] if r else None


def count_tickets() -> Dict[str, int]:
    """Comptes canoniques des tickets d'assistance (ouverts, en echec, attention)."""
    out = {"total": 0, "open": 0, "failed": 0, "attention": 0}
    try:
        for st, dl, n in _repo().ticket_count_rows():
            out["total"] += n
            if dl == "FAILED":
                out["failed"] += n
                out["attention"] += n
            elif st in ("OPEN", "PENDING", "RECOVERY_OBSERVED"):
                out["open"] += n
                out["attention"] += n
    except Exception:
        pass                                    # table absente ou base indisponible : comptes à zéro, comme avant
    return out


