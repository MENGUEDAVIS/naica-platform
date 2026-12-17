"""
NAICA CFAO — Operational Assurance & Incident Intelligence Service Layer (v1).

Implémente le cycle de vie complet :
- Dédoublonnage par empreinte stable (fingerprint SHA-256)
- Transitions d'état d'alerte (OPEN -> ACKNOWLEDGED -> SUPPRESSED -> RESOLVED -> REOPENED)
- Préservation de la distinction : fixed vs no_longer_observed vs evidence_missing vs accepted_exception
- Traçabilité totale (Audit Trail) : qui, quand, pourquoi, ancien état, nouvel état
- Évaluation unifiée par site et par flotte
"""

from datetime import datetime, timedelta
import hashlib
import json
import sqlite3
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from naica.database import db
from naica.events.envelope import assert_non_ai_authoritative_actor, build_event
from naica.events.outbox import emit_outbox_event
from naica.operational import events as ev_engine
from naica.operational.eligibility import evaluate_alert_eligibility
from naica.operational.priority import compute_operational_priority
from naica.operational.blast_radius import estimate_blast_radius
from naica.operational.change_correlation import check_recent_change_correlation, preload_site_recent_changes
from naica.operational.correlation import correlate_site_alerts
from naica.site_intel import build_site_topology
from naica.status import classify_reachability, _now as status_now
from naica.multisite import classify_site_trust

_OPS_CACHE: Dict[Tuple[str, str], Tuple[float, Dict[str, Any]]] = {}
_FLEET_OPS_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_CACHE_TTL_S = 45


def _local_since_7d() -> str:
    """Borne « 7 derniers jours » en heure LOCALE canonique (jamais datetime('now'), qui est en UTC)."""
    return (status_now(None) - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")


def clear_operational_caches(site: Optional[str] = None) -> None:
    global _FLEET_OPS_CACHE
    if site is None:
        _OPS_CACHE.clear()
    else:
        for k in [k for k in _OPS_CACHE if k[1] == site]:
            _OPS_CACHE.pop(k, None)
    if isinstance(_FLEET_OPS_CACHE, dict):
        _FLEET_OPS_CACHE.clear()
    else:
        _FLEET_OPS_CACHE = {}


def _invalidate_site_ops_and_assurance(site: Optional[str]) -> None:
    clear_operational_caches(site=site)
    try:
        from naica.assurance.workspace import clear_assurance_caches
        clear_assurance_caches(site=site)
    except Exception:
        pass


def _emit_tx_outbox_event(conn: sqlite3.Connection, event: Any):
    """Emits an AssuranceEvent inside `conn`'s active transaction.
    Only ignores missing table on legacy unmigrated fixtures; any other failure raises so caller rolls back.
    """
    try:
        return emit_outbox_event(conn, event)
    except sqlite3.OperationalError as exc:
        if "no such table: assurance_outbox" in str(exc):
            return event
        raise


def _compute_alert_fingerprint(site: str, device: str, finding_type: str, target: str) -> str:
    """Génère une empreinte stable et déterministe pour le dédoublonnage."""
    raw = f"{site.strip().lower()}::{device.strip().lower()}::{finding_type.strip().lower()}::{target.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _log_audit_entry(
    conn: sqlite3.Connection,
    entity_type: str,
    entity_id: str,
    action: str,
    actor: str,
    previous_state: Optional[str],
    new_state: str,
    reason: Optional[str],
    note: Optional[str] = None,
) -> None:
    """Enregistre une entrée immuable dans le journal d'audit opérationnel."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        """INSERT INTO operational_audit_log
           (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, timestamp)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, now_str),
    )


# ==================== Lifecycle Actions ====================

def acknowledge_alert(
    alert_id: str,
    actor: str,
    note: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
    *,
    before_commit_hook: Optional[Callable[[sqlite3.Connection], None]] = None,
) -> Dict[str, Any]:
    """Acquitte une alerte opérationnelle avec horodatage, audit trail et émission atomique `AlertAcknowledged`."""
    assert_non_ai_authoritative_actor(actor, operation="acknowledge_alert")

    def _do(c: sqlite3.Connection):
        cur = c.cursor()
        cur.execute("SELECT id, status, site, device_hostname, finding_type, target FROM operational_alerts WHERE id = ?", (alert_id,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Alerte inconnue : {alert_id}")
        old_status, site_name, dev_host, f_type, target = row[1], row[2], row[3], row[4], row[5]
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            c.execute(
                """UPDATE operational_alerts
                   SET status = 'ACKNOWLEDGED', acknowledged_at = ?, acknowledged_by = ?, acknowledged_note = ?, updated_at = ?
                   WHERE id = ?""",
                (now_str, actor, note, now_str, alert_id),
            )
            _log_audit_entry(c, "alert", alert_id, "acknowledge", actor, old_status, "ACKNOWLEDGED", "Prise en charge opérateur", note)
            ev = build_event(
                event_type="AlertAcknowledged",
                aggregate_type="alert",
                aggregate_id=alert_id,
                site=site_name,
                actor=actor,
                actor_type="human",
                occurred_at=now_str,
                payload={
                    "alert_id": alert_id,
                    "site": site_name,
                    "device_hostname": dev_host,
                    "finding_type": f_type,
                    "target": target,
                    "previous_state": old_status,
                    "current_state": "ACKNOWLEDGED",
                    "acknowledged_by": actor,
                    "note": note,
                },
            )
            emitted = _emit_tx_outbox_event(c, ev)
            if before_commit_hook is not None:
                before_commit_hook(c)
            c.commit()
        except Exception:
            c.rollback()
            raise

        _invalidate_site_ops_and_assurance(site_name)
        return {
            "id": alert_id,
            "status": "ACKNOWLEDGED",
            "acknowledged_at": now_str,
            "acknowledged_by": actor,
            "event_id": emitted.event_id,
        }

    if conn:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def suppress_alert(
    alert_id: str,
    actor: str,
    reason: str,
    note: Optional[str] = None,
    duration_hours: Optional[int] = None,
    conn: Optional[sqlite3.Connection] = None,
    *,
    before_commit_hook: Optional[Callable[[sqlite3.Connection], None]] = None,
) -> Dict[str, Any]:
    """Supprime temporairement ou conditionnellement une alerte avec émission atomique `AlertSuppressed`."""
    assert_non_ai_authoritative_actor(actor, operation="suppress_alert")
    valid_reasons = ("accepted_exception", "maintenance_window", "known_stale_evidence", "downstream_symptom", "planned_change")
    r_val = reason if reason in valid_reasons else "planned_change"

    def _do(c: sqlite3.Connection):
        cur = c.cursor()
        cur.execute("SELECT id, status, site, device_hostname, finding_type, target FROM operational_alerts WHERE id = ?", (alert_id,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Alerte inconnue : {alert_id}")
        old_status, site_name, dev_host, f_type, target = row[1], row[2], row[3], row[4], row[5]
        now = datetime.now()
        now_str = now.strftime("%Y-%m-%d %H:%M:%S")
        until_str = (now + timedelta(hours=duration_hours)).strftime("%Y-%m-%d %H:%M:%S") if duration_hours else None

        try:
            c.execute(
                """UPDATE operational_alerts
                   SET status = 'SUPPRESSED', suppression_reason = ?, suppression_note = ?, suppressed_until = ?, updated_at = ?
                   WHERE id = ?""",
                (r_val, note, until_str, now_str, alert_id),
            )
            _log_audit_entry(c, "alert", alert_id, "suppress", actor, old_status, "SUPPRESSED", r_val, note)
            ev = build_event(
                event_type="AlertSuppressed",
                aggregate_type="alert",
                aggregate_id=alert_id,
                site=site_name,
                actor=actor,
                actor_type="human",
                occurred_at=now_str,
                payload={
                    "alert_id": alert_id,
                    "site": site_name,
                    "device_hostname": dev_host,
                    "finding_type": f_type,
                    "target": target,
                    "previous_state": old_status,
                    "current_state": "SUPPRESSED",
                    "suppression_reason": r_val,
                    "suppressed_until": until_str,
                    "actor": actor,
                    "note": note,
                },
            )
            emitted = _emit_tx_outbox_event(c, ev)
            if before_commit_hook is not None:
                before_commit_hook(c)
            c.commit()
        except Exception:
            c.rollback()
            raise

        _invalidate_site_ops_and_assurance(site_name)
        return {
            "id": alert_id,
            "status": "SUPPRESSED",
            "suppression_reason": r_val,
            "suppressed_until": until_str,
            "event_id": emitted.event_id,
        }

    if conn:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def unsuppress_alert(
    alert_id: str,
    actor: str,
    reason: Optional[str] = None,
    note: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
    *,
    before_commit_hook: Optional[Callable[[sqlite3.Connection], None]] = None,
) -> Dict[str, Any]:
    """Lève la suppression d'une alerte et réactive son suivi avec traçabilité d'audit et événement atomique."""
    assert_non_ai_authoritative_actor(actor, operation="unsuppress_alert")

    def _do(c: sqlite3.Connection):
        cur = c.cursor()
        cur.execute("SELECT id, status, site, device_hostname, finding_type, target FROM operational_alerts WHERE id = ?", (alert_id,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Alerte inconnue : {alert_id}")
        old_status, site_name, dev_host, f_type, target = row[1], row[2], row[3], row[4], row[5]
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        r_str = reason or "Levée manuelle de suppression"

        try:
            c.execute(
                """UPDATE operational_alerts
                   SET status = 'OPEN', suppression_reason = NULL, suppression_note = NULL, suppressed_until = NULL, updated_at = ?
                   WHERE id = ?""",
                (now_str, alert_id),
            )
            _log_audit_entry(c, "alert", alert_id, "unsuppress", actor, old_status, "OPEN", r_str, note)
            ev = build_event(
                event_type="AlertReopened",
                aggregate_type="alert",
                aggregate_id=alert_id,
                site=site_name,
                actor=actor,
                actor_type="human",
                occurred_at=now_str,
                payload={
                    "alert_id": alert_id,
                    "site": site_name,
                    "device_hostname": dev_host,
                    "finding_type": f_type,
                    "target": target,
                    "previous_state": old_status,
                    "current_state": "OPEN",
                    "action": "unsuppress",
                    "actor": actor,
                    "reason": r_str,
                    "note": note,
                },
            )
            emitted = _emit_tx_outbox_event(c, ev)
            if before_commit_hook is not None:
                before_commit_hook(c)
            c.commit()
        except Exception:
            c.rollback()
            raise

        _invalidate_site_ops_and_assurance(site_name)
        return {
            "id": alert_id,
            "status": "OPEN",
            "unsuppressed_at": now_str,
            "reason": r_str,
            "event_id": emitted.event_id,
        }

    if conn:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def resolve_alert(
    alert_id: str,
    actor: str,
    resolution_reason: str,
    note: Optional[str] = None,
    verification_source: str = "persisted_evidence",
    conn: Optional[sqlite3.Connection] = None,
    *,
    before_commit_hook: Optional[Callable[[sqlite3.Connection], None]] = None,
) -> Dict[str, Any]:
    """Résout une alerte en distinguant impérativement le motif : fixed, no_longer_observed, accepted_exception.

    Règle 14 : L'absence ou l'obsolescence de preuve ('evidence_missing') ne constitue JAMAIS une résolution.
    Règle 21 : Distingue verification_source ('synthetic' | 'persisted_evidence' | 'live'). En mode hors-ligne, 'live' est interdit.
    """
    assert_non_ai_authoritative_actor(actor, operation="resolve_alert")
    if resolution_reason == "evidence_missing":
        raise ValueError(
            "Interdiction de résoudre une alerte au motif 'evidence_missing' : "
            "l'absence ou le vieillissement de preuve ne prouve pas le rétablissement."
        )
    if verification_source == "live":
        raise ValueError(
            "Interdiction de déclarer verification_source='live' lors d'une exécution hors du réseau CFAO."
        )
    if verification_source not in ("synthetic", "persisted_evidence"):
        raise ValueError(f"Source de vérification invalide : {verification_source}")

    valid_reasons = ("fixed", "no_longer_observed", "accepted_exception", "false_positive", "mitigated")
    if resolution_reason not in valid_reasons:
        raise ValueError(
            f"Motif de résolution invalide : '{resolution_reason}'. "
            f"Motifs autorisés : {', '.join(valid_reasons)}"
        )
    res_val = resolution_reason

    def _do(c: sqlite3.Connection):
        cur = c.cursor()
        cur.execute("SELECT id, status, site, device_hostname, finding_type, target FROM operational_alerts WHERE id = ?", (alert_id,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Alerte inconnue : {alert_id}")
        old_status, site_name, dev_host, f_type, target = row[1], row[2], row[3], row[4], row[5]
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            try:
                c.execute(
                    """UPDATE operational_alerts
                       SET status = 'RESOLVED', resolved_at = ?, resolved_by = ?, resolution_reason = ?,
                           resolution_note = ?, verification_source = ?, updated_at = ?
                       WHERE id = ?""",
                    (now_str, actor, res_val, note, verification_source, now_str, alert_id),
                )
            except sqlite3.OperationalError:
                c.execute(
                    """UPDATE operational_alerts
                       SET status = 'RESOLVED', resolved_at = ?, resolved_by = ?, resolution_reason = ?,
                           resolution_note = ?, updated_at = ?
                       WHERE id = ?""",
                    (now_str, actor, res_val, note, now_str, alert_id),
                )
            _log_audit_entry(
                c, "alert", alert_id, "resolve", actor, old_status, "RESOLVED",
                res_val, f"{note or ''} [verification_source={verification_source}]".strip(),
            )
            ev_res = build_event(
                event_type="AlertResolved",
                aggregate_type="alert",
                aggregate_id=alert_id,
                site=site_name,
                actor=actor,
                actor_type="human",
                occurred_at=now_str,
                payload={
                    "alert_id": alert_id,
                    "site": site_name,
                    "device_hostname": dev_host,
                    "finding_type": f_type,
                    "target": target,
                    "previous_state": old_status,
                    "current_state": "RESOLVED",
                    "resolved_by": actor,
                    "resolution_reason": res_val,
                    "verification_source": verification_source,
                    "synthetic": verification_source == "synthetic",
                    "source": "synthetic_test" if verification_source == "synthetic" else "persisted_evidence",
                },
            )
            emitted_res = _emit_tx_outbox_event(c, ev_res)

            ev_ver = build_event(
                event_type="VerificationCompleted",
                aggregate_type="verification",
                aggregate_id=alert_id,
                site=site_name,
                actor=actor,
                actor_type="human",
                correlation_id=emitted_res.correlation_id,
                causation_id=emitted_res.event_id,
                occurred_at=now_str,
                payload={
                    "alert_id": alert_id,
                    "site": site_name,
                    "verification_source": verification_source,
                    "resolution_reason": res_val,
                    "current_state": "verified",
                    "synthetic": verification_source == "synthetic",
                    "source": "synthetic_test" if verification_source == "synthetic" else "persisted_evidence",
                },
            )
            _emit_tx_outbox_event(c, ev_ver)
            if before_commit_hook is not None:
                before_commit_hook(c)
            c.commit()
        except Exception:
            c.rollback()
            raise

        _invalidate_site_ops_and_assurance(site_name)
        return {
            "id": alert_id,
            "status": "RESOLVED",
            "resolution_reason": res_val,
            "verification_source": verification_source,
            "resolved_at": now_str,
            "event_id": emitted_res.event_id,
        }

    if conn:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def reopen_alert(
    alert_id: str,
    actor: str,
    reason: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
    *,
    before_commit_hook: Optional[Callable[[sqlite3.Connection], None]] = None,
) -> Dict[str, Any]:
    """Réouvre une alerte résolue lors de la réapparition du problème avec événement atomique `AlertReopened`."""
    assert_non_ai_authoritative_actor(actor, operation="reopen_alert")

    def _do(c: sqlite3.Connection):
        cur = c.cursor()
        cur.execute("SELECT id, status, site, device_hostname, finding_type, target FROM operational_alerts WHERE id = ?", (alert_id,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Alerte inconnue : {alert_id}")
        old_status, site_name, dev_host, f_type, target = row[1], row[2], row[3], row[4], row[5]
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        r_str = reason or "Réapparition du constat"

        try:
            c.execute(
                """UPDATE operational_alerts
                   SET status = 'REOPENED', resolved_at = NULL, resolved_by = NULL, resolution_reason = NULL,
                       updated_at = ?, occurrence_count = occurrence_count + 1
                   WHERE id = ?""",
                (now_str, alert_id),
            )
            _log_audit_entry(c, "alert", alert_id, "reopen", actor, old_status, "REOPENED", r_str, None)
            ev = build_event(
                event_type="AlertReopened",
                aggregate_type="alert",
                aggregate_id=alert_id,
                site=site_name,
                actor=actor,
                actor_type="human",
                occurred_at=now_str,
                payload={
                    "alert_id": alert_id,
                    "site": site_name,
                    "device_hostname": dev_host,
                    "finding_type": f_type,
                    "target": target,
                    "previous_state": old_status,
                    "current_state": "REOPENED",
                    "actor": actor,
                    "reason": r_str,
                },
            )
            emitted = _emit_tx_outbox_event(c, ev)
            if before_commit_hook is not None:
                before_commit_hook(c)
            c.commit()
        except Exception:
            c.rollback()
            raise

        _invalidate_site_ops_and_assurance(site_name)
        return {"id": alert_id, "status": "REOPENED", "reopened_at": now_str, "event_id": emitted.event_id}

    if conn:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def attach_alert_to_incident(
    alert_id: str,
    incident_id: str,
    actor: str,
    reason: Optional[str] = None,
    note: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
    *,
    before_commit_hook: Optional[Callable[[sqlite3.Connection], None]] = None,
) -> Dict[str, Any]:
    """Rattache manuellement ou synthétiquement une alerte à un incident avec audit trail et événement `IncidentUpdated`."""
    assert_non_ai_authoritative_actor(actor, operation="attach_alert_to_incident")

    def _do(c: sqlite3.Connection):
        cur = c.cursor()
        cur.execute("SELECT id, status, site, incident_id FROM operational_alerts WHERE id = ?", (alert_id,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Alerte inconnue : {alert_id}")
        site_name = row[2]
        prev_inc = row[3] or "DETACHED"
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        r_str = reason or f"Rattachement à l'incident {incident_id}"

        try:
            c.execute(
                "UPDATE operational_alerts SET incident_id = ?, updated_at = ? WHERE id = ?",
                (incident_id, now_str, alert_id),
            )
            c.execute(
                """INSERT INTO alert_incident_correlations
                   (incident_id, alert_id, correlated_at, correlation_rule)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(incident_id, alert_id) DO UPDATE SET
                       correlated_at = excluded.correlated_at,
                       correlation_rule = excluded.correlation_rule""",
                (incident_id, alert_id, now_str, "manual_attach"),
            )
            _log_audit_entry(c, "alert", alert_id, "attach_to_incident", actor, prev_inc, incident_id, r_str, note)
            ev = build_event(
                event_type="IncidentUpdated",
                aggregate_type="incident",
                aggregate_id=incident_id,
                site=site_name,
                actor=actor,
                actor_type="human",
                occurred_at=now_str,
                payload={
                    "incident_id": incident_id,
                    "alert_id": alert_id,
                    "action": "ATTACH_TO_INCIDENT",
                    "previous_state": prev_inc,
                    "current_state": incident_id,
                    "actor": actor,
                    "reason": r_str,
                },
            )
            emitted = _emit_tx_outbox_event(c, ev)
            if before_commit_hook is not None:
                before_commit_hook(c)
            c.commit()
        except Exception:
            c.rollback()
            raise

        _invalidate_site_ops_and_assurance(site_name)
        return {
            "id": alert_id,
            "incident_id": incident_id,
            "action": "ATTACH_TO_INCIDENT",
            "timestamp": now_str,
            "event_id": emitted.event_id,
        }

    if conn:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def detach_alert_from_incident(
    alert_id: str,
    incident_id: str,
    actor: str,
    reason: Optional[str] = None,
    note: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
    *,
    before_commit_hook: Optional[Callable[[sqlite3.Connection], None]] = None,
) -> Dict[str, Any]:
    """Détache une alerte d'un incident avec audit trail complet et événement `IncidentUpdated`."""
    assert_non_ai_authoritative_actor(actor, operation="detach_alert_from_incident")

    def _do(c: sqlite3.Connection):
        cur = c.cursor()
        cur.execute("SELECT id, status, site, incident_id FROM operational_alerts WHERE id = ?", (alert_id,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Alerte inconnue : {alert_id}")
        site_name = row[2]
        prev_inc = row[3] or incident_id
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        r_str = reason or f"Détachement de l'incident {incident_id}"

        try:
            c.execute(
                "UPDATE operational_alerts SET incident_id = NULL, updated_at = ? WHERE id = ?",
                (now_str, alert_id),
            )
            c.execute(
                "DELETE FROM alert_incident_correlations WHERE incident_id = ? AND alert_id = ?",
                (incident_id, alert_id),
            )
            _log_audit_entry(c, "alert", alert_id, "detach_from_incident", actor, prev_inc, "DETACHED", r_str, note)
            ev = build_event(
                event_type="IncidentUpdated",
                aggregate_type="incident",
                aggregate_id=incident_id,
                site=site_name,
                actor=actor,
                actor_type="human",
                occurred_at=now_str,
                payload={
                    "incident_id": incident_id,
                    "alert_id": alert_id,
                    "action": "DETACH_FROM_INCIDENT",
                    "previous_state": prev_inc,
                    "current_state": "DETACHED",
                    "actor": actor,
                    "reason": r_str,
                },
            )
            emitted = _emit_tx_outbox_event(c, ev)
            if before_commit_hook is not None:
                before_commit_hook(c)
            c.commit()
        except Exception:
            c.rollback()
            raise

        _invalidate_site_ops_and_assurance(site_name)
        return {
            "id": alert_id,
            "incident_id": None,
            "action": "DETACH_FROM_INCIDENT",
            "timestamp": now_str,
            "event_id": emitted.event_id,
        }

    if conn:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


# ==================== Evaluation Engine ====================

def evaluate_site_operations(
    site_name: str,
    fresh: bool = False,
    conn: Optional[sqlite3.Connection] = None,
    topo: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Évalue l'état opérationnel complet d'un site avec dédoublonnage, corrélation et rayon d'impact."""
    cache_key = (str(db.DB_PATH), site_name)
    if fresh:
        _OPS_CACHE.pop(cache_key, None)
        _FLEET_OPS_CACHE.clear()
    elif cache_key in _OPS_CACHE:
        ts, data = _OPS_CACHE[cache_key]
        if time.time() - ts < _CACHE_TTL_S:
            return data

    def _eval(c: sqlite3.Connection) -> Dict[str, Any]:
        site_topo = topo if topo is not None else build_site_topology(site_name, fresh=fresh)

        # Confiance et gouvernance du site
        trust_state = "UNKNOWN"
        governing_cov = 100
        if site_topo:
            trust_state, _ = classify_site_trust(site_topo)
            cov = site_topo.get("coverage", {})
            if cov and cov.get("score") is not None:
                governing_cov = cov.get("score")

        site_ctx = {
            "site": site_name,
            "trust_state": trust_state,
            "governing_coverage": governing_cov,
        }

        # Équipements en base avec indicateur de config existante
        cur = c.cursor()
        cur.execute(
            """SELECT d.id, d.hostname, d.ip, d.role, d.is_online, d.is_reachable, d.last_seen,
                      d.model, d.ios_version, d.last_ping,
                      EXISTS(SELECT 1 FROM configs cfg WHERE cfg.device_id = d.id) AS has_cfg
               FROM devices d WHERE d.site = ?""",
            (site_name,),
        )
        device_rows = cur.fetchall()
        dev_role_by_host = {r[1]: r[3] for r in device_rows if r[1]}

        now = status_now(None)
        now_str = now.strftime("%Y-%m-%d %H:%M:%S")

        # Exceptions acceptées + Fenêtres de maintenance actives en une seule requête UNION ALL
        approved_exceptions = set()
        active_maintenance: List[Tuple[str, str, Optional[str], str]] = []
        try:
            cur.execute(
                """SELECT 'exc' AS kind, policy_id AS c1, scope_type AS c2, scope_value AS c3, expires_at AS c4
                   FROM compliance_exceptions
                   WHERE status = 'approved' AND (expires_at IS NULL OR expires_at >= ?)
                   UNION ALL
                   SELECT 'maint' AS kind, name AS c1, scope_type AS c2, scope_value AS c3, expires_at AS c4
                   FROM alert_suppression_rules
                   WHERE active = 1 AND starts_at <= ? AND (expires_at IS NULL OR expires_at >= ?)""",
                (now_str, now_str, now_str),
            )
            for r in cur.fetchall():
                if r[0] == "exc":
                    approved_exceptions.add((r[1], r[2], r[3]))
                elif r[0] == "maint":
                    active_maintenance.append((r[2], r[3], r[4], r[1]))
        except sqlite3.OperationalError:
            cur.execute(
                """SELECT policy_id, scope_type, scope_value
                   FROM compliance_exceptions
                   WHERE status = 'approved' AND (expires_at IS NULL OR expires_at >= ?)""",
                (now_str,),
            )
            for r in cur.fetchall():
                approved_exceptions.add((r[0], r[1], r[2]))

        def _check_maintenance(hostname: Optional[str]) -> Tuple[bool, Optional[str], Optional[str]]:
            for sc_type, sc_val, exp_at, r_name in active_maintenance:
                st = (sc_type or "").lower()
                sv = (sc_val or "").lower()
                if st == "fleet" and sv == "*":
                    return True, exp_at, r_name
                if st == "site" and sv == site_name.lower():
                    return True, exp_at, r_name
                if st == "device" and hostname and sv == hostname.lower():
                    return True, exp_at, r_name
            return False, None, None

        # Préchargement des états d'entités du site en une seule requête (évite le N+1 SELECT)
        cur.execute(
            "SELECT entity_key, last_state, last_transition_at, observation_count, evidence_json FROM operational_entity_states WHERE site = ?",
            (site_name,),
        )
        existing_states: Dict[str, Tuple[str, str, int]] = {}
        existing_ev_json: Dict[str, Dict[str, Any]] = {}
        for r in cur.fetchall():
            existing_states[r[0]] = (r[1], r[2], r[3])
            if r[4]:
                try:
                    existing_ev_json[r[0]] = json.loads(r[4])
                except Exception:
                    existing_ev_json[r[0]] = {}

        deferred_updates: List[Tuple[str, str, str]] = []
        preloaded_changes: Optional[Dict[str, Dict[str, Any]]] = None
        evaluated_alerts: List[Dict[str, Any]] = []
        proven_recovered_fps: set = set()
        outbox_batch: List[Any] = []
        transition_cause_by_fp: Dict[str, Tuple[str, str]] = {}

        # 1. Évaluation de la connectivité / joignabilité (reachability)
        for d in device_rows:
            dev_id, hostname, ip, role, is_online, is_reachable, last_seen, model, ios_ver, last_ping, has_cfg = d
            # Tri-état (GAP-001) : une mesure absente n'est NI « ONLINE » NI une preuve de rétablissement.
            is_online, is_reachable, _reach_status = classify_reachability(
                {"is_online": is_online, "is_reachable": is_reachable,
                 "last_ping": last_ping, "last_seen": last_seen}, now)
            event_key = f"reachability:{site_name}:{hostname}"
            prev_ev_meta = existing_ev_json.get(event_key, {})
            is_synth_reach = bool(prev_ev_meta.get("synthetic")) or prev_ev_meta.get("source") == "synthetic_test"

            if is_online is True:
                proven_recovered_fps.add(_compute_alert_fingerprint(site_name, hostname, "reachability", "connectivity"))
            if is_reachable is True:
                proven_recovered_fps.add(_compute_alert_fingerprint(site_name, hostname, "reachability", "management_console"))

            if is_online is False:
                state = "OFFLINE"
            elif is_reachable is False:
                state = "MGT_UNREACHABLE"
            elif is_online is None or is_reachable is None:
                # Jamais mesuré / console jamais confirmée : ni alerte, ni résolution.
                state = "UNKNOWN"
            else:
                state = "ONLINE"

            # Un équipement d'inventaire jamais collecté (sans config, sans modèle, sans OS) et qui n'a jamais
            # été observé ONLINE ni injecté synthétiquement est une lacune d'inventaire (KnowledgeGap), pas une panne active.
            is_uncollected_stub = (
                not has_cfg
                and not model
                and not ios_ver
                and (role or "").lower() != "firewall"
                and not is_synth_reach
                and existing_states.get(event_key, (None,))[0] != "ONLINE"
            )

            ev_payload = {
                "ip": ip,
                "role": role,
                "is_online": is_online,
                "is_reachable": is_reachable,
                "source": prev_ev_meta.get("source", "ping_monitor"),
            }
            if is_synth_reach:
                ev_payload["synthetic"] = True
                ev_payload["scenario_id"] = prev_ev_meta.get("scenario_id")
                if prev_ev_meta.get("deterministic_dependency_proven"):
                    ev_payload["deterministic_dependency_proven"] = True

            prev_seq = existing_states.get(event_key, (None, None, 0))[2] or 0
            tr_reach = ev_engine.record_event(
                c,
                event_key=event_key,
                site=site_name,
                hostname=hostname,
                event_type="device_reachability",
                current_state=state,
                evidence=ev_payload,
                confidence=1.0,
                transition_time=now,
                existing_states=existing_states,
                deferred_updates=deferred_updates,
            )
            fp_reach = _compute_alert_fingerprint(site_name, hostname, "reachability", "connectivity")
            if tr_reach is not None and not is_uncollected_stub:
                dom_ev = build_event(
                    event_type="DeviceReachabilityChanged",
                    aggregate_type="device",
                    aggregate_id=hostname,
                    site=site_name,
                    occurred_at=now_str,
                    sequence=int(prev_seq) + 1,
                    payload={
                        "hostname": hostname,
                        "previous_state": tr_reach.get("previous_state"),
                        "current_state": state,
                        **ev_payload,
                    },
                )
                outbox_batch.append(dom_ev)
                transition_cause_by_fp[fp_reach] = (dom_ev.correlation_id, dom_ev.event_id)

            if state in ("OFFLINE", "MGT_UNREACHABLE"):
                in_maint, maint_until, maint_name = _check_maintenance(hostname)
                candidate = {
                    "finding_type": "reachability",
                    "hostname": hostname,
                    "target": "connectivity" if state == "OFFLINE" else "management_console",
                    "source_severity": "CRITICAL" if role in ("core", "distribution", "firewall") else "HIGH" if state == "OFFLINE" else "MEDIUM",
                    "is_active_outage": not is_uncollected_stub,
                    "is_knowledge_gap": is_uncollected_stub,
                    "in_maintenance_window": in_maint,
                    "evidence_state": "confirmed",
                }
                is_eligible, elig_reason, supp_reason = evaluate_alert_eligibility(candidate, site_ctx)
                if is_eligible or supp_reason in ("maintenance_window", "accepted_exception"):
                    blast = estimate_blast_radius(site_name, hostname, "connectivity", site_topo)
                    if preloaded_changes is None:
                        preloaded_changes = preload_site_recent_changes(c, site_name, now)
                    change_corr = check_recent_change_correlation(c, hostname, now, preloaded=preloaded_changes)
                    prio = compute_operational_priority(
                        source_severity=candidate["source_severity"],
                        device_role=role,
                        site_trust=trust_state,
                        evidence_confidence=1.0,
                        is_redundant=False,
                        blast_radius_scope=blast.get("scope_type", "local"),
                        persistence="persistent",
                        exploitability="confirmed",
                    )

                    fp = fp_reach
                    alert_ev_payload = {"ip": ip, "state": state, "source_command": "icmp_ping"}
                    if is_synth_reach:
                        alert_ev_payload["source"] = "synthetic_test"
                        alert_ev_payload["synthetic"] = True
                        alert_ev_payload["scenario_id"] = prev_ev_meta.get("scenario_id")
                        if prev_ev_meta.get("deterministic_dependency_proven"):
                            alert_ev_payload["deterministic_dependency_proven"] = True

                    evaluated_alerts.append({
                        "fingerprint": fp,
                        "site": site_name,
                        "device_hostname": hostname,
                        "device_role": role,
                        "finding_type": "reachability",
                        "target": "connectivity" if state == "OFFLINE" else "management_console",
                        "title": f"Équipement hors ligne : {hostname} ({role})" if state == "OFFLINE" else f"Console d'administration inaccessible : {hostname}",
                        "description": (
                            f"L'équipement {hostname} (IP {ip}) ne répond plus aux requêtes de connectivité ICMP (ping échoué)."
                            if state == "OFFLINE"
                            else f"L'équipement {hostname} (IP {ip}) est joignable au ping mais la console d'administration SSH/Telnet est inaccessible ou l'authentification est refusée."
                        ),
                        "source_severity": candidate["source_severity"],
                        "operational_priority": prio["level"],
                        "priority_score": prio["score"],
                        "priority_components": prio["components"],
                        "evidence_state": "confirmed",
                        "evidence_timestamp": now_str,
                        "evidence_freshness": "fresh",
                        "site_trust": trust_state,
                        "eligibility_reason": elig_reason,
                        "suppression_reason": supp_reason,
                        "suppression_note": f"Fenêtre de maintenance active ({maint_name})" if supp_reason == "maintenance_window" else None,
                        "suppressed_until": maint_until,
                        "blast_radius": blast,
                        "change_correlation": change_corr,
                        "evidence_payload": alert_ev_payload,
                    })

        # 2. Évaluation de la conformité (findings + transitions PASS->FAIL, FAIL->FAIL, FAIL->PASS, stale PASS->UNKNOWN)
        cur.execute(
            """SELECT pe.device_id, d.hostname, d.role, pe.policy_id, pe.state, pe.reason, pe.stale, pe.evaluated_at, pe.details
               FROM policy_evaluations pe
               JOIN devices d ON d.id = pe.device_id
               WHERE d.site = ?""",
            (site_name,),
        )
        pol_rows = cur.fetchall()
        for fr in pol_rows:
            dev_id, hostname, role, policy_id, pol_state, reason, is_stale, eval_at, details_raw = fr
            details_dict: Dict[str, Any] = {}
            if details_raw:
                try:
                    details_dict = json.loads(details_raw)
                except Exception:
                    details_dict = {}

            is_eval_stale = bool(is_stale)
            if not is_eval_stale and eval_at:
                try:
                    ev_dt = datetime.strptime(str(eval_at).split(".")[0], "%Y-%m-%d %H:%M:%S")
                    if (now - ev_dt).total_seconds() > 48 * 3600:
                        is_eval_stale = True
                except Exception:
                    pass

            comp_ek = f"compliance:{site_name}:{hostname}:{policy_id}"
            fp = _compute_alert_fingerprint(site_name, hostname, "compliance", policy_id)
            prev_comp_seq = existing_states.get(comp_ek, (None, None, 0))[2] or 0

            # Règle 16 obligatoire : un PASS sur preuve obsolète (> 48h) se dégrade en UNKNOWN
            if pol_state == "PASS" and is_eval_stale:
                effective_state = "UNKNOWN"
                c.execute(
                    "UPDATE policy_evaluations SET state = 'UNKNOWN', stale = 1 WHERE device_id = ? AND policy_id = ?",
                    (dev_id, policy_id),
                )
                tr_deg = ev_engine.record_event(
                    c,
                    event_key=comp_ek,
                    site=site_name,
                    hostname=hostname,
                    event_type="compliance_degradation",
                    current_state="UNKNOWN",
                    evidence={"policy_id": policy_id, "previous_state": "PASS", "stale": True, **details_dict},
                    confidence=0.5,
                    transition_time=now,
                    existing_states=existing_states,
                    deferred_updates=deferred_updates,
                )
                if tr_deg is not None:
                    stale_ev = build_event(
                        event_type="EvidenceBecameStale",
                        aggregate_type="evidence",
                        aggregate_id=f"{hostname}:{policy_id}",
                        site=site_name,
                        occurred_at=now_str,
                        sequence=int(prev_comp_seq) + 1,
                        payload={
                            "hostname": hostname,
                            "policy_id": policy_id,
                            "stale": True,
                            "current_state": "stale",
                            **details_dict,
                        },
                    )
                    comp_deg_ev = build_event(
                        event_type="ComplianceEvaluationChanged",
                        aggregate_type="compliance",
                        aggregate_id=f"{hostname}:{policy_id}",
                        site=site_name,
                        correlation_id=stale_ev.correlation_id,
                        causation_id=stale_ev.event_id,
                        occurred_at=now_str,
                        sequence=int(prev_comp_seq) + 1,
                        payload={
                            "hostname": hostname,
                            "policy_id": policy_id,
                            "previous_state": "PASS",
                            "current_state": "UNKNOWN",
                            "stale": True,
                            **details_dict,
                        },
                    )
                    outbox_batch.extend([stale_ev, comp_deg_ev])
                continue

            effective_state = pol_state
            if effective_state == "PASS" and not is_eval_stale:
                proven_recovered_fps.add(fp)

            if effective_state == "FAIL" or comp_ek in existing_states or details_dict.get("synthetic"):
                tr_comp = ev_engine.record_event(
                    c,
                    event_key=comp_ek,
                    site=site_name,
                    hostname=hostname,
                    event_type="compliance",
                    current_state=effective_state,
                    evidence={"policy_id": policy_id, "reason": reason, "stale": is_eval_stale, **details_dict},
                    confidence=0.5 if is_eval_stale else 1.0,
                    transition_time=now,
                    existing_states=existing_states,
                    deferred_updates=deferred_updates,
                )
                if tr_comp is not None:
                    dom_comp_ev = build_event(
                        event_type="ComplianceEvaluationChanged",
                        aggregate_type="compliance",
                        aggregate_id=f"{hostname}:{policy_id}",
                        site=site_name,
                        occurred_at=now_str,
                        sequence=int(prev_comp_seq) + 1,
                        payload={
                            "hostname": hostname,
                            "policy_id": policy_id,
                            "previous_state": tr_comp.get("previous_state"),
                            "current_state": effective_state,
                            "reason": reason,
                            "stale": is_eval_stale,
                            **details_dict,
                        },
                    )
                    outbox_batch.append(dom_comp_ev)
                    transition_cause_by_fp[fp] = (dom_comp_ev.correlation_id, dom_comp_ev.event_id)

            if effective_state != "FAIL":
                continue

            has_exception = (
                (policy_id, "device", hostname) in approved_exceptions
                or (policy_id, "site", site_name) in approved_exceptions
                or (policy_id, "fleet", "*") in approved_exceptions
            )
            in_maint, maint_until, maint_name = _check_maintenance(hostname)

            candidate = {
                "finding_type": "compliance",
                "hostname": hostname,
                "target": policy_id,
                "source_severity": "HIGH" if role in ("core", "distribution", "firewall") else "MEDIUM",
                "has_accepted_exception": has_exception,
                "in_maintenance_window": in_maint,
                "evidence_state": "stale" if is_eval_stale else "confirmed",
                "stale": is_eval_stale,
            }

            is_eligible, elig_reason, supp_reason = evaluate_alert_eligibility(candidate, site_ctx)
            if is_eligible or supp_reason in ("accepted_exception", "maintenance_window"):
                blast = estimate_blast_radius(site_name, hostname, policy_id, site_topo)
                if preloaded_changes is None:
                    preloaded_changes = preload_site_recent_changes(c, site_name, now)
                change_corr = check_recent_change_correlation(c, hostname, now, preloaded=preloaded_changes)
                prio = compute_operational_priority(
                    source_severity=candidate["source_severity"],
                    device_role=role,
                    site_trust=trust_state,
                    evidence_confidence=0.5 if is_eval_stale else 1.0,
                    is_redundant=True,
                    blast_radius_scope=blast.get("scope_type", "local"),
                    persistence="persistent",
                    exploitability="potential",
                )
                ev_payload_comp = {"policy_id": policy_id, "state": "FAIL", "reason": reason, "source_command": "compliance_audit"}
                if details_dict.get("synthetic"):
                    ev_payload_comp["source"] = "synthetic_test"
                    ev_payload_comp["synthetic"] = True
                    ev_payload_comp["scenario_id"] = details_dict.get("scenario_id")

                evaluated_alerts.append({
                    "fingerprint": fp,
                    "site": site_name,
                    "device_hostname": hostname,
                    "device_role": role,
                    "finding_type": "compliance",
                    "target": policy_id,
                    "title": f"Non-conformité politique {policy_id} sur {hostname}",
                    "description": reason or f"Échec de l'évaluation {policy_id}",
                    "source_severity": candidate["source_severity"],
                    "operational_priority": prio["level"],
                    "priority_score": prio["score"],
                    "priority_components": prio["components"],
                    "evidence_state": "stale" if is_eval_stale else "confirmed",
                    "evidence_timestamp": eval_at or now_str,
                    "evidence_freshness": "stale" if is_eval_stale else "fresh",
                    "site_trust": trust_state,
                    "eligibility_reason": elig_reason,
                    "suppression_reason": supp_reason,
                    "suppression_note": (
                        "Exception formellement approuvée"
                        if supp_reason == "accepted_exception"
                        else f"Fenêtre de maintenance active ({maint_name})"
                        if supp_reason == "maintenance_window"
                        else None
                    ),
                    "suppressed_until": maint_until if supp_reason == "maintenance_window" else None,
                    "blast_radius": blast,
                    "change_correlation": change_corr,
                    "evidence_payload": ev_payload_comp,
                })

        # 3. Évaluation combinée (1 requête UNION ALL) : Vulnérabilités confirmées + Observations synthétiques + Alertes L2/Observabilité
        try:
            cur.execute(
                """SELECT 'vuln' AS src, d.hostname, d.role, c.cve_id AS target, c.applicability AS st,
                          CASE WHEN c.cvss_score >= 9.0 THEN 'CRITICAL' WHEN c.cvss_score >= 7.0 THEN 'HIGH' ELSE 'MEDIUM' END AS sev,
                          c.description AS descr, 'confirmed' AS ev_st, 'fresh' AS ev_fr,
                          NULL AS ev_json, NULL AS obs_at,
                          NULL AS a_title, NULL AS a_remediation, NULL AS a_id, NULL AS a_type
                   FROM cve_findings c
                   JOIN devices d ON d.id = c.device_id
                   WHERE d.site = ? AND c.is_resolved = 0 AND c.applicability = 'confirmed'
                   UNION ALL
                   SELECT obs.observation_type AS src, obs.hostname, obs.device_role AS role, obs.target,
                          obs.current_state AS st, obs.severity AS sev, obs.previous_state AS descr,
                          obs.evidence_state AS ev_st, obs.evidence_freshness AS ev_fr,
                          obs.evidence_json AS ev_json, obs.observed_at AS obs_at,
                          NULL AS a_title, NULL AS a_remediation, NULL AS a_id, NULL AS a_type
                   FROM operational_synthetic_observations obs
                   WHERE obs.site = ?
                   UNION ALL
                   SELECT a.alert_type AS src, d.hostname, d.role,
                          CASE
                              WHEN a.alert_type = 'stp_uplinkfast_core' THEN 'stp_uplinkfast'
                              WHEN a.alert_type = 'stp_root_mismatch' THEN 'stp_root_bridge'
                              WHEN a.alert_type = 'stp_tcn_storm' THEN 'stp_tcn_storm'
                              WHEN a.alert_type = 'stp_port_blocked' THEN 'stp_port_blocked'
                              WHEN a.alert_type = 'interface_errors_cli' THEN 'interface_errors'
                              WHEN a.alert_type = 'link_buffer_exhaustion' THEN 'link_buffer_exhaustion'
                              WHEN a.alert_type = 'link_bottleneck_fastethernet' THEN 'link_bottleneck_fastethernet'
                              WHEN a.alert_type = 'link_saturation_critical' THEN 'link_saturation'
                              WHEN a.alert_type = 'link_hardware_degradation' THEN 'link_hardware_degradation'
                              WHEN a.alert_type = 'link_duplex_mismatch' THEN 'link_duplex_mismatch'
                              WHEN a.alert_type = 'rogue_l2_device_detected' THEN 'rogue_l2_device'
                              ELSE a.alert_type
                          END AS target,
                          'ACTIVE' AS st,
                          CASE WHEN a.severity IN ('CRITIQUE', 'CRITICAL') THEN 'CRITICAL'
                               WHEN a.severity IN ('HAUTE', 'HIGH') THEN 'HIGH'
                               ELSE 'MEDIUM' END AS sev,
                          a.description AS descr,
                          'confirmed' AS ev_st, 'fresh' AS ev_fr,
                          NULL AS ev_json, a.created_at AS obs_at,
                          a.title AS a_title, a.remediation AS a_remediation, CAST(a.id AS TEXT) AS a_id, a.alert_type AS a_type
                   FROM alerts a
                   JOIN devices d ON d.id = a.device_id
                   WHERE d.site = ? AND a.is_acked = 0
                     AND a.alert_type IN (
                         'stp_uplinkfast_core', 'stp_root_mismatch', 'stp_tcn_storm', 'stp_port_blocked',
                         'interface_errors_cli', 'link_buffer_exhaustion', 'link_bottleneck_fastethernet',
                         'link_saturation_critical', 'link_hardware_degradation', 'link_duplex_mismatch',
                         'rogue_l2_device_detected'
                     )""",
                (site_name, site_name, site_name),
            )
            extra_rows = cur.fetchall()
        except sqlite3.OperationalError:
            extra_rows = []

        for er in extra_rows:
            (
                src_kind, hname, drole, target, cur_st, sev_str, descr,
                ev_st, ev_fr, ev_j_raw, obs_at, a_title, a_remed, a_id, a_type,
            ) = er
            drole = drole or dev_role_by_host.get(hname, "access")
            ev_meta: Dict[str, Any] = {}
            if ev_j_raw:
                try:
                    ev_meta = json.loads(ev_j_raw)
                except Exception:
                    ev_meta = {}
            elif a_id is not None or a_type is not None:
                ev_meta = {
                    "title": a_title,
                    "remediation": a_remed,
                    "alert_id": int(a_id) if a_id is not None else None,
                    "alert_type": a_type,
                }

            if src_kind == "vuln":
                vek = f"vulnerability:{site_name}:{hname}:{target}"
                prev_v_seq = existing_states.get(vek, (None, None, 0))[2] or 0
                tr_vuln = ev_engine.record_event(
                    c,
                    event_key=vek,
                    site=site_name,
                    hostname=hname,
                    event_type="vulnerability",
                    current_state=cur_st,
                    evidence={"cve_id": target, "applicability": cur_st, **ev_meta},
                    confidence=0.95,
                    transition_time=now,
                    existing_states=existing_states,
                    deferred_updates=deferred_updates,
                )
                fp = _compute_alert_fingerprint(site_name, hname or "SITE", "vulnerability", target)
                if tr_vuln is not None:
                    dom_v_ev = build_event(
                        event_type="VulnerabilityApplicabilityChanged",
                        aggregate_type="vulnerability",
                        aggregate_id=f"{hname}:{target}",
                        site=site_name,
                        occurred_at=now_str,
                        sequence=int(prev_v_seq) + 1,
                        payload={
                            "hostname": hname,
                            "cve_id": target,
                            "previous_state": tr_vuln.get("previous_state"),
                            "current_state": cur_st,
                            "applicability": cur_st,
                            **ev_meta,
                        },
                    )
                    outbox_batch.append(dom_v_ev)
                    transition_cause_by_fp[fp] = (dom_v_ev.correlation_id, dom_v_ev.event_id)

                in_maint, maint_until, maint_name = _check_maintenance(hname)
                cand = {
                    "finding_type": "vulnerability",
                    "hostname": hname,
                    "target": target,
                    "applicability_state": cur_st,
                    "source_severity": sev_str,
                    "in_maintenance_window": in_maint,
                    "evidence_state": "confirmed",
                }
                is_elig, elig_r, supp_r = evaluate_alert_eligibility(cand, site_ctx)
                if is_elig or supp_r == "maintenance_window":
                    blast = estimate_blast_radius(site_name, hname, target, site_topo)
                    prio = compute_operational_priority(
                        source_severity=sev_str,
                        device_role=drole,
                        site_trust=trust_state,
                        evidence_confidence=0.95,
                        is_redundant=True,
                        blast_radius_scope=blast.get("scope_type", "local"),
                        persistence="persistent",
                        exploitability="confirmed",
                    )
                    evaluated_alerts.append({
                        "fingerprint": fp,
                        "site": site_name,
                        "device_hostname": hname,
                        "device_role": drole,
                        "finding_type": "vulnerability",
                        "target": target,
                        "title": f"Vulnérabilité confirmée {target} sur {hname}",
                        "description": descr or f"Exposition CVE confirmée : {target}",
                        "source_severity": sev_str,
                        "operational_priority": prio["level"],
                        "priority_score": prio["score"],
                        "priority_components": prio["components"],
                        "evidence_state": "confirmed",
                        "evidence_timestamp": obs_at or now_str,
                        "evidence_freshness": "fresh",
                        "site_trust": trust_state,
                        "eligibility_reason": elig_r,
                        "suppression_reason": supp_r,
                        "suppression_note": f"Fenêtre de maintenance active ({maint_name})" if supp_r == "maintenance_window" else None,
                        "suppressed_until": maint_until,
                        "blast_radius": blast,
                        "change_correlation": {"possible_recent_change_correlation": False},
                        "evidence_payload": {"cve_id": target, "applicability": cur_st, **ev_meta},
                    })
            else:
                # interface_status, neighbor_state, wan_state
                ek = f"{src_kind}:{site_name}:{hname or 'SITE'}:{target}"
                prev_ex_seq = existing_states.get(ek, (None, None, 0))[2] or 0
                ev_type = "link_state" if src_kind == "interface_status" else src_kind
                tr_extra = ev_engine.record_event(
                    c,
                    event_key=ek,
                    site=site_name,
                    hostname=hname,
                    event_type=ev_type,
                    current_state=cur_st,
                    evidence=ev_meta,
                    confidence=1.0 if ev_fr == "fresh" else 0.5,
                    transition_time=now,
                    existing_states=existing_states,
                    deferred_updates=deferred_updates,
                )
                fp = _compute_alert_fingerprint(site_name, hname or "SITE", src_kind, target)
                if tr_extra is not None:
                    mapped_ev_type = (
                        "InterfaceStateChanged"
                        if src_kind == "interface_status"
                        else "NeighborChanged"
                        if src_kind == "neighbor_state"
                        else "TopologyChanged"
                    )
                    dom_ex_ev = build_event(
                        event_type=mapped_ev_type,
                        aggregate_id=f"{hname or site_name}:{target}",
                        site=site_name,
                        occurred_at=now_str,
                        sequence=int(prev_ex_seq) + 1,
                        payload={
                            "hostname": hname,
                            "target": target,
                            "previous_state": tr_extra.get("previous_state"),
                            "current_state": cur_st,
                            **ev_meta,
                        },
                    )
                    outbox_batch.append(dom_ex_ev)
                    transition_cause_by_fp[fp] = (dom_ex_ev.correlation_id, dom_ex_ev.event_id)

                if cur_st.upper() in ("UP", "PRESENT", "HEALTHY", "OK", "ONLINE"):
                    proven_recovered_fps.add(fp)
                    continue
                if cur_st.upper() in ("UNKNOWN", "EVIDENCE_MISSING"):
                    continue

                in_maint, maint_until, maint_name = _check_maintenance(hname)
                cand = {
                    "finding_type": src_kind,
                    "hostname": hname,
                    "target": target,
                    "source_severity": sev_str or "MEDIUM",
                    "in_maintenance_window": in_maint,
                    "evidence_state": ev_st or "confirmed",
                    "is_active_outage": cur_st.upper() in ("DOWN", "MISSING", "DEGRADED"),
                }
                is_elig, elig_r, supp_r = evaluate_alert_eligibility(cand, site_ctx)
                if is_elig or supp_r == "maintenance_window":
                    blast = estimate_blast_radius(site_name, hname, target, site_topo)
                    prio = compute_operational_priority(
                        source_severity=sev_str or "MEDIUM",
                        device_role=drole,
                        site_trust=trust_state,
                        evidence_confidence=1.0 if ev_fr == "fresh" else 0.5,
                        is_redundant=False,
                        blast_radius_scope=blast.get("scope_type", "local"),
                        persistence="persistent",
                        exploitability="confirmed",
                    )
                    evaluated_alerts.append({
                        "fingerprint": fp,
                        "site": site_name,
                        "device_hostname": hname,
                        "device_role": drole,
                        "finding_type": src_kind,
                        "target": target,
                        "title": ev_meta.get("title") or f"Anomalie {src_kind} ({target} -> {cur_st}) sur {hname or site_name}",
                        "description": descr or ev_meta.get("summary") or f"Transition {descr or 'OK'} -> {cur_st} sur {target}",
                        "source_severity": sev_str or "MEDIUM",
                        "operational_priority": prio["level"],
                        "priority_score": prio["score"],
                        "priority_components": prio["components"],
                        "evidence_state": ev_st or "confirmed",
                        "evidence_timestamp": obs_at or now_str,
                        "evidence_freshness": ev_fr or "fresh",
                        "site_trust": trust_state,
                        "eligibility_reason": elig_r,
                        "suppression_reason": supp_r,
                        "suppression_note": f"Fenêtre de maintenance active ({maint_name})" if supp_r == "maintenance_window" else None,
                        "suppressed_until": maint_until,
                        "blast_radius": blast,
                        "change_correlation": {"possible_recent_change_correlation": False},
                        "evidence_payload": ev_meta,
                    })

        # Mise à jour groupée en une seule requête des états d'entités inchangés
        if deferred_updates:
            case_parts = []
            case_params: List[Any] = [now_str]
            keys = []
            for _ts_val, ev_j, ek in deferred_updates:
                case_parts.append("WHEN ? THEN ?")
                case_params.extend([ek, ev_j])
                keys.append(ek)
            marks = ",".join("?" for _ in keys)
            cur.execute(
                f"UPDATE operational_entity_states "
                f"SET last_observed_at = ?, observation_count = observation_count + 1, "
                f"evidence_json = CASE entity_key {' '.join(case_parts)} ELSE evidence_json END "
                f"WHERE entity_key IN ({marks})",
                case_params + keys,
            )

        # Dédoublonnage et persistance des alertes dans operational_alerts (préchargement en lot)
        persisted_alerts: List[Dict[str, Any]] = []
        existing_by_fp: Dict[str, Any] = {}
        cur.execute(
            """SELECT fingerprint, id, status, occurrence_count, first_seen, acknowledged_at, acknowledged_by,
                      resolved_at, resolved_by, resolution_reason, suppression_reason, suppressed_until,
                      device_hostname, device_role, finding_type, target, title, description,
                      source_severity, operational_priority, priority_score, priority_components_json,
                      evidence_state, evidence_timestamp, evidence_freshness, site_trust, eligibility_reason,
                      blast_radius_json, change_correlation_json, evidence_payload_json
               FROM operational_alerts WHERE site = ?""",
            (site_name,),
        )
        for row in cur.fetchall():
            existing_by_fp[row[0]] = row[1:]

        evaluated_fps = {a["fingerprint"] for a in evaluated_alerts}

        for a in evaluated_alerts:
            fp = a["fingerprint"]
            existing = existing_by_fp.get(fp)
            corr_cause = transition_cause_by_fp.get(fp)
            corr_id = corr_cause[0] if corr_cause else None
            caus_id = corr_cause[1] if corr_cause else None

            if existing:
                (
                    a_id, prev_status, prev_count, f_seen, ack_at, ack_by,
                    res_at, res_by, res_reason, prev_supp_reason, prev_supp_until,
                    *_rest,
                ) = existing

                alert_ev_type: Optional[str] = None
                if prev_status == "RESOLVED":
                    new_status = "REOPENED"
                    alert_ev_type = "AlertReopened"
                    _log_audit_entry(c, "alert", a_id, "reopen", "system", "RESOLVED", "REOPENED", "Réapparition du constat lors de la collecte", None)
                elif a["suppression_reason"]:
                    new_status = "SUPPRESSED"
                    if prev_status != "SUPPRESSED":
                        alert_ev_type = "AlertSuppressed"
                        _log_audit_entry(c, "alert", a_id, "suppress", "system", prev_status, "SUPPRESSED", a["suppression_reason"], a.get("suppression_note"))
                elif prev_status == "SUPPRESSED" and not a["suppression_reason"]:
                    # Règles 12 & 13 : si la fenêtre de maintenance ou l'exception a expiré et le problème persiste,
                    # l'éligibilité est recalculée et l'alerte existante redevient OPEN (sans créer de doublon).
                    still_manually_suppressed = bool(prev_supp_until and prev_supp_until >= now_str and prev_supp_reason not in ("maintenance_window", "accepted_exception"))
                    if still_manually_suppressed:
                        new_status = "SUPPRESSED"
                        a["suppression_reason"] = prev_supp_reason
                    else:
                        new_status = "OPEN"
                        alert_ev_type = "AlertReopened"
                        _log_audit_entry(
                            c, "alert", a_id, "unsuppress", "system", "SUPPRESSED", "OPEN",
                            f"Expiration de {prev_supp_reason or 'suppression'} : problème toujours actif, éligibilité réévaluée",
                            None,
                        )
                else:
                    new_status = prev_status

                c.execute(
                    """UPDATE operational_alerts
                       SET last_seen = ?, occurrence_count = occurrence_count + 1,
                           operational_priority = ?, priority_score = ?, priority_components_json = ?,
                           evidence_state = ?, evidence_freshness = ?, status = ?,
                           suppression_reason = ?, suppression_note = ?, suppressed_until = ?,
                           blast_radius_json = ?, change_correlation_json = ?,
                           evidence_payload_json = ?, updated_at = ?
                       WHERE id = ?""",
                    (
                        now_str, a["operational_priority"], a["priority_score"], json.dumps(a["priority_components"]),
                        a["evidence_state"], a["evidence_freshness"], new_status,
                        a["suppression_reason"], a.get("suppression_note"), a.get("suppressed_until"),
                        json.dumps(a["blast_radius"]), json.dumps(a["change_correlation"]),
                        json.dumps(a["evidence_payload"]), now_str, a_id,
                    ),
                )
                if alert_ev_type is not None:
                    outbox_batch.append(
                        build_event(
                            event_type=alert_ev_type,
                            aggregate_type="alert",
                            aggregate_id=a_id,
                            site=site_name,
                            correlation_id=corr_id,
                            causation_id=caus_id,
                            occurred_at=now_str,
                            sequence=int(prev_count or 0) + 1,
                            payload={
                                "alert_id": a_id,
                                "fingerprint": fp,
                                "site": site_name,
                                "device_hostname": a["device_hostname"],
                                "finding_type": a["finding_type"],
                                "target": a["target"],
                                "previous_state": prev_status,
                                "current_state": new_status,
                                "suppression_reason": a.get("suppression_reason"),
                                **a.get("evidence_payload", {}),
                            },
                        )
                    )
                a["id"] = a_id
                a["status"] = new_status
                a["occurrence_count"] = prev_count + 1
                a["first_seen"] = f_seen
                a["acknowledged_at"] = ack_at
                a["acknowledged_by"] = ack_by
                persisted_alerts.append(a)
            else:
                a_id = f"ALT-{site_name[:4].upper()}-{fp[:8].upper()}"
                status = "SUPPRESSED" if a["suppression_reason"] else "OPEN"
                c.execute(
                    """INSERT INTO operational_alerts
                       (id, fingerprint, site, device_hostname, device_role, finding_type, target,
                        title, description, source_severity, operational_priority, priority_score,
                        priority_components_json, status, evidence_state, evidence_timestamp, evidence_freshness,
                        site_trust, eligibility_reason, suppression_reason, suppression_note, suppressed_until,
                        first_seen, last_seen, occurrence_count, blast_radius_json, change_correlation_json,
                        evidence_payload_json, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)""",
                    (
                        a_id, fp, a["site"], a["device_hostname"], a["device_role"], a["finding_type"], a["target"],
                        a["title"], a["description"], a["source_severity"], a["operational_priority"], a["priority_score"],
                        json.dumps(a["priority_components"]), status, a["evidence_state"], a["evidence_timestamp"],
                        a["evidence_freshness"], a["site_trust"], a["eligibility_reason"], a["suppression_reason"],
                        a.get("suppression_note"), a.get("suppressed_until"), now_str, now_str, json.dumps(a["blast_radius"]),
                        json.dumps(a["change_correlation"]), json.dumps(a["evidence_payload"]), now_str, now_str,
                    ),
                )
                _log_audit_entry(c, "alert", a_id, "create", "system", None, status, a["eligibility_reason"], None)
                outbox_batch.append(
                    build_event(
                        event_type="AlertSuppressed" if status == "SUPPRESSED" else "AlertOpened",
                        aggregate_type="alert",
                        aggregate_id=a_id,
                        site=site_name,
                        correlation_id=corr_id,
                        causation_id=caus_id,
                        occurred_at=now_str,
                        sequence=1,
                        payload={
                            "alert_id": a_id,
                            "fingerprint": fp,
                            "site": site_name,
                            "device_hostname": a["device_hostname"],
                            "finding_type": a["finding_type"],
                            "target": a["target"],
                            "previous_state": None,
                            "current_state": status,
                            "operational_priority": a["operational_priority"],
                            "suppression_reason": a.get("suppression_reason"),
                            **a.get("evidence_payload", {}),
                        },
                    )
                )
                a["id"] = a_id
                a["status"] = status
                a["occurrence_count"] = 1
                a["first_seen"] = now_str
                persisted_alerts.append(a)

        # Règle 14 : L'absence ou le vieillissement de preuve n'est JAMAIS une résolution automatique.
        # Si une alerte était OPEN/REOPENED/ACKNOWLEDGED et n'a pas de preuve explicite de rétablissement,
        # elle conserve son statut ouvert avec evidence_state = 'evidence_missing'.
        for fp, ex in existing_by_fp.items():
            if fp in evaluated_fps:
                continue
            (
                a_id, prev_status, prev_count, f_seen, ack_at, ack_by,
                res_at, res_by, res_reason, prev_supp_reason, prev_supp_until,
                d_host, d_role, f_type, target, title, descr,
                src_sev, op_prio, prio_sc, prio_comp_j,
                ev_st, ev_ts, ev_fr, s_trust, elig_r,
                blast_j, chg_j, ev_pay_j,
            ) = ex
            if prev_status not in ("OPEN", "REOPENED", "ACKNOWLEDGED"):
                continue
            # Alertes issues d'un AUTRE producteur canonique (WAN, adaptateur historique) : leur preuve n'est
            # pas réévaluée ici ; l'absence de réévaluation n'est pas une perte de preuve.
            if f_type == "wan_link" or str(fp).startswith("legacy-"):
                continue
            # GAP-004 : aucune suppression silencieuse d'historique par nom d'hôte. Les données
            # d'inventaire invalides connues se corrigent par la procédure de réparation explicite,
            # idempotente et auditée : backend/scripts/repair_operational_stub_history.py
            # (sur copie jetable), jamais dans l'évaluation courante.
            if fp in proven_recovered_fps:
                c.execute(
                    """UPDATE operational_alerts
                       SET evidence_state = 'confirmed', evidence_freshness = 'fresh', updated_at = ?
                       WHERE id = ?""",
                    (now_str, a_id),
                )
                continue

            c.execute(
                """UPDATE operational_alerts
                   SET evidence_state = 'evidence_missing', evidence_freshness = 'missing', updated_at = ?
                   WHERE id = ?""",
                (now_str, a_id),
            )
            if ev_st != "evidence_missing":
                outbox_batch.append(
                    build_event(
                        event_type="EvidenceBecameStale",
                        aggregate_type="evidence",
                        aggregate_id=a_id,
                        site=site_name,
                        occurred_at=now_str,
                        sequence=int(prev_count or 1) + 1,
                        payload={
                            "alert_id": a_id,
                            "device_hostname": d_host,
                            "finding_type": f_type,
                            "target": target,
                            "previous_state": ev_st,
                            "current_state": "evidence_missing",
                            "stale": True,
                        },
                    )
                )
            persisted_alerts.append({
                "id": a_id,
                "fingerprint": fp,
                "site": site_name,
                "device_hostname": d_host,
                "device_role": d_role,
                "finding_type": f_type,
                "target": target,
                "title": title,
                "description": descr,
                "source_severity": src_sev,
                "operational_priority": op_prio,
                "priority_score": prio_sc,
                "priority_components": json.loads(prio_comp_j) if prio_comp_j else {},
                "status": prev_status,
                "evidence_state": "evidence_missing",
                "evidence_timestamp": ev_ts,
                "evidence_freshness": "missing",
                "site_trust": s_trust,
                "eligibility_reason": elig_r,
                "suppression_reason": prev_supp_reason,
                "first_seen": f_seen,
                "last_seen": now_str,
                "occurrence_count": prev_count,
                "acknowledged_at": ack_at,
                "acknowledged_by": ack_by,
                "blast_radius": json.loads(blast_j) if blast_j else {},
                "change_correlation": json.loads(chg_j) if chg_j else {},
                "evidence_payload": json.loads(ev_pay_j) if ev_pay_j else {},
            })

        # 4. Corrélation d'incidents
        recent_evs = ev_engine.list_events(c, site=site_name, limit=50)
        # Alertes WAN canoniques actives du site (produites par operational/wan.py) : elles forment l'incident WAN.
        from naica.operational import queries as _qw
        _wan_alerts = _qw.list_alerts(_qw.ACTIVE_STATUSES, site=site_name, finding_type="wan_link", limit=500)
        cur.execute("SELECT COUNT(*) FROM operational_entity_states WHERE entity_key LIKE ? AND last_state != 'UNKNOWN'",
                    (f"wan:{site_name}:%",))
        _known_links = cur.fetchone()[0] or None
        incidents = correlate_site_alerts(site_name, persisted_alerts + _wan_alerts, site_topo, recent_evs,
                                          site_trust=trust_state, wan_known_links=_known_links)
        active_inc_ids = {inc["id"] for inc in incidents}

        # GAP-004 : un incident dont la corrélation disparaît n'est JAMAIS supprimé. Il transite
        # OPEN -> RESOLVED (raison, horodatage, acteur système, audit, événement) et reste consultable.
        cur.execute("SELECT id, status FROM operational_incidents WHERE site = ?", (site_name,))
        existing_inc_status = {r[0]: r[1] for r in cur.fetchall()}
        existing_open_inc_ids = {i for i, st in existing_inc_status.items() if st == "OPEN"}
        for old_inc_id in sorted(existing_open_inc_ids - active_inc_ids):
            c.execute(
                """UPDATE operational_incidents
                   SET status = 'RESOLVED', resolved_at = ?, updated_at = ?,
                       resolution_reason = 'condition_cleared',
                       resolution_summary = ?
                   WHERE id = ? AND status = 'OPEN'""",
                (now_str, now_str,
                 "La corrélation n'est plus produite par l'évaluation courante (condition disparue). "
                 "Transition automatique par le système ; l'historique est conservé.",
                 old_inc_id),
            )
            _log_audit_entry(c, "incident", old_inc_id, "resolve_incident", "system", "OPEN", "RESOLVED",
                             "condition_cleared", "Corrélation disparue lors de l'évaluation opérationnelle")
            c.execute(
                """INSERT INTO incident_timeline
                   (incident_id, timestamp, source, event, state_transition, evidence, confidence)
                   VALUES (?, ?, 'system', ?, 'OPEN -> RESOLVED', ?, 1.0)
                   ON CONFLICT DO NOTHING""",
                (old_inc_id, now_str, "Incident résolu : condition disparue",
                 "Corrélation absente de l'évaluation courante"),
            )
            outbox_batch.append(
                build_event(
                    event_type="IncidentResolved",
                    aggregate_type="incident",
                    aggregate_id=old_inc_id,
                    site=site_name,
                    occurred_at=now_str,
                    sequence=1,
                    payload={
                        "incident_id": old_inc_id,
                        "site": site_name,
                        "previous_state": "OPEN",
                        "current_state": "RESOLVED",
                        "resolved_by": "system",
                        "resolution_reason": "condition_cleared",
                        "verification_source": "persisted_evidence",
                    },
                )
            )

        # Persistance des incidents dans operational_incidents
        for inc in incidents:
            prev_inc_status = existing_inc_status.get(inc["id"])
            if prev_inc_status == "RESOLVED":
                # Réapparition : même identifiant (dédoublonnage) -> ré-ouverture auditée, pas un nouvel incident.
                _log_audit_entry(c, "incident", inc["id"], "reopen_incident", "system", "RESOLVED", "OPEN",
                                 "condition_reappeared", "Réapparition de la corrélation lors de l'évaluation")
                c.execute(
                    """INSERT INTO incident_timeline
                       (incident_id, timestamp, source, event, state_transition, evidence, confidence)
                       VALUES (?, ?, 'system', ?, 'RESOLVED -> OPEN', ?, 1.0)
                       ON CONFLICT DO NOTHING""",
                    (inc["id"], now_str, "Incident ré-ouvert : condition réapparue",
                     "Corrélation de nouveau produite par l'évaluation courante"),
                )
                outbox_batch.append(
                    build_event(
                        event_type="IncidentUpdated",
                        aggregate_type="incident",
                        aggregate_id=inc["id"],
                        site=site_name,
                        occurred_at=now_str,
                        sequence=1,
                        payload={
                            "incident_id": inc["id"],
                            "site": site_name,
                            "action": "REOPENED",
                            "previous_state": "RESOLVED",
                            "current_state": "OPEN",
                            "actor": "system",
                            "reason": "condition_reappeared",
                        },
                    )
                )
            if prev_inc_status is None:
                outbox_batch.append(
                    build_event(
                        event_type="IncidentOpened",
                        aggregate_type="incident",
                        aggregate_id=inc["id"],
                        site=site_name,
                        occurred_at=now_str,
                        sequence=1,
                        payload={
                            "incident_id": inc["id"],
                            "site": site_name,
                            "title": inc["title"],
                            "kind": inc["kind"],
                            "status": inc["status"],
                            "severity": inc["severity"],
                            "primary_device": inc.get("primary_device"),
                            "correlation_state": inc.get("correlation_state", "candidate"),
                            "correlation_confidence": inc.get("correlation_confidence", 0.5),
                            "alerts": inc.get("alerts", []),
                        },
                    )
                )
            try:
                c.execute(
                    # UPSERT (et non REPLACE) : REPLACE supprimerait la ligne et, via ON DELETE CASCADE,
                    # la chronologie et les corrélations de l'incident (perte d'historique, GAP-004).
                    """INSERT INTO operational_incidents
                       (id, incident_number, site, title, kind, status, severity, priority_score, primary_device,
                        created_at, updated_at, scope_json, llm_summary,
                        correlation_state, correlation_confidence, correlation_reason, root_cause, root_cause_state)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(id) DO UPDATE SET
                           incident_number = excluded.incident_number, site = excluded.site,
                           title = excluded.title, kind = excluded.kind, status = excluded.status,
                           severity = excluded.severity, priority_score = excluded.priority_score,
                           primary_device = excluded.primary_device, updated_at = excluded.updated_at,
                           scope_json = excluded.scope_json, llm_summary = excluded.llm_summary,
                           correlation_state = excluded.correlation_state,
                           correlation_confidence = excluded.correlation_confidence,
                           correlation_reason = excluded.correlation_reason,
                           root_cause = excluded.root_cause, root_cause_state = excluded.root_cause_state,
                           resolved_at = NULL, resolution_reason = NULL, resolution_summary = NULL""",
                    (
                        inc["id"], inc["incident_number"], inc["site"], inc["title"], inc["kind"],
                        inc["status"], inc["severity"], inc["priority_score"], inc.get("primary_device"),
                        inc["created_at"], inc["updated_at"], json.dumps(inc["scope"]), inc.get("llm_summary"),
                        inc.get("correlation_state", "candidate"),
                        inc.get("correlation_confidence", 0.5),
                        inc.get("correlation_reason"),
                        inc.get("root_cause"),
                        inc.get("root_cause_state", "unproven"),
                    ),
                )
            except sqlite3.OperationalError:
                c.execute(
                    """INSERT INTO operational_incidents
                       (id, incident_number, site, title, kind, status, severity, priority_score, primary_device,
                        created_at, updated_at, scope_json, llm_summary)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(id) DO UPDATE SET
                           title = excluded.title, kind = excluded.kind, status = excluded.status,
                           severity = excluded.severity, priority_score = excluded.priority_score,
                           primary_device = excluded.primary_device, updated_at = excluded.updated_at,
                           scope_json = excluded.scope_json, llm_summary = excluded.llm_summary,
                           resolved_at = NULL, resolution_reason = NULL, resolution_summary = NULL""",
                    (
                        inc["id"], inc["incident_number"], inc["site"], inc["title"], inc["kind"],
                        inc["status"], inc["severity"], inc["priority_score"], inc.get("primary_device"),
                        inc["created_at"], inc["updated_at"], json.dumps(inc["scope"]), inc.get("llm_summary"),
                    ),
                )
            # Persister les corrélations
            for alt_id in inc.get("alerts", []):
                try:
                    c.execute(
                        """INSERT INTO alert_incident_correlations
                           (incident_id, alert_id, correlated_at, correlation_rule,
                            correlation_state, correlation_confidence, correlation_reason)
                           VALUES (?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(incident_id, alert_id) DO UPDATE SET
                               correlated_at = excluded.correlated_at,
                               correlation_rule = excluded.correlation_rule,
                               correlation_state = excluded.correlation_state,
                               correlation_confidence = excluded.correlation_confidence,
                               correlation_reason = excluded.correlation_reason""",
                        (
                            inc["id"], alt_id, now_str, inc["kind"],
                            inc.get("correlation_state", "candidate"),
                            inc.get("correlation_confidence", 0.5),
                            inc.get("correlation_reason"),
                        ),
                    )
                except sqlite3.OperationalError:
                    c.execute(
                        """INSERT INTO alert_incident_correlations
                           (incident_id, alert_id, correlated_at, correlation_rule)
                           VALUES (?, ?, ?, ?)
                           ON CONFLICT DO NOTHING""",
                        (inc["id"], alt_id, now_str, inc["kind"]),
                    )
            # Persister la timeline
            for item in inc.get("timeline", []):
                c.execute(
                    """INSERT INTO incident_timeline
                       (incident_id, timestamp, source, event, state_transition, evidence, confidence)
                       VALUES (?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT DO NOTHING""",
                    (
                        inc["id"], item["timestamp"], item["source"], item["event"],
                        item["state_transition"], item["evidence"], item.get("confidence", 1.0),
                    ),
                )

        if outbox_batch:
            try:
                c.executemany(
                    """INSERT INTO assurance_outbox (
                           event_id, event_type, aggregate_type, aggregate_id, site,
                           correlation_id, causation_id, sequence_num,
                           payload_json, metadata_json, occurred_at, recorded_at,
                           published_at, processing_status, retry_count, schema_version
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'pending', 0, ?)
                       ON CONFLICT DO NOTHING""",
                    [
                        (
                            ev.event_id,
                            ev.event_type,
                            ev.aggregate_type,
                            ev.aggregate_id,
                            ev.site,
                            ev.correlation_id,
                            ev.causation_id,
                            ev.sequence,
                            json.dumps(ev.payload, ensure_ascii=False, sort_keys=True),
                            json.dumps(ev.metadata, ensure_ascii=False, sort_keys=True),
                            ev.occurred_at,
                            ev.recorded_at,
                            ev.schema_version,
                        )
                        for ev in outbox_batch
                    ],
                )
            except sqlite3.OperationalError as exc:
                if "no such table: assurance_outbox" not in str(exc):
                    raise

        c.commit()

        # Exposition du site = LECTURE du modèle canonique (même requête que /alertes, l'Overview et les
        # rapports) : une alerte persistée est visible partout, y compris celles d'autres producteurs
        # (WAN, adaptateur historique) et celles dont la condition a disparu mais qui attendent une résolution.
        from naica.operational import queries as _q
        _site_rows = _q.list_alerts(None, site=site_name, limit=5000)
        open_alerts = [a for a in _site_rows if a["status"] in _q.OPEN_STATUSES]
        acknowledged_alerts = [a for a in _site_rows if a["status"] == "ACKNOWLEDGED"]
        suppressed_alerts = [a for a in _site_rows if a["status"] == "SUPPRESSED"]

        # Récemment résolus (sur les 7 derniers jours)
        cur.execute(
            """SELECT id, title, finding_type, target, resolution_reason, resolved_at, resolved_by, device_hostname
               FROM operational_alerts
               WHERE site = ? AND status = 'RESOLVED' AND resolved_at >= ?
               ORDER BY resolved_at DESC LIMIT 20""",
            (site_name, _local_since_7d()),
        )
        resolved_rows = cur.fetchall()
        recently_resolved = [
            {
                "id": r[0], "title": r[1], "finding_type": r[2], "target": r[3],
                "resolution_reason": r[4], "resolved_at": r[5], "resolved_by": r[6], "device_hostname": r[7],
            }
            for r in resolved_rows
        ]

        cur.execute(
            """SELECT id, title, kind, resolution_reason, resolved_at, primary_device
               FROM operational_incidents
               WHERE site = ? AND status = 'RESOLVED' AND resolved_at >= ?
               ORDER BY resolved_at DESC LIMIT 20""",
            (site_name, _local_since_7d()),
        )
        recently_resolved_incidents = [
            {"id": r[0], "title": r[1], "kind": r[2], "resolution_reason": r[3],
             "resolved_at": r[4], "primary_device": r[5]}
            for r in cur.fetchall()
        ]

        campus_topology_state = (
            "insufficient_knowledge"
            if trust_state == "LIMITED" and governing_cov < 50 and not any(a.get("finding_type") == "reachability" for a in open_alerts)
            else "observed"
        )

        result = {
            "site": site_name,
            "trust_state": trust_state,
            "governing_coverage": governing_cov,
            "campus_topology_state": campus_topology_state,
            "open_alerts": open_alerts,
            "acknowledged_alerts": acknowledged_alerts,
            "active_incidents": incidents,
            "recently_resolved": recently_resolved,
            "recently_resolved_incidents": recently_resolved_incidents,
            "suppressed": suppressed_alerts,
            "summary": {
                "open_alerts_count": len(open_alerts),
                "acknowledged_alerts_count": len(acknowledged_alerts),
                "active_incidents_count": len(incidents),
                "critical_alerts_count": sum(1 for a in open_alerts if a.get("operational_priority") == "CRITICAL"),
                "suppressed_count": len(suppressed_alerts),
                "recently_resolved_count": len(recently_resolved),
                "recently_resolved_incidents_count": len(recently_resolved_incidents),
            },
        }

        _OPS_CACHE[cache_key] = (time.time(), result)
        try:  # dernier résultat persistant : les GET le relisent sans réévaluer
            result["evaluated_at"] = now_str
            c.execute(
                """INSERT INTO operational_site_snapshots (site, evaluated_at, payload_json)
                   VALUES (?, ?, ?)
                   ON CONFLICT(site) DO UPDATE SET
                       evaluated_at = excluded.evaluated_at,
                       payload_json = excluded.payload_json""",
                (site_name, now_str, json.dumps(result, ensure_ascii=False, default=str)),
            )
            c.commit()
        except sqlite3.OperationalError:
            pass
        return result

    if conn:
        return _eval(conn)
    with db.get_conn() as c:
        return _eval(c)


def read_site_operations(site_name: str) -> Dict[str, Any]:
    """Opérations d'un site SANS évaluation : dernier résultat persisté (confiance, couverture, topologie)
    + listes d'alertes/incidents relues dans le modèle canonique. Ne crée ni alerte ni incident.

    `evaluated` indique si un cycle a déjà évalué ce site ; sinon l'état est explicitement « non évalué »
    (jamais présenté comme sain)."""
    from naica.operational import queries as q
    base: Dict[str, Any] = {}
    evaluated_at = None
    try:
        with db.get_conn() as c:
            row = c.execute("SELECT payload_json, evaluated_at FROM operational_site_snapshots WHERE site = ?",
                            (site_name,)).fetchone()
        if row:
            base, evaluated_at = json.loads(row[0]), row[1]
    except sqlite3.OperationalError:
        pass
    rows = q.list_alerts(None, site=site_name, limit=5000)
    open_a = [a for a in rows if a["status"] in q.OPEN_STATUSES]
    ack = [a for a in rows if a["status"] == "ACKNOWLEDGED"]
    supp = [a for a in rows if a["status"] == "SUPPRESSED"]
    incs = q.list_incidents(("OPEN",), site=site_name)
    resolved_inc = [i for i in q.list_incidents(("RESOLVED",), site=site_name, limit=20)]
    res = {
        "site": site_name,
        "trust_state": base.get("trust_state", "UNKNOWN"),
        "governing_coverage": base.get("governing_coverage"),
        "campus_topology_state": base.get("campus_topology_state", "not_evaluated"),
        "open_alerts": open_a, "acknowledged_alerts": ack, "suppressed": supp,
        "active_incidents": incs,
        "recently_resolved": base.get("recently_resolved", []),
        "recently_resolved_incidents": [
            {"id": i["id"], "title": i["title"], "kind": i["kind"], "resolution_reason": i["resolution_reason"],
             "resolved_at": i["resolved_at"], "primary_device": i["primary_device"]} for i in resolved_inc],
        "evaluated": evaluated_at is not None, "evaluated_at": evaluated_at,
    }
    res["summary"] = {
        "open_alerts_count": len(open_a), "acknowledged_alerts_count": len(ack),
        "active_incidents_count": len(incs),
        "critical_alerts_count": sum(1 for a in open_a if (a.get("operational_priority") or "").upper() == "CRITICAL"),
        "suppressed_count": len(supp), "recently_resolved_count": len(res["recently_resolved"]),
        "recently_resolved_incidents_count": len(resolved_inc),
    }
    return res


def evaluate_fleet_operations(
    fresh: bool = False,
    conn: Optional[sqlite3.Connection] = None,
    topos_by_site: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Évalue la santé opérationnelle globale de la flotte CFAO Mobility Cameroon."""
    db_key = str(db.DB_PATH)
    if fresh:
        _FLEET_OPS_CACHE.pop(db_key, None)
    elif db_key in _FLEET_OPS_CACHE:
        ts, data = _FLEET_OPS_CACHE[db_key]
        if time.time() - ts < _CACHE_TTL_S:
            return data

    def _eval(c: sqlite3.Connection) -> Dict[str, Any]:
        if getattr(db.list_devices, "__module__", "") == "naica.database.db":
            cur = c.cursor()
            cur.execute("SELECT DISTINCT site FROM devices WHERE site IS NOT NULL AND site != '' ORDER BY site")
            sites = [r[0] for r in cur.fetchall()]
        else:
            sites = sorted(list(set(d["site"] for d in db.list_devices() if d.get("site"))))

        all_open_alerts = 0
        all_crit_alerts = 0
        all_ack_alerts = 0
        all_active_incidents = 0
        degraded_sites = []
        unresolved_high_impact = 0

        site_summaries = {}
        for s in sites:
            s_topo = topos_by_site.get(s) if topos_by_site else None
            # RC2 Phase 1 : sans `fresh`, on LIT le dernier cycle (le moteur de fond est l'évaluateur primaire).
            # Lecture seule : `fresh` ne vide que le cache de synthèse ; jamais d'évaluation (voir POST /operations/evaluate).
            s_ops = read_site_operations(s)
            site_summaries[s] = s_ops["summary"]

            s_open = s_ops["summary"]["open_alerts_count"]
            s_crit = s_ops["summary"]["critical_alerts_count"]
            s_ack = s_ops["summary"]["acknowledged_alerts_count"]
            s_inc = s_ops["summary"]["active_incidents_count"]

            all_open_alerts += s_open
            all_crit_alerts += s_crit
            all_ack_alerts += s_ack
            all_active_incidents += s_inc

            if s_inc > 0 or s_crit > 0:
                degraded_sites.append(s)

            unresolved_high_impact += s_crit + sum(
                1 for a in s_ops["open_alerts"] if a.get("operational_priority") in ("CRITICAL", "HAUTE")
            )

        fleet_res = {
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "operational_summary": {
                "active_incidents": all_active_incidents,
                "critical_alerts": all_crit_alerts,
                "degraded_sites": degraded_sites,
                "degraded_sites_count": len(degraded_sites),
                "acknowledged_alerts": all_ack_alerts,
                "unresolved_high_impact_findings": unresolved_high_impact,
                "total_open_alerts": all_open_alerts,
            },
            "by_site": site_summaries,
            "multi_site_map_authoritative": False,
        }

        _FLEET_OPS_CACHE[db_key] = (time.time(), fleet_res)
        return fleet_res

    if conn:
        return _eval(conn)
    with db.get_conn() as c:
        return _eval(c)


# ==================== Query Handlers ====================

def _current_trust(conn: sqlite3.Connection) -> Dict[str, Dict[str, Any]]:
    from naica.operational.queries import current_site_trust_map
    return current_site_trust_map(conn)


def get_alert_by_id(alert_id: str, conn: Optional[sqlite3.Connection] = None) -> Optional[Dict[str, Any]]:
    """Récupère le détail exhaustif d'une alerte avec son historique d'audit."""
    def _get(c: sqlite3.Connection):
        cur = c.cursor()
        try:
            cur.execute(
                """SELECT id, fingerprint, site, device_hostname, device_role, finding_type, target,
                          title, description, source_severity, operational_priority, priority_score,
                          priority_components_json, status, evidence_state, evidence_timestamp,
                          evidence_freshness, site_trust, eligibility_reason, suppression_reason,
                          suppression_note, suppressed_until, first_seen, last_seen, occurrence_count,
                          acknowledged_at, acknowledged_by, acknowledged_note, resolved_at, resolved_by,
                          resolution_reason, resolution_note, blast_radius_json, change_correlation_json,
                          evidence_payload_json, incident_id, verification_source
                   FROM operational_alerts WHERE id = ?""",
                (alert_id,),
            )
            row = cur.fetchone()
            has_verif_col = True
        except sqlite3.OperationalError:
            cur.execute(
                """SELECT id, fingerprint, site, device_hostname, device_role, finding_type, target,
                          title, description, source_severity, operational_priority, priority_score,
                          priority_components_json, status, evidence_state, evidence_timestamp,
                          evidence_freshness, site_trust, eligibility_reason, suppression_reason,
                          suppression_note, suppressed_until, first_seen, last_seen, occurrence_count,
                          acknowledged_at, acknowledged_by, acknowledged_note, resolved_at, resolved_by,
                          resolution_reason, resolution_note, blast_radius_json, change_correlation_json,
                          evidence_payload_json, incident_id
                   FROM operational_alerts WHERE id = ?""",
                (alert_id,),
            )
            row = cur.fetchone()
            has_verif_col = False

        if not row:
            return None

        # Charger l'audit trail
        cur.execute(
            """SELECT action, actor, previous_state, new_state, reason, note, timestamp
               FROM operational_audit_log
               WHERE entity_type = 'alert' AND entity_id = ?
               ORDER BY timestamp ASC, id ASC""",
            (alert_id,),
        )
        audit = [
            {
                "action": a[0],
                "action_code": (a[0] or "").upper(),
                "actor": a[1],
                "previous_state": a[2],
                "new_state": a[3],
                "reason": a[4],
                "note": a[5],
                "timestamp": a[6],
            }
            for a in cur.fetchall()
        ]

        def _pj(x):
            try:
                return json.loads(x) if x else {}
            except Exception:
                return {}

        return {
            "id": row[0], "fingerprint": row[1], "site": row[2], "device_hostname": row[3], "device_role": row[4],
            "finding_type": row[5], "target": row[6], "title": row[7], "description": row[8],
            "source_severity": row[9], "operational_priority": row[10], "priority_score": row[11],
            "priority_components": _pj(row[12]), "status": row[13], "evidence_state": row[14],
            "evidence_timestamp": row[15], "evidence_freshness": row[16], "site_trust": row[17],
            # Confiance AU MOMENT de la détection (immuable) vs confiance COURANTE du site : deux faits distincts.
            "trust_at_detection": row[17],
            "current_site_trust": (_current_trust(c).get(row[2]) or {}).get("trust"),
            "eligibility_reason": row[18], "suppression_reason": row[19], "suppression_note": row[20],
            "suppressed_until": row[21], "first_seen": row[22], "last_seen": row[23], "occurrence_count": row[24],
            "acknowledged_at": row[25], "acknowledged_by": row[26], "acknowledged_note": row[27],
            "resolved_at": row[28], "resolved_by": row[29], "resolution_reason": row[30], "resolution_note": row[31],
            "blast_radius": _pj(row[32]), "change_correlation": _pj(row[33]), "evidence_payload": _pj(row[34]),
            "incident_id": row[35],
            "verification_source": row[36] if has_verif_col else None,
            "audit_trail": audit,
        }

    if conn:
        return _get(conn)
    with db.get_conn() as c:
        return _get(c)


def get_incident_by_id(incident_id: str, conn: Optional[sqlite3.Connection] = None) -> Optional[Dict[str, Any]]:
    """Récupère le détail d'un incident avec ses alertes associées et sa chronologie de preuves."""
    def _get(c: sqlite3.Connection):
        cur = c.cursor()
        try:
            cur.execute(
                """SELECT id, incident_number, site, title, kind, status, severity, priority_score,
                          primary_device, created_at, updated_at, resolved_at, resolution_reason,
                          resolution_summary, scope_json, llm_summary,
                          correlation_state, correlation_confidence, correlation_reason, root_cause, root_cause_state
                   FROM operational_incidents WHERE id = ?""",
                (incident_id,),
            )
            row = cur.fetchone()
            has_corr_cols = True
        except sqlite3.OperationalError:
            cur.execute(
                """SELECT id, incident_number, site, title, kind, status, severity, priority_score,
                          primary_device, created_at, updated_at, resolved_at, resolution_reason,
                          resolution_summary, scope_json, llm_summary
                   FROM operational_incidents WHERE id = ?""",
                (incident_id,),
            )
            row = cur.fetchone()
            has_corr_cols = False

        if not row:
            return None

        cur.execute("SELECT alert_id FROM alert_incident_correlations WHERE incident_id = ?", (incident_id,))
        alert_ids = [r[0] for r in cur.fetchall()]

        cur.execute(
            """SELECT timestamp, source, event, state_transition, evidence, confidence
               FROM incident_timeline WHERE incident_id = ? ORDER BY timestamp ASC""",
            (incident_id,),
        )
        timeline = [
            {"timestamp": t[0], "source": t[1], "event": t[2], "state_transition": t[3], "evidence": t[4], "confidence": t[5]}
            for t in cur.fetchall()
        ]

        def _pj(x):
            try:
                return json.loads(x) if x else {}
            except Exception:
                return {}

        return {
            "id": row[0], "incident_number": row[1], "site": row[2], "title": row[3], "kind": row[4],
            "status": row[5], "severity": row[6], "priority_score": row[7], "primary_device": row[8],
            "created_at": row[9], "updated_at": row[10], "resolved_at": row[11], "resolution_reason": row[12],
            "resolution_summary": row[13], "scope": _pj(row[14]), "llm_summary": row[15],
            "correlation_state": row[16] if has_corr_cols else "candidate",
            "correlation_confidence": row[17] if has_corr_cols else 0.5,
            "correlation_reason": row[18] if has_corr_cols else None,
            "root_cause": row[19] if has_corr_cols else None,
            "root_cause_state": row[20] if has_corr_cols else "unproven",
            "alerts": alert_ids,
            "timeline": timeline,
            # Présentation : faits observés uniquement. Les anciens gabarits stockés dans `llm_summary` affirmaient
            # une « cause probable » sans preuve : ils ne sont plus exposés comme résumé.
            "observed_summary": (row[15] if (row[15] or "").startswith("[Faits observés]") else
                                 f"[Faits observés] Incident {row[4]} sur le site {row[2]} : {len(alert_ids)} alerte(s) liée(s). "
                                 "Cause non déterminée."),
        }

    if conn:
        return _get(conn)
    with db.get_conn() as c:
        return _get(c)


def resolve_incident(
    incident_id: str,
    actor: str = "operator",
    resolution_reason: str = "manual_resolution",
    note: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Résout manuellement un incident opérationnel en consignant l'audit et l'événement outbox."""
    from naica.operational.schema import ensure_operational_schema
    from naica.events.envelope import build_event

    assert_non_ai_authoritative_actor(actor, operation="resolve_incident")
    valid_reasons = ("manual_resolution", "fixed", "condition_cleared", "false_positive", "mitigated", "accepted_risk")
    if resolution_reason not in valid_reasons:
        raise ValueError(
            f"Motif de résolution d'incident invalide : '{resolution_reason}'. "
            f"Motifs autorisés : {', '.join(valid_reasons)}"
        )

    def _resolve(c: sqlite3.Connection) -> Dict[str, Any]:
        ensure_operational_schema(c)
        cur = c.cursor()
        cur.execute("SELECT id, site, status, title FROM operational_incidents WHERE id = ?", (incident_id,))
        row = cur.fetchone()
        if not row:
            raise KeyError(f"Incident non trouvé : {incident_id}")
        inc_id, site, prev_status, title = row
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        summary = f"Incident résolu manuellement par {actor} (motif : {resolution_reason})."
        if note:
            summary += f" Note : {note}"

        c.execute(
            """UPDATE operational_incidents
               SET status = 'RESOLVED', resolved_at = ?, updated_at = ?,
                   resolution_reason = ?, resolution_summary = ?
               WHERE id = ?""",
            (now_str, now_str, resolution_reason, summary, inc_id),
        )
        _log_audit_entry(
            c, "incident", inc_id, "resolve_incident", actor, prev_status, "RESOLVED",
            resolution_reason, note or summary,
        )
        c.execute(
            """INSERT INTO incident_timeline
               (incident_id, timestamp, source, event, state_transition, evidence, confidence)
               VALUES (?, ?, ?, ?, ?, ?, 1.0)
               ON CONFLICT DO NOTHING""",
            (inc_id, now_str, actor, f"Incident résolu : {resolution_reason}", f"{prev_status} -> RESOLVED", note or "Résolution manuelle par l'opérateur"),
        )
        ev = build_event(
            event_type="IncidentResolved",
            aggregate_type="incident",
            aggregate_id=inc_id,
            site=site,
            occurred_at=now_str,
            sequence=1,
            payload={
                "incident_id": inc_id,
                "title": title,
                "resolution_reason": resolution_reason,
                "actor": actor,
                "note": note,
            },
        )
        from naica.events.outbox import emit_event
        emit_event(ev, c)
        return get_incident_by_id(inc_id, c) or {}

    if conn is not None:
        return _resolve(conn)
    with db.get_connection() as c:
        res = _resolve(c)
        c.commit()
        return res


