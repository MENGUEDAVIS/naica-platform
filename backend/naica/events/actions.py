"""
NAICA — Transactional Domain Lifecycle Actions with Audited Assurance Events (v1).

Implements Sections 6, 20 & 21:
- Domain state update + audit log entry + durable outbox event commit atomically in the same SQLite transaction
- Human actions (`approve_treatment`, `reject_treatment`, `resolve_incident`, etc.) carry explicit actor identity
- LLM / autonomous AI actors are strictly forbidden from executing authoritative domain actions
"""

from datetime import datetime
import sqlite3
from typing import Any, Callable, Dict, Optional

from naica.database import db
from naica.events.envelope import (
    assert_non_ai_authoritative_actor,
    build_event,
)
from naica.events.outbox import emit_outbox_event


def _record_audit(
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
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        """INSERT INTO operational_audit_log
           (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, timestamp)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, now_str),
    )


def plan_treatment_with_event(
    *,
    policy_id: str,
    scope_type: str,
    scope_value: str,
    option_id: str,
    actor: str,
    site: Optional[str] = None,
    note: Optional[str] = None,
    correlation_id: Optional[str] = None,
    causation_id: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Atomically records a planned treatment and emits `TreatmentPlanned` in the same transaction."""
    assert_non_ai_authoritative_actor(actor, operation="plan_treatment")
    agg_id = f"{policy_id}:{scope_type}:{scope_value}"

    def _do(c: sqlite3.Connection) -> Dict[str, Any]:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur = c.cursor()
        cur.execute(
            "SELECT status FROM compliance_treatments WHERE policy_id = ? AND scope_type = ? AND scope_value = ?",
            (policy_id, scope_type, scope_value),
        )
        row = cur.fetchone()
        prev_status = row[0] if row else None

        c.execute(
            """INSERT INTO compliance_treatments
               (policy_id, scope_type, scope_value, option_id, status, owner, planned_by, note, updated_at)
               VALUES (?, ?, ?, ?, 'planned', ?, ?, ?, ?)
               ON CONFLICT(policy_id, scope_type, scope_value) DO UPDATE SET
                   option_id = excluded.option_id,
                   status = 'planned',
                   owner = excluded.owner,
                   planned_by = excluded.planned_by,
                   note = excluded.note,
                   updated_at = excluded.updated_at""",
            (policy_id, scope_type, scope_value, option_id, actor, actor, note, now_str),
        )
        _record_audit(c, "treatment", agg_id, "plan_treatment", actor, prev_status, "planned", f"Option {option_id}", note)
        ev = build_event(
            event_type="TreatmentPlanned",
            aggregate_type="treatment",
            aggregate_id=agg_id,
            site=site or (scope_value if scope_type == "site" else None),
            actor=actor,
            actor_type="human",
            correlation_id=correlation_id,
            causation_id=causation_id,
            occurred_at=now_str,
            payload={
                "policy_id": policy_id,
                "scope_type": scope_type,
                "scope_value": scope_value,
                "option_id": option_id,
                "previous_state": prev_status,
                "current_state": "planned",
                "actor": actor,
                "planned_by": actor,
                "note": note,
            },
        )
        emitted = emit_outbox_event(c, ev)
        c.commit()
        return {"treatment_id": agg_id, "status": "planned", "actor": actor, "planned_by": actor, "event_id": emitted.event_id}

    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def approve_treatment_with_event(
    *,
    policy_id: str,
    scope_type: str,
    scope_value: str,
    option_id: str,
    actor: str,
    site: Optional[str] = None,
    note: Optional[str] = None,
    correlation_id: Optional[str] = None,
    causation_id: Optional[str] = None,
    enforce_separation_of_duties: bool = False,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Atomically approves a planned treatment and emits `TreatmentApproved` with human actor audit."""
    assert_non_ai_authoritative_actor(actor, operation="approve_treatment")
    agg_id = f"{policy_id}:{scope_type}:{scope_value}"

    def _do(c: sqlite3.Connection) -> Dict[str, Any]:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur = c.cursor()
        cur.execute(
            "SELECT status, planned_by, owner FROM compliance_treatments WHERE policy_id = ? AND scope_type = ? AND scope_value = ?",
            (policy_id, scope_type, scope_value),
        )
        row = cur.fetchone()
        prev_status = row[0] if row else "planned"
        planned_by = (row[1] or row[2]) if row else None

        if enforce_separation_of_duties and planned_by and planned_by.strip().lower() == actor.strip().lower():
            raise PermissionError(
                f"Separation of duties violation: treatment planner '{planned_by}' cannot self-approve '{agg_id}'."
            )

        c.execute(
            """INSERT INTO compliance_treatments
               (policy_id, scope_type, scope_value, option_id, status, owner, planned_by, approved_by, approved_at, note, updated_at)
               VALUES (?, ?, ?, ?, 'approved', ?, ?, ?, ?, ?, ?)
               ON CONFLICT(policy_id, scope_type, scope_value) DO UPDATE SET
                   option_id = excluded.option_id,
                   status = 'approved',
                   owner = excluded.owner,
                   approved_by = excluded.approved_by,
                   approved_at = excluded.approved_at,
                   note = excluded.note,
                   updated_at = excluded.updated_at""",
            (policy_id, scope_type, scope_value, option_id, actor, planned_by, actor, now_str, note, now_str),
        )
        _record_audit(c, "treatment", agg_id, "approve_treatment", actor, prev_status, "approved", f"Approved option {option_id}", note)
        ev = build_event(
            event_type="TreatmentApproved",
            aggregate_type="treatment",
            aggregate_id=agg_id,
            site=site or (scope_value if scope_type == "site" else None),
            actor=actor,
            actor_type="human",
            correlation_id=correlation_id,
            causation_id=causation_id,
            occurred_at=now_str,
            payload={
                "policy_id": policy_id,
                "scope_type": scope_type,
                "scope_value": scope_value,
                "option_id": option_id,
                "previous_state": prev_status,
                "current_state": "approved",
                "planned_by": planned_by,
                "approved_by": actor,
                "approved_at": now_str,
                "note": note,
            },
        )
        emitted = emit_outbox_event(c, ev)
        c.commit()
        return {
            "treatment_id": agg_id,
            "status": "approved",
            "planned_by": planned_by,
            "approved_by": actor,
            "event_id": emitted.event_id,
        }

    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def reject_treatment_with_event(
    *,
    policy_id: str,
    scope_type: str,
    scope_value: str,
    option_id: str,
    actor: str,
    reason: str,
    site: Optional[str] = None,
    correlation_id: Optional[str] = None,
    causation_id: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Atomically rejects a treatment plan and emits `TreatmentRejected`."""
    assert_non_ai_authoritative_actor(actor, operation="reject_treatment")
    agg_id = f"{policy_id}:{scope_type}:{scope_value}"

    def _do(c: sqlite3.Connection) -> Dict[str, Any]:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur = c.cursor()
        cur.execute(
            "SELECT status FROM compliance_treatments WHERE policy_id = ? AND scope_type = ? AND scope_value = ?",
            (policy_id, scope_type, scope_value),
        )
        row = cur.fetchone()
        prev_status = row[0] if row else "planned"

        c.execute(
            """INSERT INTO compliance_treatments
               (policy_id, scope_type, scope_value, option_id, status, owner, note, updated_at)
               VALUES (?, ?, ?, ?, 'rejected', ?, ?, ?)
               ON CONFLICT(policy_id, scope_type, scope_value) DO UPDATE SET
                   option_id = excluded.option_id,
                   status = 'rejected',
                   owner = excluded.owner,
                   note = excluded.note,
                   updated_at = excluded.updated_at""",
            (policy_id, scope_type, scope_value, option_id, actor, reason, now_str),
        )
        _record_audit(c, "treatment", agg_id, "reject_treatment", actor, prev_status, "rejected", reason, None)
        ev = build_event(
            event_type="TreatmentRejected",
            aggregate_type="treatment",
            aggregate_id=agg_id,
            site=site or (scope_value if scope_type == "site" else None),
            actor=actor,
            actor_type="human",
            correlation_id=correlation_id,
            causation_id=causation_id,
            occurred_at=now_str,
            payload={
                "policy_id": policy_id,
                "scope_type": scope_type,
                "scope_value": scope_value,
                "option_id": option_id,
                "previous_state": prev_status,
                "current_state": "rejected",
                "rejected_by": actor,
                "reason": reason,
            },
        )
        emitted = emit_outbox_event(c, ev)
        c.commit()
        return {"treatment_id": agg_id, "status": "rejected", "rejected_by": actor, "event_id": emitted.event_id}

    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def execute_treatment_with_event(
    *,
    policy_id: str,
    scope_type: str,
    scope_value: str,
    option_id: str,
    actor: str,
    site: Optional[str] = None,
    verification_source: str = "synthetic",
    correlation_id: Optional[str] = None,
    causation_id: Optional[str] = None,
    require_prior_approval: bool = False,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Atomically records offline/synthetic treatment execution + verification without live network remediation."""
    assert_non_ai_authoritative_actor(actor, operation="execute_treatment")
    if verification_source == "live":
        raise ValueError("Live remediation execution/verification is forbidden offline.")
    agg_id = f"{policy_id}:{scope_type}:{scope_value}"

    def _do(c: sqlite3.Connection) -> Dict[str, Any]:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur = c.cursor()
        cur.execute(
            "SELECT status, approved_by FROM compliance_treatments WHERE policy_id = ? AND scope_type = ? AND scope_value = ?",
            (policy_id, scope_type, scope_value),
        )
        row = cur.fetchone()
        prev_status = row[0] if row else "approved"
        approved_by = row[1] if row else None

        if require_prior_approval and (prev_status != "approved" or not approved_by):
            raise PermissionError(
                f"Treatment '{agg_id}' cannot be executed before explicit approval (status={prev_status}, approved_by={approved_by})."
            )

        c.execute(
            """INSERT INTO compliance_treatments
               (policy_id, scope_type, scope_value, option_id, status, owner, executed_by, executed_at, note, updated_at)
               VALUES (?, ?, ?, ?, 'executed', ?, ?, ?, ?, ?)
               ON CONFLICT(policy_id, scope_type, scope_value) DO UPDATE SET
                   option_id = excluded.option_id,
                   status = 'executed',
                   owner = excluded.owner,
                   executed_by = excluded.executed_by,
                   executed_at = excluded.executed_at,
                   note = excluded.note,
                   updated_at = excluded.updated_at""",
            (policy_id, scope_type, scope_value, option_id, actor, actor, now_str, f"verification={verification_source}", now_str),
        )
        _record_audit(c, "treatment", agg_id, "execute_treatment", actor, prev_status, "executed", f"Option {option_id}", None)
        ev_exec = build_event(
            event_type="TreatmentExecuted",
            aggregate_type="treatment",
            aggregate_id=agg_id,
            site=site or (scope_value if scope_type == "site" else None),
            actor=actor,
            actor_type="human",
            correlation_id=correlation_id,
            causation_id=causation_id,
            occurred_at=now_str,
            payload={
                "policy_id": policy_id,
                "scope_type": scope_type,
                "scope_value": scope_value,
                "option_id": option_id,
                "previous_state": prev_status,
                "current_state": "executed",
                "approved_by": approved_by,
                "executed_by": actor,
                "executed_at": now_str,
                "verification_source": verification_source,
                "synthetic": verification_source == "synthetic",
                "source": "synthetic_test" if verification_source == "synthetic" else "persisted_evidence",
            },
        )
        emitted_exec = emit_outbox_event(c, ev_exec)

        ev_ver = build_event(
            event_type="VerificationCompleted",
            aggregate_type="verification",
            aggregate_id=agg_id,
            site=site or (scope_value if scope_type == "site" else None),
            actor=actor,
            actor_type="human",
            correlation_id=emitted_exec.correlation_id,
            causation_id=emitted_exec.event_id,
            occurred_at=now_str,
            payload={
                "target_aggregate_id": agg_id,
                "verification_source": verification_source,
                "current_state": "verified",
                "actor": actor,
                "synthetic": verification_source == "synthetic",
                "source": "synthetic_test" if verification_source == "synthetic" else "persisted_evidence",
            },
        )
        emitted_ver = emit_outbox_event(c, ev_ver)
        c.commit()
        return {
            "treatment_id": agg_id,
            "status": "executed",
            "approved_by": approved_by,
            "executed_by": actor,
            "event_id": emitted_exec.event_id,
            "verification_event_id": emitted_ver.event_id,
        }

    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def resolve_incident_with_event(
    incident_id: str,
    actor: str,
    resolution_reason: str,
    *,
    resolution_summary: Optional[str] = None,
    verification_source: str = "persisted_evidence",
    correlation_id: Optional[str] = None,
    causation_id: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Atomically resolves an operational incident, records audit log, and emits `IncidentResolved`."""
    assert_non_ai_authoritative_actor(actor, operation="resolve_incident")
    if resolution_reason == "evidence_missing":
        raise ValueError("Cannot resolve incident with reason 'evidence_missing'.")
    if verification_source == "live":
        raise ValueError("Cannot declare verification_source='live' offline.")

    def _do(c: sqlite3.Connection) -> Dict[str, Any]:
        cur = c.cursor()
        cur.execute("SELECT id, status, site FROM operational_incidents WHERE id = ?", (incident_id,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Unknown incident: {incident_id}")
        old_status = row[1]
        site = row[2]
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        c.execute(
            """UPDATE operational_incidents
               SET status = 'RESOLVED', resolved_at = ?, resolution_reason = ?, resolution_summary = ?, updated_at = ?
               WHERE id = ?""",
            (now_str, resolution_reason, resolution_summary, now_str, incident_id),
        )
        _record_audit(c, "incident", incident_id, "resolve_incident", actor, old_status, "RESOLVED", resolution_reason, resolution_summary)
        ev = build_event(
            event_type="IncidentResolved",
            aggregate_type="incident",
            aggregate_id=incident_id,
            site=site,
            actor=actor,
            actor_type="human",
            correlation_id=correlation_id,
            causation_id=causation_id,
            occurred_at=now_str,
            payload={
                "incident_id": incident_id,
                "site": site,
                "previous_state": old_status,
                "current_state": "RESOLVED",
                "resolved_by": actor,
                "resolution_reason": resolution_reason,
                "resolution_summary": resolution_summary,
                "verification_source": verification_source,
            },
        )
        emitted = emit_outbox_event(c, ev)
        c.commit()
        return {
            "id": incident_id,
            "site": site,
            "status": "RESOLVED",
            "resolved_by": actor,
            "resolution_reason": resolution_reason,
            "event_id": emitted.event_id,
        }

    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)
