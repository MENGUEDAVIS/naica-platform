"""Helpdesk tickets persistence (R4 persistence layer, domain 4c): operational_tickets and the ticket rows of operational_audit_log.

Every method takes the SQLAlchemy Connection of the caller's unit of work (naica.persistence.uow.Unit): the same code runs on its own
transaction (SQLite or PostgreSQL) or on the sqlite3 connection a worker already owns, so ticket rows, audit rows and the outbox event
stay in ONE transaction exactly as before. Network delivery is NOT done here and never inside these calls.

Contracts kept from the SQLite-era module:
  - dedup: a unique index on dedup_key; a second insert for the same key is ignored, never an error and never a second ticket;
  - claim: PENDING/FAILED -> SENDING with an attempt counter, capped unless forced; a SENDING row is only re-claimed after a stale delay;
  - lifecycle: OPEN -> RECOVERY_OBSERVED -> RESOLVED_LOCALLY is local state only; rows are never deleted.
"""
from typing import Any, Dict, List, Optional

import sqlalchemy as sa

from naica.persistence import engine as eng


def _d(row) -> Dict[str, Any]:
    return dict(row._mapping)


class TicketRepository:
    # ---------------------------------------------------------------- audit
    @staticmethod
    def entity_audit(c: sa.Connection, entity_type: str, entity_id: str, action: str, actor: str, prev: Optional[str],
                     new: Optional[str], reason: Optional[str], note: Optional[str], now: str) -> None:
        t = eng.table("operational_audit_log")
        c.execute(sa.insert(t).values(entity_type=entity_type, entity_id=entity_id, action=action, actor=actor, previous_state=prev,
                                      new_state=new, reason=reason, note=note, timestamp=now))

    @classmethod
    def audit(cls, c, ticket_id, action, actor, prev, new, reason, note=None, now="") -> None:
        cls.entity_audit(c, "ticket", ticket_id, action, actor, prev, new, reason, note, now)

    @staticmethod
    def generation(c: sa.Connection, entity_type: str, entity_id: str) -> int:
        """Number of resolutions already audited for the entity (independent of the clock)."""
        t = eng.table("operational_audit_log")
        action = "resolve_incident" if entity_type == "incident" else "resolve"
        return int(c.execute(sa.select(sa.func.count()).where(t.c.entity_type == entity_type, t.c.entity_id == entity_id,
                                                              t.c.action == action)).scalar_one())

    # ---------------------------------------------------------------- create / dedup
    @staticmethod
    def id_by_dedup_key(c: sa.Connection, key: str) -> Optional[str]:
        t = eng.table("operational_tickets")
        return c.execute(sa.select(t.c.id).where(t.c.dedup_key == key)).scalar()

    @staticmethod
    def dedup_variants(c: sa.Connection, base_key: str) -> int:
        t = eng.table("operational_tickets")
        return int(c.execute(sa.select(sa.func.count()).where(sa.or_(t.c.dedup_key == base_key, t.c.dedup_key.like(base_key + "+%")))).scalar_one())

    @staticmethod
    def insert_if_absent(c: sa.Connection, values: Dict[str, Any]) -> bool:
        # idx_optick_dedup is a PARTIAL unique index (WHERE dedup_key IS NOT NULL): the conflict target must repeat its predicate.
        return eng.insert_ignore(c, eng.table("operational_tickets"), values, ["dedup_key"], where="dedup_key IS NOT NULL")

    # ---------------------------------------------------------------- reads
    @staticmethod
    def get(c: sa.Connection, ticket_id: str) -> Optional[Dict[str, Any]]:
        t = eng.table("operational_tickets")
        r = c.execute(sa.select(t).where(t.c.id == ticket_id)).first()
        return _d(r) if r else None

    @staticmethod
    def list_for_entity(c: sa.Connection, entity_id: str) -> List[Dict[str, Any]]:
        t = eng.table("operational_tickets")
        return [_d(r) for r in c.execute(sa.select(t).where(sa.or_(t.c.incident_id == entity_id, t.c.alert_id == entity_id))
                                         .order_by(t.c.created_at.desc(), t.c.id))]

    @staticmethod
    def active_for(c: sa.Connection, source_type: str, source_id: str) -> List[Dict[str, Any]]:
        t = eng.table("operational_tickets")
        col = t.c.incident_id if source_type == "incident" else t.c.alert_id
        return [_d(r) for r in c.execute(sa.select(t).where(col == source_id, t.c.status.in_(("OPEN", "RECOVERY_OBSERVED"))))]

    # ---------------------------------------------------------------- delivery state machine
    @staticmethod
    def claim_for_send(c: sa.Connection, ticket_id: str, now: str, stale: str, max_attempts: Optional[int]) -> bool:
        """PENDING/FAILED (or a stale SENDING) -> SENDING, attempts + 1. `max_attempts=None` = forced (operator retry)."""
        t = eng.table("operational_tickets")
        cond = [t.c.id == ticket_id,
                sa.or_(t.c.delivery_state.in_(("PENDING", "FAILED")),
                       sa.and_(t.c.delivery_state == "SENDING", sa.func.coalesce(t.c.last_attempt_at, "") <= stale))]
        if max_attempts is not None:
            cond.append(sa.func.coalesce(t.c.send_attempts, 0) < max_attempts)
        n = c.execute(sa.update(t).where(*cond).values(delivery_state="SENDING", send_attempts=sa.func.coalesce(t.c.send_attempts, 0) + 1,
                                                       last_attempt_at=now, updated_at=now)).rowcount
        return n > 0

    @staticmethod
    def mark_sent(c: sa.Connection, ticket_id: str, mode: str, external_id: Optional[str], now: str) -> None:
        t = eng.table("operational_tickets")
        vals: Dict[str, Any] = {"delivery_state": "SENT", "delivery_mode": mode, "sent_at": now, "failure_reason": None, "updated_at": now}
        if external_id:
            vals.update(external_reference=external_id, external_status="new")
        c.execute(sa.update(t).where(t.c.id == ticket_id).values(**vals))

    @staticmethod
    def mark_failed(c: sa.Connection, ticket_id: str, reason: str, now: str) -> None:
        t = eng.table("operational_tickets")
        c.execute(sa.update(t).where(t.c.id == ticket_id).values(delivery_state="FAILED", failure_reason=reason, updated_at=now))

    # ---------------------------------------------------------------- local lifecycle
    @staticmethod
    def set_recovery_observed(c: sa.Connection, ticket_id: str, now: str) -> None:
        t = eng.table("operational_tickets")
        c.execute(sa.update(t).where(t.c.id == ticket_id).values(status="RECOVERY_OBSERVED", updated_at=now))

    @staticmethod
    def set_resolved_locally(c: sa.Connection, ticket_id: str, now: str) -> None:
        t = eng.table("operational_tickets")
        c.execute(sa.update(t).where(t.c.id == ticket_id).values(status="RESOLVED_LOCALLY", resolved_at=now, updated_at=now))

    @staticmethod
    def set_followup_sent(c: sa.Connection, ticket_id: str, now: str) -> None:
        t = eng.table("operational_tickets")
        c.execute(sa.update(t).where(t.c.id == ticket_id).values(followup_sent_at=now))
