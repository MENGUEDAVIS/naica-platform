"""
NAICA — Durable Transactional Outbox Store (v1).

Guarantees Section 5 & Section 6:
- Append-only persistence in `assurance_outbox`
- Atomic participation in the caller's SQLite transaction (never commits independently,
  ensuring domain state updates and outbox event insertions either both commit or both roll back).
"""

import json
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Tuple

from naica.events.envelope import AssuranceEvent


def _is_sa(conn: Any) -> bool:
    """True for a SQLAlchemy Connection (portable path); the sqlite3 path below is unchanged for every legacy caller."""
    import sqlalchemy as sa
    return isinstance(conn, sa.Connection)


def next_aggregate_sequence(conn: Any, aggregate_type: str, aggregate_id: str) -> int:
    """Returns the next monotonic sequence number for (aggregate_type, aggregate_id)."""
    if _is_sa(conn):
        import sqlalchemy as sa
        from naica.persistence import engine as eng
        t = eng.table("assurance_outbox")
        cur = conn.execute(sa.select(sa.func.coalesce(sa.func.max(t.c.sequence_num), 0))
                           .where(t.c.aggregate_type == aggregate_type, t.c.aggregate_id == aggregate_id)).scalar()
        return int(cur or 0) + 1
    cur = conn.cursor()
    cur.execute(
        "SELECT COALESCE(MAX(sequence_num), 0) FROM assurance_outbox WHERE aggregate_type = ? AND aggregate_id = ?",
        (aggregate_type, aggregate_id),
    )
    row = cur.fetchone()
    return int(row[0] if row and row[0] is not None else 0) + 1


def emit_outbox_event(
    conn: Any,
    event: AssuranceEvent,
    *,
    auto_sequence: bool = True,
) -> AssuranceEvent:
    """Appends an AssuranceEvent to `assurance_outbox` inside the caller's active transaction.

    IMPORTANT: Does NOT call `conn.commit()`. The caller controls transaction commit/rollback
    so that domain state mutations and outbox event emissions are 100% atomic.
    """
    seq = event.sequence
    if auto_sequence and seq <= 1:
        seq = next_aggregate_sequence(conn, event.aggregate_type, event.aggregate_id)

    payload_str = json.dumps(event.payload, ensure_ascii=False, sort_keys=True)
    metadata_str = json.dumps(event.metadata, ensure_ascii=False, sort_keys=True)

    if _is_sa(conn):
        import sqlalchemy as sa
        from naica.persistence import engine as eng
        conn.execute(sa.insert(eng.table("assurance_outbox")).values(
            event_id=event.event_id, event_type=event.event_type, aggregate_type=event.aggregate_type, aggregate_id=event.aggregate_id,
            site=event.site, correlation_id=event.correlation_id, causation_id=event.causation_id, sequence_num=seq,
            payload_json=payload_str, metadata_json=metadata_str, occurred_at=event.occurred_at, recorded_at=event.recorded_at,
            published_at=None, processing_status="pending", retry_count=0, schema_version=event.schema_version))
    else:
        conn.execute(
            """INSERT INTO assurance_outbox (
                   event_id, event_type, aggregate_type, aggregate_id, site,
                   correlation_id, causation_id, sequence_num,
                   payload_json, metadata_json, occurred_at, recorded_at,
                   published_at, processing_status, retry_count, schema_version
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'pending', 0, ?)""",
            (
                event.event_id,
                event.event_type,
                event.aggregate_type,
                event.aggregate_id,
                event.site,
                event.correlation_id,
                event.causation_id,
                seq,
                payload_str,
                metadata_str,
                event.occurred_at,
                event.recorded_at,
                event.schema_version,
            ),
        )
    if seq != event.sequence:
        return AssuranceEvent(
            event_id=event.event_id,
            event_type=event.event_type,
            aggregate_type=event.aggregate_type,
            aggregate_id=event.aggregate_id,
            site=event.site,
            correlation_id=event.correlation_id,
            causation_id=event.causation_id,
            occurred_at=event.occurred_at,
            recorded_at=event.recorded_at,
            schema_version=event.schema_version,
            sequence=seq,
            payload=event.payload,
            metadata=event.metadata,
        )
    return event


def emit_outbox_events_batch(
    conn: sqlite3.Connection,
    events: Sequence[AssuranceEvent],
    *,
    auto_sequence: bool = True,
) -> List[AssuranceEvent]:
    """Appends a batch of AssuranceEvents inside the caller's active transaction."""
    emitted: List[AssuranceEvent] = []
    for ev in events:
        emitted.append(emit_outbox_event(conn, ev, auto_sequence=auto_sequence))
    return emitted


def _row_to_outbox_dict(row: Tuple[Any, ...]) -> Dict[str, Any]:
    try:
        payload = json.loads(row[8]) if row[8] else {}
    except Exception:
        payload = {}
    try:
        metadata = json.loads(row[9]) if row[9] else {}
    except Exception:
        metadata = {}
    return {
        "id": row[0],
        "event_id": row[1],
        "event_type": row[2],
        "aggregate_type": row[3],
        "aggregate_id": row[4],
        "site": row[5],
        "correlation_id": row[6],
        "causation_id": row[7],
        "sequence_num": row[8 - 1] if False else row[19],  # see column order below
        "payload": payload,
        "metadata": metadata,
        "payload_json": row[8],
        "metadata_json": row[9],
        "occurred_at": row[10],
        "recorded_at": row[11],
        "published_at": row[12],
        "processing_status": row[13],
        "status": row[13],
        "retry_count": row[14],
        "first_failure_at": row[15],
        "last_failure_at": row[16],
        "last_error": row[17],
        "last_traceback": row[18],
        "sequence": row[19],
        "schema_version": row[20],
    }


_OUTBOX_SELECT_COLS = """
    id, event_id, event_type, aggregate_type, aggregate_id, site,
    correlation_id, causation_id, payload_json, metadata_json,
    occurred_at, recorded_at, published_at, processing_status,
    retry_count, first_failure_at, last_failure_at, last_error,
    last_traceback, sequence_num, schema_version
"""


def get_outbox_event(conn: sqlite3.Connection, event_id: str) -> Optional[Dict[str, Any]]:
    """Fetches a single outbox record by event_id."""
    cur = conn.cursor()
    cur.execute(f"SELECT {_OUTBOX_SELECT_COLS} FROM assurance_outbox WHERE event_id = ?", (event_id,))
    row = cur.fetchone()
    if not row:
        return None
    d = _row_to_outbox_dict(row)
    try:
        cur.execute(
            "SELECT claimed_by, claimed_at, next_retry_at FROM assurance_outbox WHERE event_id = ?",
            (event_id,),
        )
        ext = cur.fetchone()
        if ext:
            d["claimed_by"] = ext[0]
            d["claimed_at"] = ext[1]
            d["next_retry_at"] = ext[2]
    except sqlite3.OperationalError:
        pass
    return d


def list_outbox_events(
    conn: sqlite3.Connection,
    *,
    status: Optional[str] = None,
    event_type: Optional[str] = None,
    site: Optional[str] = None,
    aggregate_type: Optional[str] = None,
    aggregate_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
    limit: int = 200,
) -> List[Dict[str, Any]]:
    """Lists outbox events in deterministic causal/chronological order."""
    sql = f"SELECT {_OUTBOX_SELECT_COLS} FROM assurance_outbox WHERE 1=1"
    params: List[Any] = []
    if status:
        sql += " AND processing_status = ?"
        params.append(status)
    if event_type:
        sql += " AND event_type = ?"
        params.append(event_type)
    if site:
        sql += " AND site = ?"
        params.append(site)
    if aggregate_type:
        sql += " AND aggregate_type = ?"
        params.append(aggregate_type)
    if aggregate_id:
        sql += " AND aggregate_id = ?"
        params.append(aggregate_id)
    if correlation_id:
        sql += " AND correlation_id = ?"
        params.append(correlation_id)
    sql += " ORDER BY occurred_at ASC, sequence_num ASC, id ASC LIMIT ?"
    params.append(limit)

    cur = conn.cursor()
    cur.execute(sql, params)
    return [_row_to_outbox_dict(r) for r in cur.fetchall()]


def count_outbox_events(
    conn: sqlite3.Connection,
    *,
    status: Optional[str] = None,
    event_type: Optional[str] = None,
    site: Optional[str] = None,
) -> int:
    sql = "SELECT COUNT(*) FROM assurance_outbox WHERE 1=1"
    params: List[Any] = []
    if status:
        sql += " AND processing_status = ?"
        params.append(status)
    if event_type:
        sql += " AND event_type = ?"
        params.append(event_type)
    if site:
        sql += " AND site = ?"
        params.append(site)
    cur = conn.cursor()
    cur.execute(sql, params)
    row = cur.fetchone()
    return int(row[0]) if row else 0
