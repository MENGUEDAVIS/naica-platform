"""
NAICA — Durable Outbox Worker, Idempotency Ledger, Per-Aggregate Ordering, DLQ & Causal Tracing (v1).

Implements:
- Section 7: Background worker abstraction (in-process or separate-process compatible, zero external broker dependencies)
- Section 8: Consumer idempotency via `assurance_processed_events` (`processed_event_id`)
- Section 9: Per-aggregate ordering enforcement via `assurance_aggregate_offsets` (`sequence_num`, `occurred_at`)
- Section 10: Causal chain reconstruction (`correlation_id`, `causation_id`)
- Section 16: Poison event handling & Dead-Letter Queue (`processing_status = 'dead_letter'`)
- Section 17: Explicit schema version validation before deserialization
- Section 21: Read-only LLM event consumption (summarize, explain, recommend investigation without domain mutation authority)
"""

from dataclasses import dataclass
from datetime import datetime
import json
import sqlite3
import time
import traceback
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from naica.database import db
from naica.events.envelope import (
    AssuranceEvent,
    AutonomousAIAuthorityError,
    SchemaVersionError,
    assert_non_ai_authoritative_actor,
    validate_schema_version,
)
from naica.events.invalidation import invalidate_caches_for_event
from naica.events.outbox import _OUTBOX_SELECT_COLS, _row_to_outbox_dict
from naica.events.projections import update_projection_from_event


ConsumerHandler = Callable[[sqlite3.Connection, AssuranceEvent], Optional[Dict[str, Any]]]


@dataclass
class EventConsumer:
    """Deterministic, idempotent event consumer specification."""

    name: str
    handler: ConsumerHandler
    subscribed_event_types: Optional[Tuple[str, ...]] = None
    enforce_aggregate_ordering: bool = True

    def accepts(self, event_type: str) -> bool:
        if self.subscribed_event_types is None:
            return True
        return event_type in self.subscribed_event_types


def _extract_aggregate_state(event: AssuranceEvent) -> Dict[str, Any]:
    """Extracts the canonical state snapshot represented by an event for aggregate watermark tracking."""
    p = event.payload
    state_val = (
        p.get("current_state")
        or p.get("new_state")
        or p.get("status")
        or p.get("state")
        or p.get("applicability")
    )
    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "state": state_val,
        "sequence": event.sequence,
        "occurred_at": event.occurred_at,
    }


def _default_cache_invalidation_handler(conn: sqlite3.Connection, event: AssuranceEvent) -> Dict[str, Any]:
    return invalidate_caches_for_event(event)


def _default_projection_handler(conn: sqlite3.Connection, event: AssuranceEvent) -> Dict[str, Any]:
    return update_projection_from_event(conn, event)


def _default_aggregate_state_handler(conn: sqlite3.Connection, event: AssuranceEvent) -> Dict[str, Any]:
    """Applies ordered aggregate state transitions (e.g., DeviceReachabilityChanged UP/DOWN)."""
    return _extract_aggregate_state(event)


_WORKER_METRICS_REGISTRY: Dict[str, Dict[str, Any]] = {}


class AssuranceOutboxWorker:
    """Durable outbox worker with idempotency, per-aggregate ordering, atomic claim lease, retry backoff, and DLQ."""

    def __init__(
        self,
        *,
        worker_id: str = "worker-main",
        max_retries: int = 3,
        lease_timeout_seconds: int = 60,
        base_backoff_seconds: float = 0.0,
        consumers: Optional[Sequence[EventConsumer]] = None,
    ) -> None:
        if max_retries < 1:
            raise ValueError("max_retries must be >= 1")
        self.worker_id = worker_id
        self.max_retries = max_retries
        self.lease_timeout_seconds = max(1, int(lease_timeout_seconds))
        self.base_backoff_seconds = float(base_backoff_seconds)
        if consumers is not None:
            self.consumers: List[EventConsumer] = list(consumers)
        else:
            self.consumers = [
                EventConsumer(
                    name="aggregate_state_tracker",
                    handler=_default_aggregate_state_handler,
                    enforce_aggregate_ordering=True,
                ),
                EventConsumer(
                    name="cache_invalidation_consumer",
                    handler=_default_cache_invalidation_handler,
                    enforce_aggregate_ordering=False,
                ),
                EventConsumer(
                    name="projection_updater_consumer",
                    handler=_default_projection_handler,
                    enforce_aggregate_ordering=True,
                ),
            ]
        _WORKER_METRICS_REGISTRY.setdefault(
            self.worker_id,
            {
                "worker_id": self.worker_id,
                "status": "idle",
                "last_poll_at": None,
                "total_processed": 0,
                "total_failed": 0,
                "total_dead_letter": 0,
                "last_poll_latency_ms": 0.0,
                "avg_processing_ms": 0.0,
            },
        )

    def register_consumer(self, consumer: EventConsumer) -> None:
        self.consumers = [c for c in self.consumers if c.name != consumer.name]
        self.consumers.append(consumer)

    def try_claim_event(
        self,
        conn: sqlite3.Connection,
        event_id: str,
        *,
        allow_replay_processed: bool = False,
    ) -> bool:
        """Atomically claims `event_id` for `self.worker_id` using compare-and-set on `processing_status`.

        Returns True iff this worker won the claim (`rowcount == 1`).
        Returns False if another worker already claimed or processed the event.
        """
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        allowed = ("pending", "failed", "processed") if allow_replay_processed else ("pending", "failed")
        marks = ",".join("?" for _ in allowed)
        cur = conn.cursor()
        try:
            cur.execute(
                f"""UPDATE assurance_outbox
                    SET processing_status = 'processing',
                        claimed_by = ?,
                        claimed_at = ?
                    WHERE event_id = ?
                      AND processing_status IN ({marks})""",
                (self.worker_id, now_str, event_id, *allowed),
            )
        except sqlite3.OperationalError:
            cur.execute(
                f"""UPDATE assurance_outbox
                    SET processing_status = 'processing'
                    WHERE event_id = ?
                      AND processing_status IN ({marks})""",
                (event_id, *allowed),
            )
        conn.commit()
        return cur.rowcount == 1

    def recover_stale_leases(
        self,
        conn: sqlite3.Connection,
        *,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Recovers events stuck in `'processing'` beyond `self.lease_timeout_seconds` (crashed worker recovery)."""
        from datetime import timedelta

        now_dt = now or datetime.now()
        cutoff_str = (now_dt - timedelta(seconds=self.lease_timeout_seconds)).strftime("%Y-%m-%d %H:%M:%S")
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        cur = conn.cursor()
        try:
            cur.execute(
                """SELECT event_id, retry_count, first_failure_at, claimed_by
                   FROM assurance_outbox
                   WHERE processing_status = 'processing'
                     AND claimed_at IS NOT NULL
                     AND claimed_at <= ?""",
                (cutoff_str,),
            )
            stale_rows = cur.fetchall()
        except sqlite3.OperationalError:
            return {"recovered_count": 0, "dead_lettered_count": 0, "events": []}

        recovered = 0
        dead_lettered = 0
        recovered_ids: List[str] = []
        for ev_id, r_cnt, first_f, prev_worker in stale_rows:
            new_retry = int(r_cnt or 0) + 1
            first_fail = first_f or now_str
            new_st = "dead_letter" if new_retry >= self.max_retries else "failed"
            err_msg = f"LeaseExpiredError: Worker '{prev_worker}' lease expired after {self.lease_timeout_seconds}s"
            conn.execute(
                """UPDATE assurance_outbox
                   SET processing_status = ?,
                       retry_count = ?,
                       first_failure_at = ?,
                       last_failure_at = ?,
                       last_error = ?,
                       claimed_by = NULL,
                       claimed_at = NULL
                   WHERE event_id = ? AND processing_status = 'processing'""",
                (new_st, new_retry, first_fail, now_str, err_msg, ev_id),
            )
            if new_st == "dead_letter":
                dead_lettered += 1
            else:
                recovered += 1
            recovered_ids.append(ev_id)
        if stale_rows:
            conn.commit()
        return {
            "recovered_count": recovered,
            "dead_lettered_count": dead_lettered,
            "events": recovered_ids,
        }

    def _is_already_processed(self, conn: sqlite3.Connection, consumer_name: str, event_id: str) -> bool:
        cur = conn.cursor()
        cur.execute(
            "SELECT 1 FROM assurance_processed_events WHERE consumer_name = ? AND processed_event_id = ?",
            (consumer_name, event_id),
        )
        return cur.fetchone() is not None

    def _check_and_advance_aggregate_watermark(
        self,
        conn: sqlite3.Connection,
        consumer_name: str,
        event: AssuranceEvent,
    ) -> bool:
        """Checks whether `event` is in-order for `(consumer_name, aggregate_type, aggregate_id)`.

        Returns True if the event is newer than or equal to the watermark and advances the watermark.
        Returns False if the event is stale/out-of-order relative to an already-applied newer event,
        preventing reverse-order overwrites (Section 9).
        """
        cur = conn.cursor()
        cur.execute(
            """SELECT last_sequence_num, last_occurred_at
               FROM assurance_aggregate_offsets
               WHERE consumer_name = ? AND aggregate_type = ? AND aggregate_id = ?""",
            (consumer_name, event.aggregate_type, event.aggregate_id),
        )
        row = cur.fetchone()
        if row is not None:
            last_seq = int(row[0])
            last_occ = str(row[1])
            if event.sequence < last_seq:
                return False
            if event.sequence == last_seq and event.occurred_at < last_occ:
                return False

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        state_snap = json.dumps(_extract_aggregate_state(event), ensure_ascii=False, sort_keys=True)
        conn.execute(
            """INSERT INTO assurance_aggregate_offsets (
                   consumer_name, aggregate_type, aggregate_id,
                   last_sequence_num, last_occurred_at, last_event_id, last_state_json, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(consumer_name, aggregate_type, aggregate_id) DO UPDATE SET
                   last_sequence_num = excluded.last_sequence_num,
                   last_occurred_at = excluded.last_occurred_at,
                   last_event_id = excluded.last_event_id,
                   last_state_json = excluded.last_state_json,
                   updated_at = excluded.updated_at""",
            (
                consumer_name,
                event.aggregate_type,
                event.aggregate_id,
                event.sequence,
                event.occurred_at,
                event.event_id,
                state_snap,
                now_str,
            ),
        )
        return True

    def _record_processed(self, conn: sqlite3.Connection, consumer_name: str, event: AssuranceEvent) -> None:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """INSERT INTO assurance_processed_events (
                   consumer_name, processed_event_id, event_type,
                   aggregate_type, aggregate_id, sequence_num, occurred_at, processed_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT DO NOTHING""",
            (
                consumer_name,
                event.event_id,
                event.event_type,
                event.aggregate_type,
                event.aggregate_id,
                event.sequence,
                event.occurred_at,
                now_str,
            ),
        )

    def _record_outbox_failure(
        self,
        conn: sqlite3.Connection,
        event_id: str,
        prev_retry_count: int,
        first_failure_at: Optional[str],
        exc: BaseException,
        *,
        force_dead_letter: bool = False,
    ) -> str:
        from datetime import timedelta

        now_dt = datetime.now()
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        new_retry = int(prev_retry_count) + 1
        first_fail = first_failure_at or now_str
        err_msg = f"{type(exc).__name__}: {exc}"
        tb_str = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        new_status = "dead_letter" if (force_dead_letter or new_retry >= self.max_retries) else "failed"
        backoff_s = self.base_backoff_seconds * (2 ** max(0, new_retry - 1))
        next_retry_str = (
            (now_dt + timedelta(seconds=backoff_s)).strftime("%Y-%m-%d %H:%M:%S")
            if new_status == "failed" and backoff_s > 0
            else None
        )

        try:
            conn.execute(
                """UPDATE assurance_outbox
                   SET processing_status = ?,
                       retry_count = ?,
                       first_failure_at = ?,
                       last_failure_at = ?,
                       last_error = ?,
                       last_traceback = ?,
                       claimed_by = NULL,
                       claimed_at = NULL,
                       next_retry_at = ?
                   WHERE event_id = ?""",
                (new_status, new_retry, first_fail, now_str, err_msg, tb_str, next_retry_str, event_id),
            )
        except sqlite3.OperationalError:
            conn.execute(
                """UPDATE assurance_outbox
                   SET processing_status = ?,
                       retry_count = ?,
                       first_failure_at = ?,
                       last_failure_at = ?,
                       last_error = ?,
                       last_traceback = ?
                   WHERE event_id = ?""",
                (new_status, new_retry, first_fail, now_str, err_msg, tb_str, event_id),
            )
        conn.commit()
        return new_status

    def process_single_outbox_row(
        self,
        conn: sqlite3.Connection,
        raw_row: Dict[str, Any],
        *,
        allow_replay_processed: bool = False,
    ) -> Dict[str, Any]:
        """Processes a single outbox row with atomic claim, schema validation, idempotency, ordering, and DLQ."""
        t0 = time.perf_counter()
        event_id = raw_row["event_id"]
        prev_retries = int(raw_row.get("retry_count") or 0)
        first_fail = raw_row.get("first_failure_at")

        # Atomic compare-and-set claim (Section 15)
        claimed = self.try_claim_event(conn, event_id, allow_replay_processed=allow_replay_processed)
        if not claimed:
            return {
                "event_id": event_id,
                "status": "already_claimed",
                "claimed_by_self": False,
                "latency_ms": (time.perf_counter() - t0) * 1000.0,
            }

        # Section 17: Validate schema_version before deserializing
        try:
            validate_schema_version(raw_row.get("schema_version"))
            event = AssuranceEvent.from_outbox_row(raw_row)
        except SchemaVersionError as exc:
            status = self._record_outbox_failure(
                conn,
                event_id,
                prev_retries,
                first_fail,
                exc,
                force_dead_letter=(prev_retries + 1 >= self.max_retries),
            )
            return {
                "event_id": event_id,
                "status": status,
                "error": str(exc),
                "schema_rejected": True,
                "latency_ms": (time.perf_counter() - t0) * 1000.0,
            }
        except Exception as exc:
            status = self._record_outbox_failure(conn, event_id, prev_retries, first_fail, exc)
            return {
                "event_id": event_id,
                "status": status,
                "error": str(exc),
                "schema_rejected": False,
                "latency_ms": (time.perf_counter() - t0) * 1000.0,
            }

        consumer_results: Dict[str, Any] = {}
        duplicates_skipped = 0
        out_of_order_skipped = 0

        try:
            for consumer in self.consumers:
                if not consumer.accepts(event.event_type):
                    continue

                if self._is_already_processed(conn, consumer.name, event.event_id):
                    duplicates_skipped += 1
                    consumer_results[consumer.name] = {"status": "duplicate_skipped"}
                    continue

                if consumer.enforce_aggregate_ordering:
                    in_order = self._check_and_advance_aggregate_watermark(conn, consumer.name, event)
                    if not in_order:
                        out_of_order_skipped += 1
                        self._record_processed(conn, consumer.name, event)
                        consumer_results[consumer.name] = {"status": "out_of_order_superseded"}
                        continue

                # Aucun verrou d'ÉCRITURE ne doit être tenu pendant le traitement d'un consommateur : la projection
                # reconstruit la topologie d'un site (calcul long, CPU) ; une transaction ouverte ici bloquerait toutes les
                # autres écritures (SNMP, ping, évaluation, login) -> « database is locked » pendant toute la durée.
                # Le marqueur d'ordre est donc validé AVANT : une reprise du même événement reste « dans l'ordre »
                # (séquence égale), la sémantique d'ordre par agrégat est inchangée.
                conn.commit()
                res = consumer.handler(conn, event)
                self._record_processed(conn, consumer.name, event)
                consumer_results[consumer.name] = {"status": "processed", "detail": res}

            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            try:
                conn.execute(
                    """UPDATE assurance_outbox
                       SET processing_status = 'processed',
                           published_at = COALESCE(published_at, ?),
                           claimed_by = ?,
                           next_retry_at = NULL
                       WHERE event_id = ?""",
                    (now_str, self.worker_id, event.event_id),
                )
            except sqlite3.OperationalError:
                conn.execute(
                    """UPDATE assurance_outbox
                       SET processing_status = 'processed',
                           published_at = COALESCE(published_at, ?)
                       WHERE event_id = ?""",
                    (now_str, event.event_id),
                )
            conn.commit()
            return {
                "event_id": event.event_id,
                "status": "processed",
                "worker_id": self.worker_id,
                "duplicates_skipped": duplicates_skipped,
                "out_of_order_skipped": out_of_order_skipped,
                "consumers": consumer_results,
                "latency_ms": (time.perf_counter() - t0) * 1000.0,
            }
        except Exception as exc:
            conn.rollback()
            status = self._record_outbox_failure(conn, event.event_id, prev_retries, first_fail, exc)
            return {
                "event_id": event.event_id,
                "status": status,
                "error": str(exc),
                "latency_ms": (time.perf_counter() - t0) * 1000.0,
            }

    def poll_and_process(
        self,
        conn: Optional[sqlite3.Connection] = None,
        *,
        batch_size: int = 100,
        include_failed: bool = True,
        recover_leases: bool = True,
    ) -> Dict[str, Any]:
        """Polls pending (and optionally retryable failed) outbox events and processes them deterministically."""
        def _run(c: sqlite3.Connection) -> Dict[str, Any]:
            lease_recovery = (
                self.recover_stale_leases(c)
                if recover_leases
                else {"recovered_count": 0, "dead_lettered_count": 0, "events": []}
            )
            t_poll_start = time.perf_counter()
            now_poll_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            statuses = ("pending", "failed") if include_failed else ("pending",)
            marks = ",".join("?" for _ in statuses)
            cur = c.cursor()
            try:
                cur.execute(
                    f"""SELECT {_OUTBOX_SELECT_COLS}
                        FROM assurance_outbox
                        WHERE processing_status IN ({marks})
                          AND (next_retry_at IS NULL OR next_retry_at <= ?)
                        ORDER BY occurred_at ASC, sequence_num ASC, id ASC
                        LIMIT ?""",
                    (*statuses, now_poll_str, batch_size),
                )
            except sqlite3.OperationalError:
                cur.execute(
                    f"""SELECT {_OUTBOX_SELECT_COLS}
                        FROM assurance_outbox
                        WHERE processing_status IN ({marks})
                        ORDER BY occurred_at ASC, sequence_num ASC, id ASC
                        LIMIT ?""",
                    (*statuses, batch_size),
                )
            rows = [_row_to_outbox_dict(r) for r in cur.fetchall()]
            poll_latency_ms = (time.perf_counter() - t_poll_start) * 1000.0

            processed_count = 0
            failed_count = 0
            dead_letter_count = 0
            already_claimed_count = 0
            duplicates_skipped = 0
            out_of_order_skipped = 0
            details: List[Dict[str, Any]] = []

            t_proc_start = time.perf_counter()
            for r in rows:
                item_res = self.process_single_outbox_row(c, r)
                details.append(item_res)
                st = item_res["status"]
                if st == "processed":
                    processed_count += 1
                    duplicates_skipped += int(item_res.get("duplicates_skipped", 0))
                    out_of_order_skipped += int(item_res.get("out_of_order_skipped", 0))
                elif st == "already_claimed":
                    already_claimed_count += 1
                elif st == "dead_letter":
                    dead_letter_count += 1
                else:
                    failed_count += 1
            total_proc_ms = (time.perf_counter() - t_proc_start) * 1000.0
            claimed_count = len(rows) - already_claimed_count
            avg_proc = (total_proc_ms / claimed_count) if claimed_count > 0 else 0.0

            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            m = _WORKER_METRICS_REGISTRY.setdefault(self.worker_id, {})
            m.update({
                "worker_id": self.worker_id,
                "status": "healthy",
                "last_poll_at": now_str,
                "total_processed": int(m.get("total_processed", 0)) + processed_count,
                "total_failed": int(m.get("total_failed", 0)) + failed_count,
                "total_dead_letter": int(m.get("total_dead_letter", 0)) + dead_letter_count,
                "last_poll_latency_ms": poll_latency_ms,
                "avg_processing_ms": avg_proc,
            })

            return {
                "worker_id": self.worker_id,
                "claimed_count": claimed_count,
                "already_claimed_count": already_claimed_count,
                "processed_count": processed_count,
                "published": processed_count,
                "failed_count": failed_count,
                "dead_letter_count": dead_letter_count,
                "dead_lettered": dead_letter_count,
                "lease_recovery": lease_recovery,
                "leases_recovered": lease_recovery.get("recovered_count", 0),
                "duplicates_skipped": duplicates_skipped,
                "out_of_order_skipped": out_of_order_skipped,
                "poll_latency_ms": poll_latency_ms,
                "total_processing_ms": total_proc_ms,
                "avg_event_processing_ms": avg_proc,
                "results": details,
            }

        if conn is not None:
            return _run(conn)
        with db.get_conn() as c:
            return _run(c)

    process_pending = poll_and_process

    def replay_event(
        self,
        conn: sqlite3.Connection,
        event_id: str,
        *,
        times: int = 1,
    ) -> Dict[str, Any]:
        """Replays an outbox event `times` times through all consumers to validate idempotency (Section 8 & 15)."""
        cur = conn.cursor()
        cur.execute(f"SELECT {_OUTBOX_SELECT_COLS} FROM assurance_outbox WHERE event_id = ?", (event_id,))
        row = cur.fetchone()
        if not row:
            raise ValueError(f"Unknown event_id for replay: {event_id}")
        raw_row = _row_to_outbox_dict(row)

        runs: List[Dict[str, Any]] = []
        t0 = time.perf_counter()
        for _ in range(times):
            runs.append(self.process_single_outbox_row(conn, raw_row, allow_replay_processed=True))
        elapsed_s = max(time.perf_counter() - t0, 1e-9)
        return {
            "event_id": event_id,
            "replay_times": times,
            "runs": runs,
            "elapsed_ms": elapsed_s * 1000.0,
            "replay_throughput_eps": times / elapsed_s,
        }


def get_worker_health_snapshot(conn: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
    """Returns outbox queue depths, DLQ depth, stale lease count, and registered worker metrics (Section 20)."""
    def _inspect(c: sqlite3.Connection) -> Dict[str, Any]:
        counts = {"pending": 0, "processing": 0, "processed": 0, "failed": 0, "dead_letter": 0}
        try:
            for st, cnt in c.execute(
                "SELECT processing_status, COUNT(*) FROM assurance_outbox GROUP BY processing_status"
            ).fetchall():
                counts[str(st)] = int(cnt)
        except Exception:
            pass
        return {
            "pending_outbox_depth": counts.get("pending", 0),
            "processing_outbox_depth": counts.get("processing", 0),
            "processed_events_count": counts.get("processed", 0),
            "failed_events_count": counts.get("failed", 0),
            "dlq_depth": counts.get("dead_letter", 0),
            "workers": dict(_WORKER_METRICS_REGISTRY),
        }

    if conn is not None:
        return _inspect(conn)
    with db.get_conn() as c:
        return _inspect(c)


def get_aggregate_watermark(
    conn: sqlite3.Connection,
    consumer_name: str,
    aggregate_type: str,
    aggregate_id: str,
) -> Optional[Dict[str, Any]]:
    """Returns the current watermark and state snapshot for `(consumer_name, aggregate_type, aggregate_id)`."""
    cur = conn.cursor()
    cur.execute(
        """SELECT last_sequence_num, last_occurred_at, last_event_id, last_state_json, updated_at
           FROM assurance_aggregate_offsets
           WHERE consumer_name = ? AND aggregate_type = ? AND aggregate_id = ?""",
        (consumer_name, aggregate_type, aggregate_id),
    )
    row = cur.fetchone()
    if not row:
        return None
    return {
        "consumer_name": consumer_name,
        "aggregate_type": aggregate_type,
        "aggregate_id": aggregate_id,
        "last_sequence_num": int(row[0]),
        "last_occurred_at": row[1],
        "last_event_id": row[2],
        "last_state": json.loads(row[3]) if row[3] else {},
        "updated_at": row[4],
    }


def trace_causal_chain(
    conn: sqlite3.Connection,
    correlation_id: str,
) -> List[Dict[str, Any]]:
    """Reconstructs a deterministic causal chain (e.g. EvidenceObserved -> ComplianceEvaluationChanged -> AlertOpened)
    for a given correlation_id (Section 10).
    """
    cur = conn.cursor()
    cur.execute(
        f"""SELECT {_OUTBOX_SELECT_COLS}
            FROM assurance_outbox
            WHERE correlation_id = ?
            ORDER BY occurred_at ASC, sequence_num ASC, id ASC""",
        (correlation_id,),
    )
    rows = [_row_to_outbox_dict(r) for r in cur.fetchall()]
    by_id = {r["event_id"]: r for r in rows}

    # Verify parent-child links when causation_id is present
    chain: List[Dict[str, Any]] = []
    for idx, r in enumerate(rows):
        parent_id = r.get("causation_id")
        parent_type = by_id[parent_id]["event_type"] if parent_id and parent_id in by_id else None
        chain.append({
            "step": idx + 1,
            "event_id": r["event_id"],
            "event_type": r["event_type"],
            "aggregate_type": r["aggregate_type"],
            "aggregate_id": r["aggregate_id"],
            "site": r["site"],
            "correlation_id": r["correlation_id"],
            "causation_id": parent_id,
            "caused_by_event_type": parent_type,
            "occurred_at": r["occurred_at"],
            "sequence": r["sequence"],
            "evidence_trace": r["metadata"].get("evidence_trace", {}),
        })
    return chain


class LLMReadOnlyEventConsumer:
    """Section 21: Read-only event consumer for LLM assistance.

    May consume events to:
    - summarize
    - explain
    - recommend investigation

    Strictly forbidden from:
    - authoring authoritative events
    - altering domain state directly
    - acknowledging alerts
    - approving treatments
    - resolving incidents
    """

    actor = "llm_assistant"
    actor_type = "llm"

    def summarize_causal_chain(self, conn: sqlite3.Connection, correlation_id: str) -> Dict[str, Any]:
        chain = trace_causal_chain(conn, correlation_id)
        event_types = [c["event_type"] for c in chain]
        sites = sorted({c["site"] for c in chain if c.get("site")})
        return {
            "correlation_id": correlation_id,
            "authoritative": False,
            "generated_by": self.actor,
            "actor_type": self.actor_type,
            "sites": sites,
            "event_count": len(chain),
            "causal_sequence": " -> ".join(event_types),
            "explanation": (
                f"Observed {len(chain)} correlated event(s) ({' -> '.join(event_types)}) "
                f"for site(s) {', '.join(sites) or 'unknown'}."
            ),
            "recommended_investigation": [
                f"Inspect persisted evidence trace for {c['event_type']} on {c['aggregate_id']}"
                for c in chain
            ],
        }

    def attempt_authoritative_action(self, action_name: str) -> None:
        """Always raises AutonomousAIAuthorityError if an LLM consumer attempts an authoritative mutation."""
        assert_non_ai_authoritative_actor(self.actor, self.actor_type, operation=action_name)
