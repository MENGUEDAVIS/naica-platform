# NAICA — Durable Outbox, Workers & PostgreSQL Readiness (v1)

## 1. Transactional Outbox Pattern (`assurance_outbox`)

To prevent dual-write inconsistencies between domain tables and event consumers, NAICA writes domain state mutations and `AssuranceEvent` records into `assurance_outbox` **within the same SQLite transaction**:

```mermaid
sequenceDiagram
    participant S as Domain Service (operational / treatment)
    participant DB as SQLite Transaction
    participant W as AssuranceOutboxWorker
    participant C as Idempotent Consumers

    S->>DB: BEGIN
    S->>DB: UPDATE operational_alerts / compliance_treatments
    S->>DB: INSERT INTO operational_audit_log
    S->>DB: INSERT INTO assurance_outbox (status='pending')
    S->>DB: COMMIT (atomic: both succeed or both roll back)
    W->>DB: Poll pending/failed events (ORDER BY occurred_at, sequence_num, id)
    W->>DB: Claim row (status='processing')
    W->>C: Validate schema_version -> Check idempotency -> Check aggregate watermark -> Execute handler
    W->>DB: INSERT INTO assurance_processed_events + UPDATE assurance_outbox (status='processed')
```

### `assurance_outbox` Schema
- `id` (`INTEGER PRIMARY KEY AUTOINCREMENT`)
- `event_id` (`TEXT UNIQUE NOT NULL`)
- `event_type`, `aggregate_type`, `aggregate_id`, `site`
- `correlation_id`, `causation_id`, `sequence_num`
- `payload_json`, `metadata_json`
- `occurred_at`, `recorded_at`, `published_at`
- `processing_status` (`pending` | `processing` | `processed` | `failed` | `dead_letter`)
- `retry_count`, `first_failure_at`, `last_failure_at`, `last_error`, `last_traceback`
- `schema_version` (`INTEGER NOT NULL DEFAULT 1`)

---

## 2. Worker Model (`AssuranceOutboxWorker`)

`AssuranceOutboxWorker` (`backend/naica/events/worker.py`) is compatible with both in-process execution and standalone background worker processes without requiring external brokers:

1. **Deterministic Polling**: Fetches `pending` and retryable `failed` events ordered by `(occurred_at ASC, sequence_num ASC, id ASC)`.
2. **Schema Validation**: Validates `schema_version` via `validate_schema_version()` before deserializing payload JSON.
3. **Consumer Idempotency (`assurance_processed_events`)**:
   - Tracks `(consumer_name, processed_event_id)` as a composite primary key.
   - Replaying the same event 10x skips already-completed consumers (`duplicate_skipped`) and produces zero duplicate findings, alerts, incidents, or treatments.
4. **Per-Aggregate Ordering (`assurance_aggregate_offsets`)**:
   - Tracks `(consumer_name, aggregate_type, aggregate_id)` watermarks (`last_sequence_num`, `last_occurred_at`, `last_state_json`).
   - If an older out-of-order event arrives after a newer event for the same aggregate (e.g., delayed `DeviceReachabilityChanged DOWN` with `sequence=1` arriving after `DeviceReachabilityChanged UP` with `sequence=2`), the worker marks it `out_of_order_superseded` and preserves the newer aggregate state.
5. **Retry & Dead-Letter Queue (DLQ)**:
   - Transient failures increment `retry_count`, preserve `first_failure_at`, update `last_failure_at`, `last_error`, and `last_traceback`, and set `processing_status = 'failed'`.
   - Once `retry_count >= max_retries`, the event transitions to `processing_status = 'dead_letter'`. Events are never silently dropped.

---

## 3. Event-Driven Selective Cache Invalidation

`invalidate_caches_for_event` (`backend/naica/events/invalidation.py`) replaces broad cache clearing with domain-scoped invalidation:

| Event Type | Invalidated Caches | Preserved Caches |
|---|---|---|
| `TopologyChanged`, `InterfaceStateChanged`, `NeighborChanged` | Site topology, site assurance, topology-dependent renewal, site operations, guardrails | **Static lifecycle catalog (`_LIFECYCLE_ENTRIES_CACHE`)**, site compliance cache, other sites |
| `ComplianceEvaluationChanged`, `Treatment*` | Site compliance, renewal, site assurance, site operations | Site topology, **static lifecycle catalog** |
| `VulnerabilityApplicabilityChanged`, `RenewalPriorityChanged` | Renewal, site assurance, site operations | Site topology, **static lifecycle catalog** |
| `Alert*`, `Incident*`, `DeviceReachabilityChanged`, `VerificationCompleted` | Site operations, site assurance | Site topology, site compliance, **static lifecycle catalog** |

---

## 4. PostgreSQL Readiness (Phase 4 Design)

All event abstractions in `backend/naica/events/` avoid SQLite-specific lock or type assumptions so the storage layer can transition cleanly to PostgreSQL in Phase 4:

1. **`JSONB` Storage & Indexing**:
   - `payload_json` and `metadata_json` map directly to PostgreSQL `JSONB` columns with GIN indexing on `metadata_json -> 'evidence_trace'` and `payload_json`.
2. **Concurrent Worker Claiming (`FOR UPDATE SKIP LOCKED`)**:
   - Multiple concurrent worker processes claim batches without lock contention using:
     ```sql
     SELECT id, event_id, ...
     FROM assurance_outbox
     WHERE processing_status IN ('pending', 'failed')
     ORDER BY occurred_at ASC, sequence_num ASC, id ASC
     LIMIT 100
     FOR UPDATE SKIP LOCKED;
     ```
3. **Transactional Outbox & `LISTEN / NOTIFY`**:
   - PostgreSQL native transactions guarantee atomic commits across domain tables and `assurance_outbox`, optionally paired with `NOTIFY assurance_outbox_channel` for sub-millisecond worker wakeups.
4. **Advisory Locks for Per-Aggregate Serialization**:
   - Concurrent workers processing events for the same `(aggregate_type, aggregate_id)` can acquire `pg_try_advisory_xact_lock(hashtext(aggregate_type || ':' || aggregate_id))` to serialize per-aggregate updates alongside `assurance_aggregate_offsets`.
5. **Connection Pooling & Worker Concurrency**:
   - Compatible with `PgBouncer` transaction pooling and SQLAlchemy queue pools, separating web API read pools from background outbox worker write pools.
