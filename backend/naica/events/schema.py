"""
NAICA — Continuous Infrastructure Assurance Event Architecture Schema (v1).

Additive-only DDL migrations (CREATE TABLE IF NOT EXISTS, CREATE INDEX IF NOT EXISTS).
Designed for SQLite compatibility today and direct portability to PostgreSQL
(JSONB, FOR UPDATE SKIP LOCKED, advisory locks, partitioned append-only outbox).
"""

import sqlite3

EVENT_ARCHITECTURE_MIGRATIONS = [
    # 1. Durable Transactional Outbox (append-only event log + work queue)
    """CREATE TABLE IF NOT EXISTS assurance_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT UNIQUE NOT NULL,
        event_type TEXT NOT NULL,
        aggregate_type TEXT NOT NULL,
        aggregate_id TEXT NOT NULL,
        site TEXT,
        correlation_id TEXT NOT NULL,
        causation_id TEXT,
        sequence_num INTEGER NOT NULL DEFAULT 1,
        payload_json TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        occurred_at DATETIME NOT NULL,
        recorded_at DATETIME NOT NULL,
        published_at DATETIME,
        processing_status TEXT NOT NULL DEFAULT 'pending',
        retry_count INTEGER NOT NULL DEFAULT 0,
        first_failure_at DATETIME,
        last_failure_at DATETIME,
        last_error TEXT,
        last_traceback TEXT,
        schema_version INTEGER NOT NULL DEFAULT 1,
        claimed_by TEXT,
        claimed_at DATETIME,
        next_retry_at DATETIME
    )""",
    "ALTER TABLE assurance_outbox ADD COLUMN claimed_by TEXT",
    "ALTER TABLE assurance_outbox ADD COLUMN claimed_at DATETIME",
    "ALTER TABLE assurance_outbox ADD COLUMN next_retry_at DATETIME",
    "CREATE INDEX IF NOT EXISTS idx_outbox_status_seq ON assurance_outbox(processing_status, occurred_at, sequence_num, id)",
    "CREATE INDEX IF NOT EXISTS idx_outbox_aggregate_seq ON assurance_outbox(aggregate_type, aggregate_id, sequence_num)",
    "CREATE INDEX IF NOT EXISTS idx_outbox_corr ON assurance_outbox(correlation_id)",
    "CREATE INDEX IF NOT EXISTS idx_outbox_site_type ON assurance_outbox(site, event_type)",

    # 2. Consumer Idempotency Ledger (prevents duplicate effects on replay)
    """CREATE TABLE IF NOT EXISTS assurance_processed_events (
        consumer_name TEXT NOT NULL,
        processed_event_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        aggregate_type TEXT NOT NULL,
        aggregate_id TEXT NOT NULL,
        sequence_num INTEGER NOT NULL DEFAULT 1,
        occurred_at DATETIME NOT NULL,
        processed_at DATETIME NOT NULL,
        PRIMARY KEY (consumer_name, processed_event_id)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_proc_ev_agg ON assurance_processed_events(consumer_name, aggregate_type, aggregate_id)",

    # 3. Per-Aggregate Ordering Watermarks (guards against out-of-order application)
    """CREATE TABLE IF NOT EXISTS assurance_aggregate_offsets (
        consumer_name TEXT NOT NULL,
        aggregate_type TEXT NOT NULL,
        aggregate_id TEXT NOT NULL,
        last_sequence_num INTEGER NOT NULL DEFAULT 0,
        last_occurred_at DATETIME NOT NULL,
        last_event_id TEXT NOT NULL,
        last_state_json TEXT,
        updated_at DATETIME NOT NULL,
        PRIMARY KEY (consumer_name, aggregate_type, aggregate_id)
    )""",

    # 4. Read Model: Site Assurance Projection (rebuildable from domain state/events)
    """CREATE TABLE IF NOT EXISTS site_assurance_projection (
        site TEXT PRIMARY KEY,
        trust_state TEXT NOT NULL,
        governing_coverage INTEGER NOT NULL DEFAULT 0,
        campus_topology_state TEXT NOT NULL DEFAULT 'observed',
        open_alerts_count INTEGER NOT NULL DEFAULT 0,
        acknowledged_alerts_count INTEGER NOT NULL DEFAULT 0,
        suppressed_alerts_count INTEGER NOT NULL DEFAULT 0,
        active_incidents_count INTEGER NOT NULL DEFAULT 0,
        critical_alerts_count INTEGER NOT NULL DEFAULT 0,
        projection_json TEXT NOT NULL,
        source_event_id TEXT,
        rebuilt_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL
    )""",

    # 5. Read Model: Fleet Operations Projection (rebuildable from domain state/events)
    """CREATE TABLE IF NOT EXISTS fleet_operations_projection (
        projection_key TEXT PRIMARY KEY,
        active_incidents INTEGER NOT NULL DEFAULT 0,
        critical_alerts INTEGER NOT NULL DEFAULT 0,
        degraded_sites_count INTEGER NOT NULL DEFAULT 0,
        acknowledged_alerts INTEGER NOT NULL DEFAULT 0,
        total_open_alerts INTEGER NOT NULL DEFAULT 0,
        multi_site_map_authoritative INTEGER NOT NULL DEFAULT 0,
        projection_json TEXT NOT NULL,
        source_event_id TEXT,
        rebuilt_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL
    )""",

    # 6. Read Model: Incident Projection (rebuildable from domain state/events)
    """CREATE TABLE IF NOT EXISTS incident_projection (
        incident_id TEXT PRIMARY KEY,
        site TEXT NOT NULL,
        title TEXT NOT NULL,
        kind TEXT NOT NULL,
        status TEXT NOT NULL,
        severity TEXT NOT NULL,
        priority_score REAL NOT NULL DEFAULT 0.0,
        primary_device TEXT,
        correlation_state TEXT NOT NULL DEFAULT 'candidate',
        correlation_confidence REAL NOT NULL DEFAULT 0.5,
        root_cause TEXT,
        root_cause_state TEXT NOT NULL DEFAULT 'unproven',
        alert_count INTEGER NOT NULL DEFAULT 0,
        projection_json TEXT NOT NULL,
        source_event_id TEXT,
        rebuilt_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_inc_proj_site_status ON incident_projection(site, status)",

    # 7. Treatment Separation of Duties (Maker/Checker) tracking columns
    "ALTER TABLE compliance_treatments ADD COLUMN planned_by TEXT",
    "ALTER TABLE compliance_treatments ADD COLUMN approved_by TEXT",
    "ALTER TABLE compliance_treatments ADD COLUMN approved_at DATETIME",
    "ALTER TABLE compliance_treatments ADD COLUMN executed_by TEXT",
    "ALTER TABLE compliance_treatments ADD COLUMN executed_at DATETIME",

    # 8. Audit Trail Append-Only Immutability Triggers (Section 13)
    """CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
       BEFORE UPDATE ON operational_audit_log
       BEGIN
           SELECT RAISE(ABORT, 'audit_log_immutable: operational_audit_log cannot be modified');
       END""",
    """CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
       BEFORE DELETE ON operational_audit_log
       BEGIN
           SELECT RAISE(ABORT, 'audit_log_immutable: operational_audit_log cannot be deleted');
       END""",
]


def apply_event_migrations(conn: sqlite3.Connection) -> None:
    """Applies additive event-architecture migrations idempotently."""
    for stmt in EVENT_ARCHITECTURE_MIGRATIONS:
        try:
            conn.execute(stmt)
        except sqlite3.OperationalError:
            pass
    conn.commit()
