# NAICA R4 data architecture

Status: source-schema inventory and target ownership decision, not a completed storage migration. Inventory is generated from CREATE TABLE statements in the working-tree Python/SQL sources, not from production. Runtime/external/manual tables absent from source must be reconciled on an approved disposable database before PostgreSQL schema freeze.

## Before and target

Current: SQLite stores business state, evidence, projections and high-frequency raw observations; the Prometheus exporter still reads SQL. Target: PostgreSQL owns business state and decision history; Prometheus owns high-frequency measurements; large evidence may be externalized with content hashes and immutable references only after consumers are adapted. No data was moved by this document.

## Growth incident RCA

**SYMPTOMS:** the reported system became unusable until WAN/SNMP purge and WAN latest index. **ROOT_CAUSES:** unbounded or fragmented raw telemetry retention and expensive latest-row consumers in a mixed transactional/time-series store. This is code-supported analysis, not proof from production query traces. **AMPLIFIERS:** window/latest scans, SQL-backed exporters, per-device score lookups, WAL reader/writer contention and retained duplicated series. **CURRENT_GUARDS:** central batched retention, retention journal/storage endpoint, WAN indexes and read-purity boundary, daily executive snapshots. **MISSING_GUARDS:** measured scale budgets, complete Prometheus consumer migration, bounded flow rollups and partitioned staging design. **RECOMMENDED_TARGET:** retain business truth in PostgreSQL and shift raw series only after API/exporter parity is verified.

## Table ownership matrix

| Table | Class | Target decision | Consumer/constraint | Schema evidence |
|---|---|---|---|---|
| advisory_applicability | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/assurance/schema.py` |
| alert_incident_correlations | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| alert_suppression_rules | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| alerts | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/schema.sql` |
| asset_identity | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/assurance/schema.py` |
| assurance_aggregate_offsets | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/events/schema.py` |
| assurance_cache | CACHE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/assurance/schema.py` |
| assurance_outbox | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/events/schema.py` |
| assurance_processed_events | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/events/schema.py` |
| chat_messages | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/db.py` |
| chat_sessions | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/db.py` |
| compliance_exceptions | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/db.py` |
| compliance_scores | DERIVED_PROJECTION | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/schema.sql` |
| compliance_treatments | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/db.py` |
| config_diffs | EVIDENCE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/schema.sql` |
| config_observations | EVIDENCE | KEEP_SHORT_RETENTION | Central retention policy; preserve incident/evidence references and expiry semantics | `backend/naica/assurance/schema.py` |
| configs | EVIDENCE | KEEP_POSTGRES; ARCHIVE large payloads only after consumers adapted | Topology, assurance, identity, CVE, compliance depend on stored evidence | `backend/naica/database/schema.sql` |
| cve_findings | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/schema.sql` |
| devices | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/schema.sql` |
| discovery_commands | EVIDENCE | KEEP_SHORT_RETENTION | Central retention policy; preserve incident/evidence references and expiry semantics | `backend/naica/assurance/schema.py` |
| discovery_device_reports | EVIDENCE | KEEP_POSTGRES; ARCHIVE large payloads only after consumers adapted | Topology, assurance, identity, CVE, compliance depend on stored evidence | `backend/naica/assurance/schema.py` |
| discovery_sessions | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/assurance/schema.py` |
| edit_jobs | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/db.py` |
| evidence_conflicts | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/assurance/schema.py` |
| executive_daily_snapshot | DERIVED_PROJECTION | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/executive/snapshot.py` |
| findings | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/schema.sql` |
| fleet_operations_projection | DERIVED_PROJECTION | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/events/schema.py` |
| flows | TIME_SERIES | AGGREGATE_THEN_PURGE | Flux/top-talkers require time-window aggregation before raw expiry; current raw retention 72h, rollup pending | `backend/naica/database/db.py` |
| fortigate_scans | EVIDENCE | KEEP_SHORT_RETENTION | Central retention policy; preserve incident/evidence references and expiry semantics | `backend/naica/database/db.py` |
| fortigate_snapshots | EVIDENCE | KEEP_POSTGRES; ARCHIVE large payloads only after consumers adapted | Topology, assurance, identity, CVE, compliance depend on stored evidence | `backend/naica/database/db.py` |
| incident_projection | DERIVED_PROJECTION | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/events/schema.py` |
| incident_timeline | AUDIT | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| knowledge_gaps | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/assurance/schema.py` |
| lifecycle_entries | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/assurance/schema.py` |
| notification_audit_log | AUDIT | KEEP_SHORT_RETENTION | Central retention policy; preserve incident/evidence references and expiry semantics | `backend/naica/operational/schema.py` |
| notification_policies | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| operational_alerts | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| operational_audit_log | AUDIT | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| operational_entity_states | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| operational_events | AUDIT | KEEP_SHORT_RETENTION | Central retention policy; preserve incident/evidence references and expiry semantics | `backend/naica/operational/schema.py` |
| operational_incidents | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| operational_locks | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| operational_runs | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| operational_site_snapshots | DERIVED_PROJECTION | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| operational_synthetic_observations | TIME_SERIES | AGGREGATE_THEN_PURGE (pending consumer analysis) | Operational evaluators/evidence; no purge added without replay/reference safety | `backend/naica/operational/schema.py` |
| operational_tickets | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/operational/schema.py` |
| policy_evaluation_history | AUDIT | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/db.py` |
| policy_evaluations | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/db.py` |
| psirt_advisories | TRANSACTIONAL | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/assurance/schema.py` |
| retention_runs | AUDIT | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/retention.py` |
| scheduled_report_runs | AUDIT | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/reports/scheduled.py` |
| schema_migrations | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/db.py` |
| sessions | CACHE | KEEP_SHORT_RETENTION | Central retention policy; preserve incident/evidence references and expiry semantics | `backend/naica/database/db.py` |
| site_assurance_projection | DERIVED_PROJECTION | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/events/schema.py` |
| snmp_metrics | TIME_SERIES | MOVE_TO_PROMETHEUS (target); KEEP_SHORT_RETENTION (transition) | Device metrics, WAN weather/history, executive latest facts and exporter still depend on SQL; keep compatibility until migrated | `backend/naica/database/schema.sql` |
| users | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/database/db.py` |
| wan_links | STATE | KEEP_POSTGRES | Business workflow, canonical state, audit or projection; no blind raw telemetry promotion | `backend/naica/analyze/wan_monitor.py`, `backend/naica/database/read_side_schema.py` |
| wan_probes | TIME_SERIES | MOVE_TO_PROMETHEUS (target); KEEP_SHORT_RETENTION (transition) | Device metrics, WAN weather/history, executive latest facts and exporter still depend on SQL; keep compatibility until migrated | `backend/naica/analyze/wan_monitor.py`, `backend/naica/database/read_side_schema.py` |

## Cutover and scale gates

No SQLite deletion or production cutover is authorized by a staging implementation. High-frequency raw SQL is deliberately kept during compatibility work. PostgreSQL validation must include table counts/content, identities, latest configs, active findings/CVEs, outbox state, decision equality, API parity and full backend execution. Source inventory is not a portable schema by itself. Partition/rollup design must account for actual consumers and observation timestamps.

Source inventory tables: 58. Largest tables, rows/day, WAL growth and before/after performance remain unmeasured in this increment. No production connection was opened to manufacture these numbers.
