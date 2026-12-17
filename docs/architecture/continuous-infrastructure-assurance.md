# NAICA — Continuous Infrastructure Assurance Architecture (v1)

## 1. Architectural Vision

NAICA evolves from a point-in-time network configuration auditor into a **Continuous Infrastructure Assurance** platform while remaining a **modular monolith** backed by a **durable transactional outbox**, **deterministic background workers**, and **rebuildable read models**.

No microservices or external message brokers (Kafka, RabbitMQ, cloud queues) are introduced prematurely. The current CFAO deployment (SQLite, FastAPI REST API, Next.js frontend, discovery jobs, and `/api/v1/sites/{site}/assurance`) remains 100% compatible.

---

## 2. End-to-End Logical Chain

```mermaid
flowchart TD
    EC["1. Evidence Collection (SSH / SNMP / FortiGate API / Offline Fixtures)"]
    ES["2. Evidence Store (configs, config_observations, fortigate_snapshots)"]
    NM["3. Normalization (Parsers: CDP/LLDP, Trunks, VLANs, ARP, HSRP/VRRP)"]
    NT["4. Network Truth (asset_identity, topology_links, Site Trust)"]
    DE["5. Domain Evaluation (Compliance, Vulnerability, Lifecycle, Renewal)"]
    AE["6. Durable Assurance Events (assurance_outbox)"]
    AIC["7. Alert & Incident Correlation (operational_alerts, operational_incidents)"]
    TP["8. Treatment Planning (Prerequisites, PID & Freshness Guardrails)"]
    HA["9. Human Approval (RBAC & Audited Actor Identity)"]
    EX["10. Execution (Controlled Job / Offline Synthetic Verification)"]
    VF["11. Verification (Fresh Post-Change Evidence Check)"]
    CL["12. Closure (AlertResolved / IncidentResolved / Projection Update)"]

    EC --> ES --> NM --> NT --> DE --> AE --> AIC --> TP --> HA --> EX --> VF --> CL
```

---

## 3. Evidence-First Invariant

All derived state (normalized topology, compliance evaluations, vulnerability applicability, lifecycle status, renewal priority, operational alerts, correlated incidents, and read-model projections) remains traceable to persisted evidence. Every event envelope carries an `evidence_trace` block preserving:

| Field | Purpose |
|---|---|
| `source` | Collection channel (`ssh_cli`, `fortigate_api`, `snmp`, `persisted_evidence`, or `synthetic_test`) |
| `observed_at` | Timestamp when the fact was observed |
| `session_id` | Discovery or collection session identifier |
| `confidence` | Numeric confidence in `[0.0, 1.0]` |
| `stale` | Explicit boolean indicating whether evidence exceeds freshness window (`> 48h`) |
| `raw_reference` | Pointer to raw CLI command or snapshot record (`configs.id`, `show_cdp_neighbors`, etc.) |
| `normalized_fact` | Canonical state extracted from the raw evidence |

Derived state never replaces or overwrites source evidence. Missing or stale evidence degrades state to `UNKNOWN` or `evidence_missing` and never triggers automatic alert resolution.

---

## 4. Read Models & Rebuild Capability

Read models (`site_assurance_projection`, `fleet_operations_projection`, `incident_projection`) accelerate high-frequency dashboard and workspace queries without acting as authoritative evidence stores:

- **Non-Authoritative**: Projections are disposable views (`authoritative_evidence_store = false`).
- **Deterministic Rebuild**: `rebuild_projection(projection_name="all" | "site_assurance_projection" | "fleet_operations_projection" | "incident_projection", site=...)` deletes projection rows and reconstructs them deterministically from persisted domain tables and events.

---

## 5. Security, Audit & AI Authority Boundaries

- **Audited Human Actions**: Actions such as `acknowledge_alert`, `suppress_alert`, `unsuppress_alert`, `resolve_alert`, `reopen_alert`, `approve_treatment_with_event`, `reject_treatment_with_event`, and `resolve_incident_with_event` atomically record an `operational_audit_log` entry and emit an `AssuranceEvent` carrying the human `actor` identity.
- **No Autonomous AI Authority**: `LLMReadOnlyEventConsumer` may consume events read-only to summarize causal chains, explain correlations, and recommend investigation steps. Any attempt by an LLM actor (`actor_type="llm"` or `actor="llm"`) to emit authoritative events, alter domain state, acknowledge alerts, approve treatments, or resolve incidents raises `AutonomousAIAuthorityError`.

---

## 6. Six-Phase Evolution Roadmap

| Phase | Scope | Status |
|---|---|---|
| **Phase 1: Current Modular Monolith** | Unified FastAPI backend, Network Truth, Multi-Site Cartography, Site Assurance Workspace, Operational Assurance & Treatment Guardrails on SQLite. | Validated |
| **Phase 2: Durable Outbox + Workers** | Transactional `assurance_outbox`, 25-event taxonomy, `AssuranceOutboxWorker`, `assurance_processed_events` idempotency ledger, per-aggregate ordering watermarks, DLQ, and event-driven selective cache invalidation. | Implemented in v1 |
| **Phase 3: Read Models / Projections** | `site_assurance_projection`, `fleet_operations_projection`, and `incident_projection` with `rebuild_projection(...)` tooling. | Implemented in v1 |
| **Phase 4: PostgreSQL Migration** | Migrate storage engine from SQLite to PostgreSQL using `JSONB` payloads, `FOR UPDATE SKIP LOCKED` worker claiming, advisory locks for aggregate serialization, and connection pooling (`PgBouncer` / `SQLAlchemy` pool). | Designed / Ready |
| **Phase 5: Collector Isolation** | Isolate active SSH/SNMP/FortiGate polling into dedicated collector workers writing raw observations and `EvidenceObserved` events into the shared store. | Planned |
| **Phase 6: Optional Service Extraction** | Extract high-throughput workers or site collectors into separate processes/containers consuming the same durable outbox contract if scale requires it. | Optional Future |
