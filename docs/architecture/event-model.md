# NAICA — Assurance Event Model & Taxonomy (v1)

## 1. Generic Event Envelope

Every domain transition in NAICA is represented by an immutable, append-only `AssuranceEvent` (`backend/naica/events/envelope.py`) persisted in `assurance_outbox`:

| Attribute | Type | Description |
|---|---|---|
| `event_id` | `str` | Globally unique identifier (`evt-<uuid4>`) |
| `event_type` | `str` | Canonical event name from `EVENT_TAXONOMY` |
| `aggregate_type` | `str` | Target aggregate class (`evidence`, `device`, `interface`, `neighbor`, `topology`, `compliance`, `vulnerability`, `lifecycle`, `renewal`, `alert`, `incident`, `treatment`, `verification`) |
| `aggregate_id` | `str` | Deterministic identifier of the entity (e.g., `CMACAYDENET8`, `ALT-YAOU-9F8B7C12`, `INC-YAOUNDE-CMACAYDENET2`) |
| `site` | `str \| None` | Site scope (`Yaounde`, `Beach`, `Ngaoundere`, etc.) |
| `correlation_id` | `str` | Shared identifier linking an entire causal chain from initial observation to alert/incident |
| `causation_id` | `str \| None` | `event_id` of the immediate parent event that caused this transition |
| `occurred_at` | `str` | Timestamp when the domain transition occurred (`YYYY-MM-DD HH:MM:SS`) |
| `recorded_at` | `str` | Timestamp when the event was persisted to `assurance_outbox` |
| `schema_version` | `int` | Explicit schema version (`1` in v1). Unknown versions are rejected with `SchemaVersionError` |
| `sequence` | `int` | Monotonic per-aggregate sequence number (`sequence_num`) used to enforce ordering |
| `payload` | `dict` | Domain-specific state transition details (`previous_state`, `current_state`, etc.) |
| `metadata` | `dict` | Actor identity (`actor`, `actor_type`), `domain`, and `evidence_trace` |

---

## 2. Event Taxonomy (v1)

Events are emitted **only on meaningful state transitions** — unchanged snapshots (`UP -> UP`, `DOWN -> DOWN`, `FAIL -> FAIL`) never emit duplicate events.

### 2.1 Evidence & Discovery (`discovery`)
- `EvidenceObserved`: New CLI configuration, `show` output, or firewall snapshot collected.
- `EvidenceBecameStale`: Evidence aged past the freshness window (`> 48h`) or became missing (`evidence_missing`).

### 2.2 Device & Network Truth (`discovery` / `network_truth` / `operational_assurance`)
- `DeviceObserved`: Device inventory record discovered or updated.
- `DeviceReachabilityChanged`: Management or ICMP reachability transitioned (`ONLINE -> OFFLINE`, `OFFLINE -> ONLINE`, `ONLINE -> MGT_UNREACHABLE`).
- `DeviceIdentityChanged`: Hardware PID, serial number, or OS version identity changed.
- `InterfaceStateChanged`: Operational link state transitioned (`UP -> DOWN`, `DOWN -> UP`).
- `NeighborChanged`: CDP/LLDP adjacency appeared, disappeared, or changed port/platform.
- `TopologyChanged`: Site topology graph, WAN uplink state, or gateway redundancy state changed.

### 2.3 Domain Evaluations (`compliance` / `vulnerability` / `lifecycle` / `renewal`)
- `ComplianceEvaluationChanged`: Policy evaluation transitioned (`PASS -> FAIL`, `FAIL -> PASS`, or stale `PASS -> UNKNOWN`).
- `VulnerabilityApplicabilityChanged`: CVE applicability transitioned (`possible -> confirmed`, `confirmed -> resolved`).
- `LifecycleStateChanged`: Device hardware/software lifecycle milestone state changed (`ACTIVE -> EOS_ANNOUNCED`, `EOS_PAST -> EOL_PAST`).
- `RenewalPriorityChanged`: Multi-factor renewal priority band or score changed.

### 2.4 Operational Alerts (`operational_assurance`)
- `AlertOpened`: New deduplicated operational alert created (`status = OPEN`).
- `AlertAcknowledged`: Operator acknowledged an alert (`status = ACKNOWLEDGED`).
- `AlertSuppressed`: Alert suppressed by maintenance window, accepted compliance exception, or manual operator suppression (`status = SUPPRESSED`).
- `AlertResolved`: Alert resolved via verified recovery evidence or explicit operator resolution (`status = RESOLVED`).
- `AlertReopened`: Previously resolved or suppressed alert reactivated upon fault reappearance or suppression expiry (`status = REOPENED` / `OPEN`).

### 2.5 Correlated Incidents (`operational_assurance`)
- `IncidentOpened`: Correlated multi-alert or high-impact incident opened (`status = OPEN`).
- `IncidentUpdated`: Alert attached/detached or correlation confidence/state updated.
- `IncidentResolved`: Incident resolved with audited actor and verification source (`status = RESOLVED`).

### 2.6 Treatment & Verification (`treatment` / `operational_assurance`)
- `TreatmentPlanned`: Remediation option selected and validated against prerequisites.
- `TreatmentApproved`: Human operator approved a treatment plan (`approved_by`).
- `TreatmentRejected`: Human operator rejected a treatment plan (`rejected_by`, `reason`).
- `TreatmentExecuted`: Approved treatment executed (or synthetically simulated offline).
- `VerificationCompleted`: Post-treatment or post-recovery verification completed (`verification_source in {'persisted_evidence', 'synthetic'}`).

---

## 3. Causation & Correlation Chains

Every causal chain shares a single `correlation_id`, while each downstream step points to its parent via `causation_id`:

```mermaid
sequenceDiagram
    participant D as Discovery / Evidence
    participant C as Compliance Engine
    participant O as Operational Assurance
    participant W as Outbox Worker

    D->>O: EvidenceObserved (event_id=E1, correlation_id=E1, causation_id=None)
    C->>O: ComplianceEvaluationChanged PASS->FAIL (event_id=E2, correlation_id=E1, causation_id=E1)
    O->>O: AlertOpened (event_id=E3, correlation_id=E1, causation_id=E2)
    O->>W: trace_causal_chain(conn, correlation_id=E1) returns [E1, E2, E3]
```

---

## 4. Schema Versioning Policy

1. Every event carries an integer `schema_version` (currently `1`).
2. `validate_schema_version()` is executed both at emission and before deserialization in `AssuranceOutboxWorker`.
3. Events with unknown or unsupported `schema_version` values are rejected with `SchemaVersionError`, recorded with full error and traceback in `assurance_outbox`, and routed to `dead_letter` after `max_retries` — never silently deserialized or dropped.
