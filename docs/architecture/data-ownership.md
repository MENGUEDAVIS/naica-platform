# NAICA — Domain Data Ownership & Boundaries (v1)

## 1. Core Principle

Each domain module within the NAICA modular monolith owns its authoritative tables and emits its designated domain events (`DOMAIN_OWNERSHIP` in `backend/naica/events/envelope.py`). **No module may silently overwrite another domain's authoritative state.** Cross-domain reactions occur through explicit service calls or durable `AssuranceEvent` consumption.

---

## 2. Domain Ownership Matrix

| Domain | Authoritative Tables | Emitted Events | Ownership Responsibility |
|---|---|---|---|
| **Discovery** (`naica.collector`, `naica.database.db`) | `devices`, `configs`, `config_observations`, `fortigate_snapshots`, `snmp_metrics` | `EvidenceObserved`, `EvidenceBecameStale`, `DeviceObserved` | Raw CLI configurations, `show` command outputs, FortiGate snapshots, SNMP counters, and observation timestamps. |
| **Network Truth** (`naica.site_intel`, `naica.multisite`, `naica.assurance.identity`) | `asset_identity`, `topology_links` | `DeviceIdentityChanged`, `InterfaceStateChanged`, `NeighborChanged`, `TopologyChanged` | Normalized hardware/software identity (PID, serial, OS family) and canonical site topology (CDP/LLDP/trunk reconciliation, site trust classification). |
| **Compliance** (`naica.compliance`) | `policy_evaluations`, `policy_evaluation_history`, `compliance_exceptions`, `compliance_scores` | `ComplianceEvaluationChanged` | Deterministic policy evaluation (`PASS`, `FAIL`, `UNKNOWN`, `NOT_APPLICABLE`), stale evidence degradation (`PASS -> UNKNOWN`), and approved compliance exceptions. |
| **Vulnerability** (`naica.cve_scanner`, `naica.assurance.applicability`) | `cve_findings`, `advisory_applicability`, `security_advisories` | `VulnerabilityApplicabilityChanged` | CVE matching and applicability classification (`confirmed` vs `possible` vs `not_applicable`). `possible` exposures never count as confirmed critical findings. |
| **Lifecycle** (`naica.assurance.lifecycle_model`, `naica.assurance.store`) | `lifecycle_entries`, `asset_lifecycle` | `LifecycleStateChanged` | Hardware/software EoS/EoL catalog milestones and dynamic lifecycle status calculated against `date.today()`. |
| **Renewal** (`naica.assurance.service`) | `renewal_assessments` | `RenewalPriorityChanged` | Multi-factor renewal prioritization combining lifecycle status, confirmed vulnerabilities, compliance posture, and topological role. |
| **Operational Assurance** (`naica.operational`) | `operational_events`, `operational_entity_states`, `operational_alerts`, `operational_incidents`, `incident_timeline`, `alert_incident_correlations`, `operational_audit_log`, `alert_suppression_rules` | `DeviceReachabilityChanged`, `AlertOpened`, `AlertAcknowledged`, `AlertSuppressed`, `AlertResolved`, `AlertReopened`, `IncidentOpened`, `IncidentUpdated`, `IncidentResolved`, `VerificationCompleted` | State-transition detection, fingerprint-based alert deduplication, maintenance/exception suppression, topological incident correlation, and human audit logging. |
| **Treatment** (`naica.compliance.planners`, `naica.compliance.treatment`, `naica.edit`) | `compliance_treatments`, `edit_jobs` | `TreatmentPlanned`, `TreatmentApproved`, `TreatmentRejected`, `TreatmentExecuted` | Remediation plan generation, prerequisite checking, PID/freshness/parameter guardrails, human approval workflow, and execution tracking. |

---

## 3. Cross-Domain Boundary Rules

1. **Suppression Never Mutates Findings**:
   - When an alert is suppressed during a maintenance window or via an approved compliance exception, `operational_assurance` sets `operational_alerts.status = 'SUPPRESSED'`.
   - It never alters `policy_evaluations.state` (`FAIL` remains `FAIL`) or `cve_findings.applicability`.
2. **Missing Evidence Never Fakes Resolution**:
   - When evidence ages or disappears, `operational_assurance` transitions `evidence_state = 'evidence_missing'` while keeping the alert `OPEN`. Only fresh recovery evidence or an audited human resolution transitions an alert to `RESOLVED`.
3. **Incident Severity Never Bypasses Treatment Guardrails**:
   - `treatment` enforces prerequisites, confirmed PID, fresh evidence (`<= 48h`), resolved `<PARAM>` placeholders, and human approval regardless of `operational_incidents.severity`.
4. **Read Models Are Non-Authoritative**:
   - `site_assurance_projection`, `fleet_operations_projection`, and `incident_projection` are owned by the projection consumer (`naica.events.projections`) and may be deleted and rebuilt at any time from the authoritative domain tables above.
5. **Source CFAO Reference Database Protection**:
   - During offline validation and event architecture testing, `backend/data/naica.db` is treated as strictly read-only reference data. All migrations, synthetic observations, outbox events, and projection rebuilds run exclusively on disposable copies.
