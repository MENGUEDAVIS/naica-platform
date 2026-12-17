"""
NAICA — Continuous Infrastructure Assurance Event Envelope & Taxonomy (v1).

Enforces:
- Append-only immutable event envelope with globally unique UUIDv4 event_id
- Evidence-first traceability (source, observed_at, session_id, confidence, stale, raw_reference, normalized_fact)
- Initial 25-event taxonomy across Evidence, Truth, Domain Evaluation, Alert, Incident, Treatment, and Verification
- Explicit schema versioning (rejects unsupported schema versions)
- Strict prohibition of autonomous AI / LLM authority for authoring events or mutating domain state
"""

from dataclasses import dataclass, field
from datetime import datetime
import json
from typing import Any, Dict, FrozenSet, Optional, Set, Tuple
import uuid


SUPPORTED_SCHEMA_VERSIONS: FrozenSet[int] = frozenset({1})
CURRENT_SCHEMA_VERSION: int = 1


class SchemaVersionError(ValueError):
    """Raised when an event carries an unsupported or unknown schema_version."""


class AutonomousAIAuthorityError(PermissionError):
    """Raised when an LLM or autonomous AI agent attempts to author authoritative events or alter domain state."""


# Initial Event Taxonomy (Section 4)
EVENT_TAXONOMY: Dict[str, Dict[str, str]] = {
    # Evidence Collection & Freshness
    "EvidenceObserved": {"domain": "discovery", "aggregate_type": "evidence"},
    "EvidenceBecameStale": {"domain": "discovery", "aggregate_type": "evidence"},

    # Device & Identity Truth
    "DeviceObserved": {"domain": "discovery", "aggregate_type": "device"},
    "DeviceReachabilityChanged": {"domain": "operational_assurance", "aggregate_type": "device"},
    "DeviceIdentityChanged": {"domain": "network_truth", "aggregate_type": "device"},

    # Network Truth & Topology
    "InterfaceStateChanged": {"domain": "network_truth", "aggregate_type": "interface"},
    "NeighborChanged": {"domain": "network_truth", "aggregate_type": "neighbor"},
    "TopologyChanged": {"domain": "network_truth", "aggregate_type": "topology"},

    # Domain Evaluations
    "ComplianceEvaluationChanged": {"domain": "compliance", "aggregate_type": "compliance"},
    "VulnerabilityApplicabilityChanged": {"domain": "vulnerability", "aggregate_type": "vulnerability"},
    "LifecycleStateChanged": {"domain": "lifecycle", "aggregate_type": "lifecycle"},
    "RenewalPriorityChanged": {"domain": "renewal", "aggregate_type": "renewal"},

    # Operational Alerts
    "AlertOpened": {"domain": "operational_assurance", "aggregate_type": "alert"},
    "AlertAcknowledged": {"domain": "operational_assurance", "aggregate_type": "alert"},
    "AlertSuppressed": {"domain": "operational_assurance", "aggregate_type": "alert"},
    "AlertResolved": {"domain": "operational_assurance", "aggregate_type": "alert"},
    "AlertReopened": {"domain": "operational_assurance", "aggregate_type": "alert"},

    # Correlated Incidents
    "IncidentOpened": {"domain": "operational_assurance", "aggregate_type": "incident"},
    "IncidentUpdated": {"domain": "operational_assurance", "aggregate_type": "incident"},
    "IncidentResolved": {"domain": "operational_assurance", "aggregate_type": "incident"},

    # Ticketing (livraison portée par l'outbox : retry / backoff / DLQ / idempotence)
    "TicketDeliveryRequested": {"domain": "operational_assurance", "aggregate_type": "ticket"},

    # Remediation & Treatment Governance
    "TreatmentPlanned": {"domain": "treatment", "aggregate_type": "treatment"},
    "TreatmentApproved": {"domain": "treatment", "aggregate_type": "treatment"},
    "TreatmentRejected": {"domain": "treatment", "aggregate_type": "treatment"},
    "TreatmentExecuted": {"domain": "treatment", "aggregate_type": "treatment"},

    # Post-Change / Recovery Verification
    "VerificationCompleted": {"domain": "operational_assurance", "aggregate_type": "verification"},
}

# Domain Ownership Map (Section 12)
DOMAIN_OWNERSHIP: Dict[str, Dict[str, Any]] = {
    "discovery": {
        "owned_tables": ("devices", "configs", "config_observations", "fortigate_snapshots", "snmp_metrics"),
        "owned_events": ("EvidenceObserved", "EvidenceBecameStale", "DeviceObserved"),
        "responsibility": "Raw and collected device observations, CLI outputs, and timestamps.",
    },
    "network_truth": {
        "owned_tables": ("asset_identity", "topology_links"),
        "owned_events": ("DeviceIdentityChanged", "InterfaceStateChanged", "NeighborChanged", "TopologyChanged"),
        "responsibility": "Normalized topology facts, CDP/LLDP/trunk reconciliation, and hardware/OS identity.",
    },
    "compliance": {
        "owned_tables": ("policy_evaluations", "policy_evaluation_history", "compliance_exceptions", "compliance_scores"),
        "owned_events": ("ComplianceEvaluationChanged",),
        "responsibility": "Policy evaluation states (PASS, FAIL, UNKNOWN, NOT_APPLICABLE) and approved exceptions.",
    },
    "vulnerability": {
        "owned_tables": ("cve_findings", "advisory_applicability", "security_advisories"),
        "owned_events": ("VulnerabilityApplicabilityChanged",),
        "responsibility": "CVE applicability assessment (confirmed vs possible vs not_applicable).",
    },
    "lifecycle": {
        "owned_tables": ("lifecycle_entries", "asset_lifecycle"),
        "owned_events": ("LifecycleStateChanged",),
        "responsibility": "Hardware/software EoS/EoL milestones and dynamic lifecycle status.",
    },
    "renewal": {
        "owned_tables": ("renewal_assessments",),
        "owned_events": ("RenewalPriorityChanged",),
        "responsibility": "Multi-factor renewal prioritization combining lifecycle, vulnerabilities, compliance, and role.",
    },
    "operational_assurance": {
        "owned_tables": (
            "operational_events",
            "operational_entity_states",
            "operational_alerts",
            "operational_incidents",
            "incident_timeline",
            "alert_incident_correlations",
            "operational_audit_log",
            "alert_suppression_rules",
            "operational_tickets",
            "notification_policies",
            "notification_audit_log",
        ),
        "owned_events": (
            "DeviceReachabilityChanged",
            "AlertOpened",
            "AlertAcknowledged",
            "AlertSuppressed",
            "AlertResolved",
            "AlertReopened",
            "IncidentOpened",
            "IncidentUpdated",
            "IncidentResolved",
            "TicketDeliveryRequested",
            "VerificationCompleted",
        ),
        "responsibility": "State-transition detection, alert deduplication/lifecycle, incident correlation, and audit trail.",
    },
    "treatment": {
        "owned_tables": ("compliance_treatments", "edit_jobs"),
        "owned_events": ("TreatmentPlanned", "TreatmentApproved", "TreatmentRejected", "TreatmentExecuted"),
        "responsibility": "Remediation planning, prerequisite & guardrail validation, human approval, and execution tracking.",
    },
}

_FORBIDDEN_AI_ACTORS: Set[str] = {
    "llm",
    "llm_assistant",
    "ai",
    "ai_agent",
    "autonomous_ai",
    "assistant",
    "rag_assistant",
    "copilot",
    "gpt",
    "claude",
    "ollama",
}


def assert_non_ai_authoritative_actor(
    actor: Optional[str],
    actor_type: Optional[str] = None,
    operation: str = "emit_authoritative_event",
) -> None:
    """Enforces Section 21: LLM must never author authoritative events or alter domain state."""
    norm_actor = (actor or "").strip().lower()
    norm_type = (actor_type or "").strip().lower()
    if (
        norm_type in ("llm", "ai", "autonomous_ai", "ai_agent")
        or norm_actor in _FORBIDDEN_AI_ACTORS
        or norm_actor.startswith("llm:")
        or norm_actor.startswith("llm_")
        or norm_actor.startswith("ai:")
        or norm_actor.startswith("ai_")
    ):
        raise AutonomousAIAuthorityError(
            f"Autonomous AI authority forbidden for '{operation}' (actor={actor!r}, actor_type={actor_type!r}). "
            "LLM may only consume events read-only to summarize, explain, or recommend investigation."
        )


def validate_schema_version(schema_version: Any) -> int:
    """Enforces Section 17: Reject unsupported or non-integer schema versions."""
    if not isinstance(schema_version, int) or isinstance(schema_version, bool):
        raise SchemaVersionError(f"Invalid schema_version type: {schema_version!r}")
    if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise SchemaVersionError(
            f"Unsupported event schema_version={schema_version}. Supported versions: {sorted(SUPPORTED_SCHEMA_VERSIONS)}"
        )
    return schema_version


def build_evidence_trace(
    *,
    source: str = "persisted_evidence",
    observed_at: Optional[str] = None,
    session_id: Optional[str] = None,
    confidence: float = 1.0,
    stale: bool = False,
    raw_reference: Optional[str] = None,
    normalized_fact: Optional[Any] = None,
    synthetic: bool = False,
    scenario_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Constructs an explicit Evidence-First provenance block (Section 2)."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    trace: Dict[str, Any] = {
        "source": "synthetic_test" if synthetic else (source or "persisted_evidence"),
        "observed_at": observed_at or now_str,
        "session_id": session_id,
        "confidence": float(confidence),
        "stale": bool(stale),
        "raw_reference": raw_reference,
        "normalized_fact": normalized_fact,
    }
    if synthetic or source == "synthetic_test":
        trace["synthetic"] = True
        if scenario_id:
            trace["scenario_id"] = scenario_id
    return trace


@dataclass(frozen=True)
class AssuranceEvent:
    """Immutable append-only Assurance Event Envelope (Section 3)."""

    event_id: str
    event_type: str
    aggregate_type: str
    aggregate_id: str
    site: Optional[str]
    correlation_id: str
    causation_id: Optional[str]
    occurred_at: str
    recorded_at: str
    schema_version: int
    payload: Dict[str, Any]
    metadata: Dict[str, Any]
    sequence: int = 1

    def __post_init__(self) -> None:
        if not self.event_id or not isinstance(self.event_id, str):
            raise ValueError("event_id must be a non-empty globally unique string")
        if self.event_type not in EVENT_TAXONOMY:
            raise ValueError(f"Unsupported event_type: {self.event_type!r}")
        if not self.aggregate_type or not self.aggregate_id:
            raise ValueError("aggregate_type and aggregate_id are required")
        validate_schema_version(self.schema_version)
        actor = self.metadata.get("actor")
        actor_type = self.metadata.get("actor_type")
        assert_non_ai_authoritative_actor(actor, actor_type, operation=f"emit:{self.event_type}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "aggregate_type": self.aggregate_type,
            "aggregate_id": self.aggregate_id,
            "site": self.site,
            "correlation_id": self.correlation_id,
            "causation_id": self.causation_id,
            "occurred_at": self.occurred_at,
            "recorded_at": self.recorded_at,
            "schema_version": self.schema_version,
            "sequence": self.sequence,
            "payload": self.payload,
            "metadata": self.metadata,
        }

    @classmethod
    def from_outbox_row(cls, row: Any) -> "AssuranceEvent":
        """Deserializes an AssuranceEvent from an assurance_outbox row, enforcing schema_version."""
        if isinstance(row, dict):
            d = row
        else:
            d = dict(row)
        schema_ver = d.get("schema_version", 1)
        validate_schema_version(schema_ver)
        payload = json.loads(d["payload_json"]) if isinstance(d.get("payload_json"), str) else (d.get("payload") or {})
        metadata = json.loads(d["metadata_json"]) if isinstance(d.get("metadata_json"), str) else (d.get("metadata") or {})
        return cls(
            event_id=d["event_id"],
            event_type=d["event_type"],
            aggregate_type=d["aggregate_type"],
            aggregate_id=d["aggregate_id"],
            site=d.get("site"),
            correlation_id=d["correlation_id"],
            causation_id=d.get("causation_id"),
            occurred_at=d["occurred_at"],
            recorded_at=d["recorded_at"],
            schema_version=schema_ver,
            sequence=int(d.get("sequence_num", d.get("sequence", 1))),
            payload=payload,
            metadata=metadata,
        )


def build_event(
    *,
    event_type: str,
    aggregate_id: str,
    site: Optional[str] = None,
    aggregate_type: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    evidence_trace: Optional[Dict[str, Any]] = None,
    correlation_id: Optional[str] = None,
    causation_id: Optional[str] = None,
    occurred_at: Optional[str] = None,
    recorded_at: Optional[str] = None,
    sequence: int = 1,
    schema_version: int = CURRENT_SCHEMA_VERSION,
    actor: str = "system",
    actor_type: str = "system",
    event_id: Optional[str] = None,
) -> AssuranceEvent:
    """Factory that builds a validated, append-only AssuranceEvent with full evidence provenance."""
    if event_type not in EVENT_TAXONOMY:
        raise ValueError(f"Unknown event_type {event_type!r}. Must be one of {sorted(EVENT_TAXONOMY)}")

    assert_non_ai_authoritative_actor(actor, actor_type, operation=f"build_event:{event_type}")
    validate_schema_version(schema_version)

    tax = EVENT_TAXONOMY[event_type]
    agg_type = aggregate_type or tax["aggregate_type"]
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    occ_at = occurred_at or now_str
    rec_at = recorded_at or now_str
    ev_id = event_id or f"evt-{uuid.uuid4()}"
    corr_id = correlation_id or ev_id

    pay = dict(payload or {})
    meta = dict(metadata or {})
    meta.setdefault("domain", tax["domain"])
    meta.setdefault("actor", actor)
    meta.setdefault("actor_type", actor_type)

    # Preserve evidence-first fields (Section 2)
    if evidence_trace is not None:
        trace = build_evidence_trace(
            source=evidence_trace.get("source", pay.get("source", "persisted_evidence")),
            observed_at=evidence_trace.get("observed_at", occ_at),
            session_id=evidence_trace.get("session_id"),
            confidence=evidence_trace.get("confidence", 1.0),
            stale=evidence_trace.get("stale", False),
            raw_reference=evidence_trace.get("raw_reference"),
            normalized_fact=evidence_trace.get("normalized_fact"),
            synthetic=bool(evidence_trace.get("synthetic") or pay.get("synthetic")),
            scenario_id=evidence_trace.get("scenario_id") or pay.get("scenario_id"),
        )
    else:
        is_synth = bool(pay.get("synthetic") or meta.get("synthetic") or pay.get("source") == "synthetic_test")
        trace = build_evidence_trace(
            source=pay.get("source", meta.get("source", "persisted_evidence")),
            observed_at=pay.get("observed_at", occ_at),
            session_id=pay.get("session_id", meta.get("session_id")),
            confidence=float(pay.get("confidence", meta.get("confidence", 1.0))),
            stale=bool(pay.get("stale", meta.get("stale", False))),
            raw_reference=pay.get("raw_reference", pay.get("source_command")),
            normalized_fact=pay.get("normalized_fact", pay.get("current_state", pay.get("status"))),
            synthetic=is_synth,
            scenario_id=pay.get("scenario_id", meta.get("scenario_id")),
        )
    meta["evidence_trace"] = trace
    if trace.get("synthetic"):
        meta["synthetic"] = True
        meta["source"] = "synthetic_test"
        if trace.get("scenario_id"):
            meta["scenario_id"] = trace["scenario_id"]

    return AssuranceEvent(
        event_id=ev_id,
        event_type=event_type,
        aggregate_type=agg_type,
        aggregate_id=str(aggregate_id),
        site=site,
        correlation_id=corr_id,
        causation_id=causation_id,
        occurred_at=occ_at,
        recorded_at=rec_at,
        schema_version=schema_version,
        sequence=int(sequence),
        payload=pay,
        metadata=meta,
    )
