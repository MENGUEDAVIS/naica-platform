"""
NAICA — Continuous Infrastructure Assurance Event Architecture Package (v1).
"""

from naica.events.actions import (
    approve_treatment_with_event,
    execute_treatment_with_event,
    plan_treatment_with_event,
    reject_treatment_with_event,
    resolve_incident_with_event,
)
from naica.events.envelope import (
    CURRENT_SCHEMA_VERSION,
    DOMAIN_OWNERSHIP,
    EVENT_TAXONOMY,
    SUPPORTED_SCHEMA_VERSIONS,
    AssuranceEvent,
    AutonomousAIAuthorityError,
    SchemaVersionError,
    assert_non_ai_authoritative_actor,
    build_event,
    build_evidence_trace,
    validate_schema_version,
)
from naica.events.invalidation import invalidate_caches_for_event
from naica.events.outbox import (
    count_outbox_events,
    emit_outbox_event,
    emit_outbox_events_batch,
    get_outbox_event,
    list_outbox_events,
    next_aggregate_sequence,
)
from naica.events.projections import (
    get_fleet_operations_projection,
    get_incident_projection,
    get_site_assurance_projection,
    list_incident_projections,
    rebuild_projection,
    update_projection_from_event,
)
from naica.events.schema import EVENT_ARCHITECTURE_MIGRATIONS, apply_event_migrations
from naica.events.worker import (
    AssuranceOutboxWorker,
    EventConsumer,
    LLMReadOnlyEventConsumer,
    get_aggregate_watermark,
    get_worker_health_snapshot,
    trace_causal_chain,
)

__all__ = [
    "CURRENT_SCHEMA_VERSION",
    "DOMAIN_OWNERSHIP",
    "EVENT_ARCHITECTURE_MIGRATIONS",
    "EVENT_TAXONOMY",
    "SUPPORTED_SCHEMA_VERSIONS",
    "AssuranceEvent",
    "AssuranceOutboxWorker",
    "AutonomousAIAuthorityError",
    "EventConsumer",
    "LLMReadOnlyEventConsumer",
    "SchemaVersionError",
    "apply_event_migrations",
    "approve_treatment_with_event",
    "assert_non_ai_authoritative_actor",
    "build_event",
    "build_evidence_trace",
    "count_outbox_events",
    "emit_outbox_event",
    "emit_outbox_events_batch",
    "execute_treatment_with_event",
    "get_aggregate_watermark",
    "get_fleet_operations_projection",
    "get_incident_projection",
    "get_outbox_event",
    "get_site_assurance_projection",
    "get_worker_health_snapshot",
    "invalidate_caches_for_event",
    "list_incident_projections",
    "list_outbox_events",
    "next_aggregate_sequence",
    "plan_treatment_with_event",
    "rebuild_projection",
    "reject_treatment_with_event",
    "resolve_incident_with_event",
    "trace_causal_chain",
    "update_projection_from_event",
    "validate_schema_version",
]
