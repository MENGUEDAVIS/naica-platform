"""
NAICA — Continuous Infrastructure Assurance Event Architecture Validation Suite (v1).

Validates Sections 1–23 on an isolated disposable copy of `backend/data/naica.db`:
- Strict protection of `backend/data/naica.db` (SOURCE_DB_UNCHANGED = true, 0 mutations, 0 migrations on source DB)
- Generic append-only event envelope & all 25 event types in EVENT_TAXONOMY
- Evidence-first provenance trace (source, observed_at, session_id, confidence, stale, raw_reference, normalized_fact)
- Transactional atomicity (domain state change + outbox event commit or roll back together)
- 10x duplicate event replay & consumer idempotency (`assurance_processed_events`)
- Per-aggregate ordering enforcement (`assurance_aggregate_offsets` — prevents out-of-order DOWN overwriting newer UP)
- Causation & correlation chains (`EvidenceObserved -> ComplianceEvaluationChanged -> AlertOpened`)
- Retry & poison event Dead-Letter Queue (`processing_status = 'dead_letter'`)
- Schema version validation & rejection (`SchemaVersionError`)
- Read-model projections (`site_assurance_projection`, `fleet_operations_projection`, `incident_projection`) & `rebuild_projection`
- Event-driven selective cache invalidation (`TopologyChanged` preserves static lifecycle catalog)
- Audited human actions & strict prohibition of autonomous AI / LLM authority (`AutonomousAIAuthorityError`)
- Event & projection latency/throughput benchmarks + `/assurance` non-regression
"""

from dataclasses import FrozenInstanceError
from pathlib import Path
import sqlite3
import time
from typing import Any, Dict

import pytest

from naica.assurance import store as assurance_store
from naica.assurance import workspace as assurance_workspace
from naica.database import db
from naica.events import (
    DOMAIN_OWNERSHIP,
    EVENT_TAXONOMY,
    AssuranceEvent,
    AssuranceOutboxWorker,
    AutonomousAIAuthorityError,
    EventConsumer,
    LLMReadOnlyEventConsumer,
    SchemaVersionError,
    approve_treatment_with_event,
    build_event,
    count_outbox_events,
    emit_outbox_event,
    execute_treatment_with_event,
    get_aggregate_watermark,
    get_fleet_operations_projection,
    get_incident_projection,
    get_outbox_event,
    get_site_assurance_projection,
    invalidate_caches_for_event,
    list_incident_projections,
    list_outbox_events,
    plan_treatment_with_event,
    rebuild_projection,
    reject_treatment_with_event,
    resolve_incident_with_event,
    trace_causal_chain,
)
from naica.operational import service as ops_service
from naica.operational.harness import (
    NetworkCallGuard,
    OfflineScenarioSandbox,
    SourceDatabaseIntegrityTracker,
)


SOURCE_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "naica.db"

if not SOURCE_DB_PATH.exists():
    pytest.skip("Base locale CFAO data/naica.db indisponible", allow_module_level=True)

with sqlite3.connect(SOURCE_DB_PATH) as _conn:
    if _conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 0:
        pytest.skip("Base CFAO de référence requise (77 équipements réels)", allow_module_level=True)


@pytest.fixture(scope="module")
def source_db_tracker() -> SourceDatabaseIntegrityTracker:
    if not SOURCE_DB_PATH.exists():
        pytest.skip("Base locale CFAO data/naica.db indisponible")
    with sqlite3.connect(SOURCE_DB_PATH) as conn:
        if conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 0:
            pytest.skip("Base CFAO de référence vide (aucun équipement)")
    tracker = SourceDatabaseIntegrityTracker(SOURCE_DB_PATH)
    yield tracker
    assert tracker.verify_unchanged(), "CRITICAL: Source CFAO database backend/data/naica.db was mutated!"


@pytest.fixture(autouse=True)
def network_guard():
    guard = NetworkCallGuard()
    with guard.activate():
        yield guard
    assert guard.count == 0


def test_01_source_db_protection_and_domain_ownership(source_db_tracker: SourceDatabaseIntegrityTracker):
    """Sections 2, 12 & Data Safety: Source DB remains untouched; domain ownership boundaries are documented."""
    assert source_db_tracker.verify_unchanged() is True
    assert source_db_tracker.mutations_detected == 0

    expected_domains = {
        "discovery",
        "network_truth",
        "compliance",
        "vulnerability",
        "lifecycle",
        "renewal",
        "operational_assurance",
        "treatment",
    }
    assert set(DOMAIN_OWNERSHIP.keys()) == expected_domains
    for dom, spec in DOMAIN_OWNERSHIP.items():
        assert len(spec["owned_tables"]) >= 1, f"Domain {dom} missing owned_tables"
        assert len(spec["owned_events"]) >= 1, f"Domain {dom} missing owned_events"


def test_02_event_envelope_and_full_25_event_taxonomy():
    """Sections 2, 3 & 4: Validates generic append-only envelope, evidence trace, and all 25 required event types."""
    required_events = {
        "EvidenceObserved",
        "EvidenceBecameStale",
        "DeviceObserved",
        "DeviceReachabilityChanged",
        "DeviceIdentityChanged",
        "InterfaceStateChanged",
        "NeighborChanged",
        "TopologyChanged",
        "ComplianceEvaluationChanged",
        "VulnerabilityApplicabilityChanged",
        "LifecycleStateChanged",
        "RenewalPriorityChanged",
        "AlertOpened",
        "AlertAcknowledged",
        "AlertSuppressed",
        "AlertResolved",
        "AlertReopened",
        "IncidentOpened",
        "IncidentUpdated",
        "IncidentResolved",
        "TreatmentPlanned",
        "TreatmentApproved",
        "TreatmentRejected",
        "TreatmentExecuted",
        "VerificationCompleted",
    }
    assert required_events.issubset(set(EVENT_TAXONOMY.keys()))

    seen_ids = set()
    for etype in sorted(required_events):
        ev = build_event(
            event_type=etype,
            aggregate_id=f"test-agg-{etype}",
            site="Yaounde",
            payload={
                "previous_state": "OLD",
                "current_state": "NEW",
                "source": "synthetic_test",
                "synthetic": True,
                "scenario_id": "scn-taxonomy",
                "session_id": "sess-001",
                "confidence": 0.95,
                "stale": False,
                "raw_reference": "configs:42",
                "normalized_fact": {"state": "NEW"},
            },
        )
        assert ev.event_id not in seen_ids
        seen_ids.add(ev.event_id)
        assert ev.schema_version == 1

        trace = ev.metadata["evidence_trace"]
        assert trace["source"] == "synthetic_test"
        assert trace["synthetic"] is True
        assert trace["scenario_id"] == "scn-taxonomy"
        assert trace["session_id"] == "sess-001"
        assert trace["confidence"] == 0.95
        assert trace["stale"] is False
        assert trace["raw_reference"] == "configs:42"
        assert trace["normalized_fact"] == {"state": "NEW"}

        # Append-only immutability check
        with pytest.raises(FrozenInstanceError):
            ev.event_type = "MutatedEvent"  # type: ignore[misc]


def test_03_transactional_event_state_atomicity():
    """Section 6: Domain state update and outbox event insertion commit or roll back atomically."""
    with OfflineScenarioSandbox("scn-tx-atomicity", SOURCE_DB_PATH) as sb:
        sb.inject_interface_state(
            site="Yaounde",
            hostname="CMACAYDENET8",
            interface_name="Gi1/0/24",
            new_state="DOWN",
        )
        with db.get_conn() as conn:
            res = ops_service.evaluate_site_operations("Yaounde", fresh=True, conn=conn)
            alert_id = res["open_alerts"][0]["id"]

            # 1. Simulate outbox insertion failure via SQLite BEFORE INSERT trigger on assurance_outbox:
            #    Alert state update MUST roll back so we never get "state changed but event missing".
            conn.execute(
                """CREATE TRIGGER fail_outbox_insert
                   BEFORE INSERT ON assurance_outbox
                   BEGIN
                       SELECT RAISE(ABORT, 'simulated_outbox_write_failure');
                   END;"""
            )
            with pytest.raises(sqlite3.IntegrityError, match="simulated_outbox_write_failure"):
                ops_service.acknowledge_alert(alert_id, actor="netops.admin", note="Should roll back", conn=conn)

            alert_after_outbox_fail = ops_service.get_alert_by_id(alert_id, conn=conn)
            assert alert_after_outbox_fail is not None
            assert alert_after_outbox_fail["status"] == "OPEN"
            assert count_outbox_events(conn, event_type="AlertAcknowledged") == 0

            # Remove trigger
            conn.execute("DROP TRIGGER fail_outbox_insert")

            # 2. Simulate failure AFTER outbox insert before commit:
            #    Both alert state update AND outbox event MUST roll back so we never get "event exists but state rolled back".
            def _abort_before_commit(_c: sqlite3.Connection) -> None:
                raise RuntimeError("simulated_post_outbox_domain_failure")

            with pytest.raises(RuntimeError, match="simulated_post_outbox_domain_failure"):
                ops_service.acknowledge_alert(
                    alert_id,
                    actor="netops.admin",
                    note="Should roll back both",
                    conn=conn,
                    before_commit_hook=_abort_before_commit,
                )

            alert_after_hook_fail = ops_service.get_alert_by_id(alert_id, conn=conn)
            assert alert_after_hook_fail is not None
            assert alert_after_hook_fail["status"] == "OPEN"
            assert count_outbox_events(conn, event_type="AlertAcknowledged") == 0

            # 3. Normal atomic execution commits both state change and outbox event together
            ack_res = ops_service.acknowledge_alert(alert_id, actor="netops.admin", note="Atomic commit", conn=conn)
            assert ack_res["status"] == "ACKNOWLEDGED"
            assert ack_res.get("event_id")

            alert_committed = ops_service.get_alert_by_id(alert_id, conn=conn)
            assert alert_committed is not None
            assert alert_committed["status"] == "ACKNOWLEDGED"
            outbox_ev = get_outbox_event(conn, ack_res["event_id"])
            assert outbox_ev is not None
            assert outbox_ev["event_type"] == "AlertAcknowledged"
            assert outbox_ev["payload"]["acknowledged_by"] == "netops.admin"


def test_04_duplicate_event_replay_10x_and_consumer_idempotency():
    """Sections 8 & 15: Process event once, replay same event 10x, restart worker, replay pending, rebuild projections."""
    with OfflineScenarioSandbox("scn-idempotency-10x", SOURCE_DB_PATH) as sb:
        with db.get_conn() as conn:
            ops_service.evaluate_site_operations("Yaounde", fresh=True, conn=conn)

        # Inject 1 compliance transition PASS -> FAIL
        sb.inject_compliance_transition(
            site="Yaounde",
            hostname="CMACAYDENET8",
            policy_id="CIS-IOS-1.1",
            new_state="FAIL",
        )
        with db.get_conn() as conn:
            ops_service.evaluate_site_operations("Yaounde", fresh=True, conn=conn)

            side_effect_counter = {"executions": 0}

            def _counting_handler(_c: sqlite3.Connection, ev: AssuranceEvent) -> Dict[str, Any]:
                side_effect_counter["executions"] += 1
                return {"handled_event_id": ev.event_id}

            worker1 = AssuranceOutboxWorker()
            worker1.register_consumer(EventConsumer(name="counting_idempotent_consumer", handler=_counting_handler))

            # Process all pending events once
            processed_total = 0
            while True:
                b = worker1.poll_and_process(conn, batch_size=500)
                processed_total += b["processed_count"]
                if b["claimed_count"] == 0:
                    break
            assert processed_total >= 2
            initial_executions = side_effect_counter["executions"]
            assert initial_executions == processed_total

            comp_events = list_outbox_events(conn, event_type="ComplianceEvaluationChanged", site="Yaounde")
            assert len(comp_events) >= 1
            target_event_id = comp_events[-1]["event_id"]

            # Capture counts of findings, alerts, incidents, treatments before 10x replay
            def _domain_counts() -> Dict[str, int]:
                cur = conn.cursor()
                return {
                    "findings": cur.execute("SELECT COUNT(*) FROM policy_evaluations WHERE policy_id = 'CIS-IOS-1.1'").fetchone()[0],
                    "alerts": cur.execute("SELECT COUNT(*) FROM operational_alerts WHERE site = 'Yaounde'").fetchone()[0],
                    "incidents": cur.execute("SELECT COUNT(*) FROM operational_incidents WHERE site = 'Yaounde'").fetchone()[0],
                    "treatments": cur.execute("SELECT COUNT(*) FROM compliance_treatments").fetchone()[0],
                }

            counts_before = _domain_counts()

            # Replay the exact same event 10 times
            replay_res = worker1.replay_event(conn, target_event_id, times=10)
            assert replay_res["replay_times"] == 10
            assert side_effect_counter["executions"] == initial_executions  # 0 duplicate executions!

            # Restart worker (new instance) and poll pending events
            worker2 = AssuranceOutboxWorker()
            worker2.register_consumer(EventConsumer(name="counting_idempotent_consumer", handler=_counting_handler))
            restart_poll = worker2.poll_and_process(conn)
            assert restart_poll["claimed_count"] == 0
            assert side_effect_counter["executions"] == initial_executions

            # Rebuild projections and verify identical domain counts & zero duplicates
            rebuild_projection("all", site="Yaounde", conn=conn)
            counts_after = _domain_counts()
            assert counts_after == counts_before


def test_05_per_aggregate_ordering_enforcement():
    """Section 9: DeviceReachabilityChanged DOWN (seq=1) arriving after UP (seq=2) must not overwrite UP."""
    with OfflineScenarioSandbox("scn-ordering", SOURCE_DB_PATH) as _sb:
        with db.get_conn() as conn:
            ev_down = build_event(
                event_type="DeviceReachabilityChanged",
                aggregate_type="device",
                aggregate_id="CMACAYDENET8",
                site="Yaounde",
                occurred_at="2026-10-17 10:00:00",
                sequence=1,
                payload={
                    "hostname": "CMACAYDENET8",
                    "previous_state": "UP",
                    "current_state": "DOWN",
                    "source": "synthetic_test",
                    "synthetic": True,
                    "scenario_id": "scn-ordering",
                },
            )
            ev_up = build_event(
                event_type="DeviceReachabilityChanged",
                aggregate_type="device",
                aggregate_id="CMACAYDENET8",
                site="Yaounde",
                occurred_at="2026-10-17 10:05:00",
                sequence=2,
                payload={
                    "hostname": "CMACAYDENET8",
                    "previous_state": "DOWN",
                    "current_state": "UP",
                    "source": "synthetic_test",
                    "synthetic": True,
                    "scenario_id": "scn-ordering",
                },
            )

            # Emit and process the newer UP event (seq=2) first, then emit the delayed DOWN event (seq=1)
            emit_outbox_event(conn, ev_up, auto_sequence=False)
            conn.commit()

            worker = AssuranceOutboxWorker()
            res1 = worker.poll_and_process(conn)
            assert res1["processed_count"] >= 1
            assert res1["out_of_order_skipped"] == 0

            wm_after_up = get_aggregate_watermark(conn, "aggregate_state_tracker", "device", "CMACAYDENET8")
            assert wm_after_up is not None
            assert wm_after_up["last_sequence_num"] == 2
            assert wm_after_up["last_state"]["state"] == "UP"

            # Now deliver the stale/delayed DOWN event (seq=1, occurred_at=10:00:00)
            emit_outbox_event(conn, ev_down, auto_sequence=False)
            conn.commit()

            res2 = worker.poll_and_process(conn)
            assert res2["processed_count"] == 1
            assert res2["out_of_order_skipped"] >= 1

            wm_after_stale_down = get_aggregate_watermark(conn, "aggregate_state_tracker", "device", "CMACAYDENET8")
            assert wm_after_stale_down is not None
            assert wm_after_stale_down["last_sequence_num"] == 2
            assert wm_after_stale_down["last_state"]["state"] == "UP"  # Newer UP state preserved!
            assert wm_after_stale_down["last_event_id"] == ev_up.event_id


def test_06_causation_and_correlation_chain():
    """Section 10: EvidenceObserved -> ComplianceEvaluationChanged -> AlertOpened traceable as one causal chain."""
    with OfflineScenarioSandbox("scn-causal-chain", SOURCE_DB_PATH) as _sb:
        with db.get_conn() as conn:
            ev1 = build_event(
                event_type="EvidenceObserved",
                aggregate_type="evidence",
                aggregate_id="CMACAYDENET8:cfg:101",
                site="Yaounde",
                occurred_at="2026-10-17 11:00:00",
                sequence=1,
                payload={
                    "hostname": "CMACAYDENET8",
                    "raw_reference": "configs:101",
                    "normalized_fact": "no ip http server missing",
                    "source": "synthetic_test",
                    "synthetic": True,
                    "scenario_id": "scn-causal-chain",
                },
            )
            ev2 = build_event(
                event_type="ComplianceEvaluationChanged",
                aggregate_type="compliance",
                aggregate_id="CMACAYDENET8:CIS-HTTP-DISABLE",
                site="Yaounde",
                correlation_id=ev1.correlation_id,
                causation_id=ev1.event_id,
                occurred_at="2026-10-17 11:00:01",
                sequence=1,
                payload={
                    "hostname": "CMACAYDENET8",
                    "policy_id": "CIS-HTTP-DISABLE",
                    "previous_state": "PASS",
                    "current_state": "FAIL",
                    "source": "synthetic_test",
                    "synthetic": True,
                    "scenario_id": "scn-causal-chain",
                },
            )
            ev3 = build_event(
                event_type="AlertOpened",
                aggregate_type="alert",
                aggregate_id="ALT-YAOU-HTTP0001",
                site="Yaounde",
                correlation_id=ev1.correlation_id,
                causation_id=ev2.event_id,
                occurred_at="2026-10-17 11:00:02",
                sequence=1,
                payload={
                    "alert_id": "ALT-YAOU-HTTP0001",
                    "device_hostname": "CMACAYDENET8",
                    "finding_type": "compliance",
                    "target": "CIS-HTTP-DISABLE",
                    "current_state": "OPEN",
                    "source": "synthetic_test",
                    "synthetic": True,
                    "scenario_id": "scn-causal-chain",
                },
            )
            emit_outbox_event(conn, ev1, auto_sequence=False)
            emit_outbox_event(conn, ev2, auto_sequence=False)
            emit_outbox_event(conn, ev3, auto_sequence=False)
            conn.commit()

            chain = trace_causal_chain(conn, ev1.correlation_id)
            assert [c["event_type"] for c in chain] == [
                "EvidenceObserved",
                "ComplianceEvaluationChanged",
                "AlertOpened",
            ]
            assert chain[0]["causation_id"] is None
            assert chain[1]["causation_id"] == ev1.event_id
            assert chain[1]["caused_by_event_type"] == "EvidenceObserved"
            assert chain[2]["causation_id"] == ev2.event_id
            assert chain[2]["caused_by_event_type"] == "ComplianceEvaluationChanged"


def test_07_retry_and_poison_event_dead_letter_queue():
    """Section 16: Poison events retry up to max_retries and transition to dead_letter preserving error & traceback."""
    with OfflineScenarioSandbox("scn-dlq", SOURCE_DB_PATH) as _sb:
        with db.get_conn() as conn:
            poison_ev = build_event(
                event_type="TopologyChanged",
                aggregate_type="topology",
                aggregate_id="Yaounde:poison",
                site="Yaounde",
                payload={
                    "poison": True,
                    "source": "synthetic_test",
                    "synthetic": True,
                    "scenario_id": "scn-dlq",
                },
            )
            emit_outbox_event(conn, poison_ev)
            conn.commit()

            def _failing_consumer(_c: sqlite3.Connection, ev: AssuranceEvent) -> Dict[str, Any]:
                if ev.payload.get("poison"):
                    raise RuntimeError("deterministic_poison_consumer_error")
                return {}

            worker = AssuranceOutboxWorker(
                max_retries=3,
                consumers=[EventConsumer(name="poison_test_consumer", handler=_failing_consumer)],
            )

            # Attempt 1 -> status = 'failed', retry_count = 1
            r1 = worker.poll_and_process(conn)
            assert r1["failed_count"] == 1
            row1 = get_outbox_event(conn, poison_ev.event_id)
            assert row1 is not None
            assert row1["processing_status"] == "failed"
            assert row1["retry_count"] == 1
            assert row1["first_failure_at"] is not None
            assert "deterministic_poison_consumer_error" in (row1["last_error"] or "")

            # Attempt 2 -> status = 'failed', retry_count = 2
            r2 = worker.poll_and_process(conn)
            assert r2["failed_count"] == 1
            row2 = get_outbox_event(conn, poison_ev.event_id)
            assert row2 is not None
            assert row2["processing_status"] == "failed"
            assert row2["retry_count"] == 2

            # Attempt 3 -> threshold reached -> status = 'dead_letter', retry_count = 3
            r3 = worker.poll_and_process(conn)
            assert r3["dead_letter_count"] == 1
            row3 = get_outbox_event(conn, poison_ev.event_id)
            assert row3 is not None
            assert row3["processing_status"] == "dead_letter"
            assert row3["retry_count"] == 3
            assert row3["first_failure_at"] == row1["first_failure_at"]
            assert row3["last_failure_at"] is not None
            assert "RuntimeError: deterministic_poison_consumer_error" in (row3["last_error"] or "")
            assert "Traceback" in (row3["last_traceback"] or "")

            # Subsequent poll ignores dead_letter events without dropping them from assurance_outbox
            r4 = worker.poll_and_process(conn)
            assert r4["claimed_count"] == 0
            assert get_outbox_event(conn, poison_ev.event_id) is not None


def test_08_schema_version_rejection():
    """Section 17: Unsupported schema_version is rejected at creation and by worker deserialization."""
    with pytest.raises(SchemaVersionError):
        build_event(
            event_type="DeviceObserved",
            aggregate_id="CMACAYDENET8",
            site="Yaounde",
            schema_version=99,
        )

    with OfflineScenarioSandbox("scn-schema-ver", SOURCE_DB_PATH) as _sb:
        with db.get_conn() as conn:
            # Insert a raw outbox event with unsupported schema_version = 2
            conn.execute(
                """INSERT INTO assurance_outbox (
                       event_id, event_type, aggregate_type, aggregate_id, site,
                       correlation_id, causation_id, sequence_num,
                       payload_json, metadata_json, occurred_at, recorded_at,
                       processing_status, retry_count, schema_version
                   ) VALUES (
                       'evt-unsupported-v2', 'DeviceObserved', 'device', 'CMACAYDENET8', 'Yaounde',
                       'evt-unsupported-v2', NULL, 1,
                       '{"hostname":"CMACAYDENET8"}', '{"actor":"system","source":"synthetic_test","synthetic":true}',
                       '2026-10-17 12:00:00', '2026-10-17 12:00:00',
                       'pending', 0, 2
                   )"""
            )
            conn.commit()

            worker = AssuranceOutboxWorker(max_retries=1)
            res = worker.poll_and_process(conn)
            assert res["dead_letter_count"] == 1
            schema_rejected_results = [r for r in res["results"] if r.get("event_id") == "evt-unsupported-v2"]
            assert len(schema_rejected_results) == 1
            assert schema_rejected_results[0]["schema_rejected"] is True

            outbox_row = get_outbox_event(conn, "evt-unsupported-v2")
            assert outbox_row is not None
            assert outbox_row["processing_status"] == "dead_letter"
            assert "SchemaVersionError" in (outbox_row["last_error"] or "")


def test_09_read_models_and_deterministic_projection_rebuild():
    """Sections 13 & 14: Projections can be deleted and deterministically rebuilt from domain state/events."""
    with OfflineScenarioSandbox("scn-projections", SOURCE_DB_PATH) as sb:
        # Inject correlated core + downstream outage on Yaounde to produce alerts and an incident
        sb.inject_reachability("Yaounde", "CMACAYDENET2", "UNREACHABLE")
        sb.inject_reachability("Yaounde", "CMACAYDENET1", "UNREACHABLE")
        sb.inject_reachability("Yaounde", "CMACAYDENET5", "UNREACHABLE")

        with db.get_conn() as conn:
            ops_service.evaluate_site_operations("Yaounde", fresh=True, conn=conn)
            ops_service.evaluate_site_operations("Beach", fresh=True, conn=conn)
            ops_service.evaluate_site_operations("Ngaoundere", fresh=True, conn=conn)

            worker = AssuranceOutboxWorker()
            worker.poll_and_process(conn, batch_size=500)

            # Build baseline projections across all sites
            rebuild_projection("all", conn=conn)
            yaounde_before = get_site_assurance_projection("Yaounde", conn=conn)
            beach_before = get_site_assurance_projection("Beach", conn=conn)
            ngaoundere_before = get_site_assurance_projection("Ngaoundere", conn=conn)
            fleet_before = get_fleet_operations_projection(conn=conn)
            incidents_before = list_incident_projections(site="Yaounde", conn=conn)

            assert yaounde_before is not None
            assert yaounde_before["trust_state"] == "AUTHORITATIVE"
            assert yaounde_before["open_alerts_count"] >= 3
            assert yaounde_before["active_incidents_count"] >= 1
            assert yaounde_before["projection"]["authoritative_evidence_store"] is False

            assert beach_before is not None
            assert beach_before["trust_state"] == "PARTIAL"

            assert ngaoundere_before is not None
            assert ngaoundere_before["trust_state"] == "LIMITED"
            assert ngaoundere_before["campus_topology_state"] == "insufficient_knowledge"

            assert fleet_before is not None
            assert fleet_before["multi_site_map_authoritative"] is False
            assert fleet_before["active_incidents"] >= 1
            assert len(incidents_before) >= 1

            # Delete all 3 projection tables completely
            conn.execute("DELETE FROM site_assurance_projection")
            conn.execute("DELETE FROM fleet_operations_projection")
            conn.execute("DELETE FROM incident_projection")
            conn.commit()

            assert get_site_assurance_projection("Yaounde", conn=conn) is None
            assert get_fleet_operations_projection(conn=conn) is None
            assert len(list_incident_projections(conn=conn)) == 0

            # Rebuild projections from persisted domain state/events
            rebuild_projection("all", conn=conn)

            yaounde_after = get_site_assurance_projection("Yaounde", conn=conn)
            fleet_after = get_fleet_operations_projection(conn=conn)
            incidents_after = list_incident_projections(site="Yaounde", conn=conn)

            assert yaounde_after is not None
            assert yaounde_after["projection"] == yaounde_before["projection"]
            assert fleet_after is not None
            assert fleet_after["projection"] == fleet_before["projection"]
            assert [i["projection"] for i in incidents_after] == [i["projection"] for i in incidents_before]


def test_10_event_driven_selective_cache_invalidation():
    """Section 11: TopologyChanged invalidates site topology, site assurance, and renewal, but NOT static lifecycle catalog."""
    with OfflineScenarioSandbox("scn-cache-inv", SOURCE_DB_PATH) as _sb:
        # Warm static lifecycle catalog + site caches for Yaounde and Beach
        assurance_store.list_lifecycle_entries()
        assert len(assurance_store._LIFECYCLE_ENTRIES_CACHE) > 0

        assurance_workspace.build_site_assurance("Yaounde", fresh=True)
        assurance_workspace.build_site_assurance("Beach", fresh=True)
        assurance_workspace._TOPOLOGY_CACHE["Yaounde"] = (time.time(), {"site": "Yaounde"})
        assurance_workspace._RENEWAL_CACHE["Yaounde"] = (time.time(), {"site": "Yaounde"})
        assurance_workspace._COMPLIANCE_CACHE["Yaounde"] = (time.time(), {"site": "Yaounde"})
        assurance_workspace._TOPOLOGY_CACHE["Beach"] = (time.time(), {"site": "Beach"})

        topo_ev = build_event(
            event_type="TopologyChanged",
            aggregate_type="topology",
            aggregate_id="Yaounde",
            site="Yaounde",
            payload={
                "site": "Yaounde",
                "current_state": "recomputed",
                "source": "synthetic_test",
                "synthetic": True,
                "scenario_id": "scn-cache-inv",
            },
        )
        inv_report = invalidate_caches_for_event(topo_ev)

        assert "site_topology" in inv_report["invalidated_scopes"]
        assert "site_assurance" in inv_report["invalidated_scopes"]
        assert "topology_dependent_renewal" in inv_report["invalidated_scopes"]
        assert inv_report["static_lifecycle_catalog_invalidated"] is False

        # Yaounde topology, assurance, and renewal caches were evicted
        assert "Yaounde" not in assurance_workspace._TOPOLOGY_CACHE
        assert "Yaounde" not in assurance_workspace._RENEWAL_CACHE
        assert not any(
            isinstance(k, tuple) and len(k) >= 3 and k[2] == "Yaounde"
            for k in assurance_workspace._ASSURANCE_CACHE
        )

        # Static lifecycle catalog and Beach topology cache remain intact!
        assert len(assurance_store._LIFECYCLE_ENTRIES_CACHE) > 0
        assert "Yaounde" in assurance_workspace._COMPLIANCE_CACHE
        assert "Beach" in assurance_workspace._TOPOLOGY_CACHE


def test_11_human_audit_events_and_treatment_incident_lifecycle():
    """Section 20: Human actions (acknowledge, suppress, approve treatment, resolve incident) emit audited domain events with actor identity."""
    with OfflineScenarioSandbox("scn-audit-events", SOURCE_DB_PATH) as sb:
        sb.inject_reachability("Yaounde", "CMACAYDENET2", "UNREACHABLE")
        sb.inject_reachability("Yaounde", "CMACAYDENET1", "UNREACHABLE")
        with db.get_conn() as conn:
            res = ops_service.evaluate_site_operations("Yaounde", fresh=True, conn=conn)

            alert_id = res["open_alerts"][0]["id"]
            inc_id = res["active_incidents"][0]["id"]

            # 1. Acknowledge, Suppress, Unsuppress, Resolve, Reopen alert
            r_ack = ops_service.acknowledge_alert(alert_id, actor="alice.netops", note="Investigating", conn=conn)
            r_sup = ops_service.suppress_alert(alert_id, actor="alice.netops", reason="maintenance_window", conn=conn)
            r_uns = ops_service.unsuppress_alert(alert_id, actor="alice.netops", reason="Window ended", conn=conn)
            r_res = ops_service.resolve_alert(
                alert_id,
                actor="bob.secops",
                resolution_reason="fixed",
                verification_source="synthetic",
                conn=conn,
            )
            r_reo = ops_service.reopen_alert(alert_id, actor="bob.secops", reason="Regression detected", conn=conn)

            # 2. Plan, Approve, Reject, Execute treatment
            t_plan = plan_treatment_with_event(
                policy_id="CIS-SSH-V2",
                scope_type="device",
                scope_value="CMACAYDENET8",
                option_id="opt-ssh-v2",
                actor="alice.netops",
                site="Yaounde",
                conn=conn,
            )
            t_app = approve_treatment_with_event(
                policy_id="CIS-SSH-V2",
                scope_type="device",
                scope_value="CMACAYDENET8",
                option_id="opt-ssh-v2",
                actor="ciso.approver",
                site="Yaounde",
                conn=conn,
            )
            t_exec = execute_treatment_with_event(
                policy_id="CIS-SSH-V2",
                scope_type="device",
                scope_value="CMACAYDENET8",
                option_id="opt-ssh-v2",
                actor="alice.netops",
                site="Yaounde",
                verification_source="synthetic",
                conn=conn,
            )
            t_rej = reject_treatment_with_event(
                policy_id="CIS-SNMP-V3",
                scope_type="device",
                scope_value="CMACAYDENET8",
                option_id="opt-snmp-v3",
                actor="ciso.approver",
                reason="Requires change freeze window",
                site="Yaounde",
                conn=conn,
            )

            # 3. Resolve incident
            inc_res = resolve_incident_with_event(
                inc_id,
                actor="bob.secops",
                resolution_reason="fixed",
                resolution_summary="Core switch power restored",
                verification_source="synthetic",
                conn=conn,
            )

            # Verify emitted events carry human actor identity
            for ev_id, expected_type, expected_actor in [
                (r_ack["event_id"], "AlertAcknowledged", "alice.netops"),
                (r_sup["event_id"], "AlertSuppressed", "alice.netops"),
                (r_uns["event_id"], "AlertReopened", "alice.netops"),
                (r_res["event_id"], "AlertResolved", "bob.secops"),
                (r_reo["event_id"], "AlertReopened", "bob.secops"),
                (t_plan["event_id"], "TreatmentPlanned", "alice.netops"),
                (t_app["event_id"], "TreatmentApproved", "ciso.approver"),
                (t_exec["event_id"], "TreatmentExecuted", "alice.netops"),
                (t_rej["event_id"], "TreatmentRejected", "ciso.approver"),
                (inc_res["event_id"], "IncidentResolved", "bob.secops"),
            ]:
                ev_row = get_outbox_event(conn, ev_id)
                assert ev_row is not None
                assert ev_row["event_type"] == expected_type
                assert ev_row["metadata"]["actor"] == expected_actor
                assert ev_row["metadata"]["actor_type"] == "human"


def test_12_no_autonomous_ai_authority():
    """Section 21: LLM may summarize/explain events read-only, but must never author events or mutate domain state."""
    with OfflineScenarioSandbox("scn-ai-guard", SOURCE_DB_PATH) as sb:
        sb.inject_interface_state("Yaounde", "CMACAYDENET8", "Gi1/0/24", "DOWN")
        with db.get_conn() as conn:
            res = ops_service.evaluate_site_operations("Yaounde", fresh=True, conn=conn)
            alert_id = res["open_alerts"][0]["id"]

            outbox_evs = list_outbox_events(conn, site="Yaounde")
            assert len(outbox_evs) >= 1
            corr_id = outbox_evs[0]["correlation_id"]

            # LLM read-only summary is permitted and explicitly marked non-authoritative
            llm_consumer = LLMReadOnlyEventConsumer()
            summary = llm_consumer.summarize_causal_chain(conn, corr_id)
            assert summary["authoritative"] is False
            assert summary["event_count"] >= 1
            assert len(summary["recommended_investigation"]) >= 1

            # Any attempt by an LLM actor to author events or mutate alerts/treatments/incidents is blocked
            with pytest.raises(AutonomousAIAuthorityError):
                build_event(event_type="AlertAcknowledged", aggregate_id=alert_id, actor="llm", actor_type="llm")

            with pytest.raises(AutonomousAIAuthorityError):
                ops_service.acknowledge_alert(alert_id, actor="llm_assistant", conn=conn)

            with pytest.raises(AutonomousAIAuthorityError):
                ops_service.suppress_alert(alert_id, actor="ai_agent", reason="planned_change", conn=conn)

            with pytest.raises(AutonomousAIAuthorityError):
                approve_treatment_with_event(
                    policy_id="CIS-SSH-V2",
                    scope_type="device",
                    scope_value="CMACAYDENET8",
                    option_id="opt-1",
                    actor="autonomous_ai",
                    conn=conn,
                )

            with pytest.raises(AutonomousAIAuthorityError):
                resolve_incident_with_event("INC-TEST", actor="llm:copilot", resolution_reason="fixed", conn=conn)


def test_13_event_architecture_performance_and_assurance_non_regression(
    source_db_tracker: SourceDatabaseIntegrityTracker,
):
    """Section 22: Benchmarks event insert, poll, processing, projection update, replay throughput, and /assurance."""
    with OfflineScenarioSandbox("scn-perf-bench", SOURCE_DB_PATH) as _sb:
        with db.get_conn() as conn:
            # 1. Measure single-event insert latency (100 events)
            n_events = 100
            t0 = time.perf_counter()
            emitted_ids = []
            for i in range(n_events):
                ev = build_event(
                    event_type="EvidenceObserved",
                    aggregate_type="evidence",
                    aggregate_id=f"CMACAYDENET8:bench:{i}",
                    site="Yaounde",
                    sequence=i + 1,
                    payload={
                        "index": i,
                        "source": "synthetic_test",
                        "synthetic": True,
                        "scenario_id": "scn-perf-bench",
                    },
                )
                emit_outbox_event(conn, ev, auto_sequence=False)
                emitted_ids.append(ev.event_id)
            conn.commit()
            insert_total_s = max(time.perf_counter() - t0, 1e-9)
            avg_insert_ms = (insert_total_s * 1000.0) / n_events
            insert_throughput_eps = n_events / insert_total_s

            # 2. Measure outbox polling & worker processing latency
            worker = AssuranceOutboxWorker()
            proc_res = worker.poll_and_process(conn, batch_size=200)
            assert proc_res["processed_count"] == n_events
            poll_latency_ms = proc_res["poll_latency_ms"]
            avg_proc_ms = proc_res["avg_event_processing_ms"]

            # 3. Measure projection update latency
            t_proj = time.perf_counter()
            rebuild_projection("site_assurance_projection", site="Yaounde", conn=conn)
            proj_update_ms = (time.perf_counter() - t_proj) * 1000.0

            # 4. Measure 50x replay throughput
            replay_bench = worker.replay_event(conn, emitted_ids[0], times=50)
            replay_eps = replay_bench["replay_throughput_eps"]

            assert avg_insert_ms < 5.0
            assert poll_latency_ms < 50.0
            assert avg_proc_ms < 25.0
            assert proj_update_ms < 500.0
            assert insert_throughput_eps > 200.0
            assert replay_eps > 100.0

            # 5. Verify /assurance cold & warm non-regression on Yaounde, Beach, Ngaoundere
            assurance_store.list_lifecycle_entries()
            for site_name in ("Yaounde", "Beach", "Ngaoundere"):
                t_cold = time.perf_counter()
                cold_data = assurance_workspace.build_site_assurance(site_name, fresh=True)
                cold_ms = (time.perf_counter() - t_cold) * 1000.0
                assert cold_data["site"] == site_name
                assert cold_ms < 1500.0

                t_warm = time.perf_counter()
                warm_data = assurance_workspace.build_site_assurance(site_name, fresh=False)
                warm_ms = (time.perf_counter() - t_warm) * 1000.0
                assert warm_data["site"] == site_name
                assert warm_ms < 50.0

    # Verify source DB SHA-256 is 100% unchanged after all tests and benchmarks
    assert source_db_tracker.verify_unchanged() is True
