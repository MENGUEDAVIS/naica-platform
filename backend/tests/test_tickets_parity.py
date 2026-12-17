"""Tickets: differential test of the repository-backed module against the FROZEN legacy module (same scenario, two databases: identical
results and identical final rows for tickets, audit log and outbox), shared-transaction behaviour, and SQLite vs PostgreSQL parity of the
repository. Ids and clock values are masked; list order is normalised (ids are random, so same-second ties are not comparable)."""
import json
import os
import re
import sqlite3
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.operational import tickets as new
from naica.persistence import engine as eng
from naica.persistence.repositories.tickets import TicketRepository
from naica.persistence.uow import Unit
from tests import legacy_operational_tickets as old
from tests.test_operational_read_parity import seed

PG_URL = os.environ.get("NAICA_PG_TEST_URL")
TCK = re.compile(r"tck-[0-9a-f]{12}")
TS = re.compile(r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(\.\d+)?")


def settings():
    return {"ticketing": {"enabled": True, "delivery_mode": "smtp", "recipient": "helpdesk@example.invalid", "max_attempts": 2,
                          "followup_on_resolution": True},
            "notifications": {"mail": {"smtp_host": "smtp.invalid"}, "glpi": {}},
            "deployment": {"external_effects": {"ticketing_live": True}}}


class Transport:
    def __init__(self, script):
        self.script, self.calls = list(script), []
    def __call__(self, subject, body, recipient, st):
        self.calls.append((subject[:40], recipient))
        ok = self.script.pop(0) if self.script else True
        return (True, "") if ok else (False, "refusé par le relais simulé")


def norm(value, ids):
    """`ids` maps each random ticket id to its (deterministic) dedup_key, so masking never depends on ordering."""
    def tid(m):
        return "<tck:%s>" % ids.get(m.group(0), "?")
    if isinstance(value, dict):
        return {k: norm(v, ids) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [norm(v, ids) for v in value]
    if isinstance(value, str):
        return TS.sub("<ts>", TCK.sub(tid, value))
    return value


def dump(engine):
    T, A, O = eng.table("operational_tickets"), eng.table("operational_audit_log"), eng.table("assurance_outbox")
    with engine.connect() as c:
        tickets = [dict(r._mapping) for r in c.execute(sa.select(T).where(T.c.created_by == "op").order_by(T.c.dedup_key))]
        audit = [dict(r._mapping) for r in c.execute(sa.select(A.c.entity_type, A.c.entity_id, A.c.action, A.c.actor, A.c.previous_state,
                                                              A.c.new_state, A.c.reason, A.c.note))]
        outbox = [dict(r._mapping) for r in c.execute(sa.select(O.c.event_type, O.c.aggregate_type, O.c.sequence_num, O.c.payload_json))]
    ids = {t["id"]: t["dedup_key"] for t in tickets}
    audit, outbox = norm(audit, ids), norm(outbox, ids)           # mask BEFORE sorting: the sort key must not contain random ids
    audit.sort(key=lambda r: json.dumps(r, sort_keys=True, default=str))
    outbox.sort(key=lambda r: json.dumps(r, sort_keys=True, default=str))
    return {"tickets": norm(tickets, ids), "audit": audit, "outbox": outbox, "_ids": ids}


def scenario(mod, st, tr):
    mod._settings = lambda: st
    mod._transport = tr
    r = {}
    r["c1"] = mod.create_ticket("incident", "INC-0", "op", deliver=False)
    r["c1_dup"] = mod.create_ticket("incident", "INC-0", "op", deliver=False)
    r["c1_additional"] = mod.create_ticket("incident", "INC-0", "op", additional=True, deliver=False)
    r["alert_attached"] = mod.create_ticket("alert", "ALT-000", "op", deliver=False)           # attached to INC-0: returns its ticket
    r["alert_own"] = mod.create_ticket("alert", "ALT-001", "op", deliver=False)
    first = r["c1"]["ticket"]["id"]
    tr.script = [False, True]
    r["d_fail"] = mod.deliver_ticket(first, actor="worker")
    r["d_ok"] = mod.deliver_ticket(first, actor="worker")
    r["d_again"] = mod.deliver_ticket(first, actor="worker")
    extra = r["c1_additional"]["ticket"]["id"]
    tr.script = [False, False, False]
    r["x1"], r["x2"] = mod.deliver_ticket(extra), mod.deliver_ticket(extra)
    r["x_capped"] = mod.deliver_ticket(extra)                                                   # max_attempts reached
    r["x_retry_forced"] = mod.retry_delivery(extra, "operator")
    r["retry_sent_noop"] = mod.retry_delivery(first, "operator")
    r["recovery"] = mod.mark_recovery_observed("incident", "INC-0")
    r["recovery_again"] = mod.mark_recovery_observed("incident", "INC-0")
    tr.script = [True]
    r["resolved"] = mod.resolve_locally("incident", "INC-0")
    r["resolved_again"] = mod.resolve_locally("incident", "INC-0")
    with eng.transaction(eng.sqlite_engine(db.DB_PATH)) as c:                                   # a resolution audited -> next generation
        TicketRepository.entity_audit(c, "incident", "INC-0", "resolve_incident", "op", None, None, "r", None, "2026-11-17 10:00:00")
    r["new_generation"] = mod.create_ticket("incident", "INC-0", "op", deliver=False)
    r["list"] = sorted(mod.list_tickets_for_entity("INC-0"), key=lambda t: t["dedup_key"])
    r["get"], r["get_missing"] = mod.get_ticket(first), mod.get_ticket("tck-000000000000")
    r["unknown_entity"] = None
    try:
        mod.create_ticket("incident", "INC-NOPE", "op", deliver=False)
    except Exception as exc:                                                                    # noqa: BLE001
        r["unknown_entity"] = type(exc).__name__
    r["transport_calls"] = tr.calls
    state = dump(eng.sqlite_engine(db.DB_PATH))
    ids = state.pop("_ids")
    r["state"] = state
    return norm(r, ids)


@pytest.fixture
def world(tmp_path, monkeypatch):
    def make(name):
        monkeypatch.setattr(db, "DB_PATH", tmp_path / name)
        db.init_db()
        with eng.transaction(eng.sqlite_engine(db.DB_PATH)) as c:
            seed(c)
    return make


def test_the_scenario_exercises_the_whole_lifecycle(world):
    world("meaning.db")
    r = scenario(new, settings(), Transport([]))
    assert r["c1"]["created_new"] and not r["c1_dup"]["created_new"] and r["c1_additional"]["created_new"]
    assert not r["alert_attached"]["created_new"] and r["alert_own"]["created_new"] and r["new_generation"]["created_new"]
    assert (r["d_fail"]["ok"], r["d_ok"]["ok"], r["d_again"]["attempted"]) == (False, True, False) and r["d_again"]["reason"] == "déjà envoyé"
    assert r["x_capped"]["attempted"] is False and "maximal" in r["x_capped"]["reason"] and r["x_retry_forced"]["attempted"] is True
    assert (r["recovery"], r["recovery_again"]) == (2, 0) and r["resolved"] >= 1 and r["resolved_again"] == 0
    assert r["unknown_entity"] == "ValueError" and any(e["event_type"] == "TicketDeliveryRequested" for e in r["state"]["outbox"])
    assert any(t["followup_sent_at"] for t in r["state"]["tickets"])


def test_repository_backed_module_equals_the_frozen_legacy_module(world):
    world("legacy.db")
    a = scenario(old, settings(), Transport([]))
    world("repo.db")
    b = scenario(new, settings(), Transport([]))
    assert a["state"] == b["state"], "final rows diverge"
    for k in a:
        assert a[k] == b[k], "divergence on " + k


def test_shared_connection_mode_keeps_ticket_audit_and_outbox_in_one_transaction(world, monkeypatch):
    world("shared.db")
    monkeypatch.setattr(new, "_settings", lambda: settings())
    raw = sqlite3.connect(db.DB_PATH)
    res = new.create_ticket("incident", "INC-1", "op", deliver=False, conn=raw)              # the worker's connection
    assert res["created_new"]
    other = sqlite3.connect(db.DB_PATH)
    assert other.execute("SELECT COUNT(*) FROM operational_tickets WHERE created_by='op'").fetchone()[0] == 1
    assert other.execute("SELECT COUNT(*) FROM assurance_outbox").fetchone()[0] == 1          # committed together: visible to others
    other.close(); raw.close()


def test_a_failure_while_emitting_the_event_leaves_no_ticket_behind(world, monkeypatch):
    world("atomic.db")
    monkeypatch.setattr(new, "_settings", lambda: settings())
    import naica.events.outbox as ob
    monkeypatch.setattr(ob, "emit_outbox_event", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("outbox down")))
    raw = sqlite3.connect(db.DB_PATH)
    with pytest.raises(RuntimeError):
        new.create_ticket("incident", "INC-1", "op", deliver=False, conn=raw)
    raw.rollback()                                                                            # the caller's transaction ends: nothing remains
    chk = sqlite3.connect(db.DB_PATH)
    assert chk.execute("SELECT COUNT(*) FROM operational_tickets WHERE created_by='op'").fetchone()[0] == 0
    assert chk.execute("SELECT COUNT(*) FROM operational_audit_log").fetchone()[0] == 0 and chk.execute("SELECT COUNT(*) FROM assurance_outbox").fetchone()[0] == 0
    chk.close(); raw.close()


def test_concurrent_creation_never_yields_two_tickets_for_the_same_key(world, monkeypatch):
    import threading
    world("race.db")
    monkeypatch.setattr(new, "_settings", lambda: settings())
    out, barrier = [], threading.Barrier(6)
    def go():
        barrier.wait()
        out.append(new.create_ticket("incident", "INC-2", "op", deliver=False)["created_new"])
    ts = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sum(out) == 1 and len(out) == 6
    chk = sqlite3.connect(db.DB_PATH)
    assert chk.execute("SELECT COUNT(*) FROM operational_tickets WHERE incident_id='INC-2' AND created_by='op'").fetchone()[0] == 1
    chk.close()


@pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set")
def test_repository_state_machine_on_postgresql_incl_the_partial_unique_index():
    e = eng.postgres_engine(PG_URL)
    with e.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE")); c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(e)
    R = TicketRepository
    base = dict(incident_id="INC-1", alert_id=None, ticket_type="WAN_INCIDENT", site="S", target="t", title="t", severity="HAUTE", recipient_email="a@b.c",
                subject="s", body_preview="b", body="b", status="OPEN", delivery_state="PENDING", delivery_mode="smtp", send_attempts=0, source="manual",
                created_by="u", created_at="2026-11-17 10:00:00", updated_at="2026-11-17 10:00:00")
    with Unit(engine=e) as u:
        c = u.sc
        assert R.insert_if_absent(c, {**base, "id": "tck-a", "dedup_key": "k1"}) is True
        assert R.insert_if_absent(c, {**base, "id": "tck-b", "dedup_key": "k1"}) is False        # partial unique index honoured on PostgreSQL
        assert R.insert_if_absent(c, {**base, "id": "tck-c", "dedup_key": None}) is True          # NULL keys are outside the partial index
        assert R.insert_if_absent(c, {**base, "id": "tck-d", "dedup_key": None}) is True
        assert R.id_by_dedup_key(c, "k1") == "tck-a" and R.dedup_variants(c, "k1") == 1
        assert R.claim_for_send(c, "tck-a", "2026-11-17 10:00:01", "2026-11-17 09:58:00", 2) is True
        assert R.claim_for_send(c, "tck-a", "2026-11-17 10:00:02", "2026-11-17 09:58:00", 2) is False       # SENDING and not stale
        assert R.claim_for_send(c, "tck-a", "2026-11-17 10:05:00", "2026-11-17 10:04:00", 2) is True        # stale SENDING re-claimed (attempt 2)
        assert R.claim_for_send(c, "tck-a", "2026-11-17 10:10:00", "2026-11-17 10:09:00", 2) is False       # cap reached
        assert R.claim_for_send(c, "tck-a", "2026-11-17 10:10:00", "2026-11-17 10:09:00", None) is True     # forced
        R.mark_failed(c, "tck-a", "boom", "2026-11-17 10:11:00")
        assert R.get(c, "tck-a")["delivery_state"] == "FAILED" and R.get(c, "tck-a")["send_attempts"] == 3
        R.mark_sent(c, "tck-a", "api_rest", "123", "2026-11-17 10:12:00")
        t = R.get(c, "tck-a")
        assert (t["delivery_state"], t["external_reference"], t["failure_reason"]) == ("SENT", "123", None)
        assert [x["id"] for x in R.active_for(c, "incident", "INC-1")] == ["tck-a", "tck-c", "tck-d"] or len(R.active_for(c, "incident", "INC-1")) == 3
        R.set_recovery_observed(c, "tck-a", "2026-11-17 10:13:00"); R.set_resolved_locally(c, "tck-a", "2026-11-17 10:14:00")
        assert R.get(c, "tck-a")["status"] == "RESOLVED_LOCALLY" and len(R.active_for(c, "incident", "INC-1")) == 2
        R.entity_audit(c, "incident", "INC-1", "resolve_incident", "op", None, None, "r", None, "2026-11-17 10:15:00")
        assert R.generation(c, "incident", "INC-1") == 1 and R.generation(c, "alert", "INC-1") == 0
