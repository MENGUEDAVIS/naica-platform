"""Le worker outbox ne tient AUCUN verrou d'écriture pendant qu'un consommateur travaille (incident prod 2026-11-09).

Constat : la transaction du marqueur d'ordre restait ouverte pendant `build_site_topology` (calcul long) ; toutes les
autres écritures échouaient avec « database is locked » et le login renvoyait 500. Base jetable ; aucun réseau.
"""
import sqlite3

import pytest

from naica.database import db
from naica.events.envelope import build_event
from naica.events.outbox import emit_outbox_event
from naica.events.worker import AssuranceOutboxWorker, EventConsumer


@pytest.fixture
def jdb(tmp_path):
    original = db.DB_PATH
    db.DB_PATH = tmp_path / "w.db"
    db.init_db()
    try:
        yield
    finally:
        db.DB_PATH = original


def _emit(n=1):
    with db.get_conn() as c:
        for i in range(n):
            emit_outbox_event(c, build_event(event_type="AlertOpened", aggregate_type="alert", aggregate_id="ALT-X", site="S",
                                             correlation_id=None, causation_id=None, occurred_at="2026-11-09 10:00:00",
                                             sequence=1, payload={"alert_id": "ALT-X", "finding_type": "wan_link"}))
        c.commit()


def _write_lock_is_free() -> bool:
    other = sqlite3.connect(str(db.DB_PATH), timeout=0.3)
    try:
        other.execute("BEGIN IMMEDIATE")
        other.rollback()
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        other.close()


@pytest.mark.parametrize("ordered", [True, False])
def test_no_write_lock_is_held_while_a_consumer_handler_runs(jdb, ordered):
    seen = {}

    def slow_handler(conn, event):
        seen["lock_free"] = _write_lock_is_free()      # pendant le « calcul long » du consommateur
        return {"ok": True}

    w = AssuranceOutboxWorker(worker_id="w1", max_retries=3, consumers=[
        EventConsumer("slow", slow_handler, ("AlertOpened",), ordered)])
    _emit()
    res = w.poll_and_process(batch_size=10)
    assert res["processed_count"] == 1
    assert seen["lock_free"] is True, "un verrou d'écriture est tenu pendant le traitement du consommateur"


def test_ordering_semantics_are_preserved(jdb):
    calls = []
    w = AssuranceOutboxWorker(worker_id="w1", max_retries=3, consumers=[
        EventConsumer("ord", lambda conn, ev: calls.append(ev.sequence) or {}, ("AlertOpened",), True)])

    def emit(seq):
        with db.get_conn() as c:
            emit_outbox_event(c, build_event(event_type="AlertOpened", aggregate_type="alert", aggregate_id="ALT-Y", site="S",
                                             correlation_id=None, causation_id=None, occurred_at="2026-11-09 10:00:00",
                                             sequence=seq, payload={"alert_id": "ALT-Y"}), auto_sequence=False)
            c.commit()

    emit(2)
    w.poll_and_process(batch_size=10)
    emit(1)                                  # arrive APRÈS la séquence 2 : périmé, jamais appliqué à l'envers
    w.poll_and_process(batch_size=10)
    assert calls == [2], calls
