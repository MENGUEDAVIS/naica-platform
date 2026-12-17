"""Scheduler safety: leases (overlap, takeover, fencing), disabled-by-default, per-source gate, retries. SQLite and PostgreSQL."""
import os
import threading
from datetime import datetime, timedelta
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.persistence import engine as eng
from naica.persistence.repositories.job_leases import JobLeaseRepository, guarded_run
from naica.watch import scheduler, service
from tests.purity_support import forbid_network_io

PG_URL = os.environ.get("NAICA_PG_TEST_URL")
T0 = datetime(2026, 11, 16, 5, 0, 0)


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set"))])
def leases(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        monkeypatch.setattr(db, "DB_PATH", tmp_path / "l.db")
        db.init_db()
        return JobLeaseRepository(eng.sqlite_engine(db.DB_PATH))
    e = eng.postgres_engine(PG_URL)
    with e.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE")); c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(e)
    return JobLeaseRepository(e)


def test_second_start_while_running_is_refused(leases):
    a = leases.acquire("job", 300, now=T0)
    assert a and leases.acquire("job", 300, now=T0 + timedelta(seconds=10)) is None
    assert leases.get("job")["overlaps_skipped"] == 1


def test_expired_lease_is_taken_over_and_the_old_holder_is_fenced_out(leases):
    old = leases.acquire("job", 60, now=T0)
    new = leases.acquire("job", 60, now=T0 + timedelta(seconds=61))
    assert new and new != old
    assert leases.holds("job", old, now=T0 + timedelta(seconds=62)) is False
    assert leases.release("job", old, "OK", now=T0 + timedelta(seconds=70)) is False       # late finisher cannot clobber
    assert leases.get("job")["owner"] == new and leases.get("job")["status"] == "RUNNING"
    assert leases.release("job", new, "OK", now=T0 + timedelta(seconds=80)) is True
    assert leases.get("job")["last_status"] == "OK" and leases.acquire("job", 60, now=T0 + timedelta(seconds=90))


def test_heartbeat_extends_only_for_the_holder(leases):
    o = leases.acquire("job", 60, now=T0)
    assert leases.heartbeat("job", o, 60, now=T0 + timedelta(seconds=50)) is True
    assert leases.acquire("job", 60, now=T0 + timedelta(seconds=100)) is None              # extended: still held
    assert leases.heartbeat("job", "someone-else", 60, now=T0) is False


def test_guarded_run_reports_ok_failed_overlap_and_lease_lost(leases):
    assert guarded_run("g", lambda held: 42, 60, repo=leases)["status"] == "OK"
    out = guarded_run("g", lambda held: (_ for _ in ()).throw(RuntimeError("boom")), 60, repo=leases)
    assert out["status"] == "FAILED" and leases.get("g")["last_error"] == "boom" and leases.get("g")["last_failure_at"]
    inner = {}
    def nested(held):
        inner["r"] = guarded_run("g", lambda h: 1, 60, repo=leases)       # same job starts while this one runs
    guarded_run("g", nested, 60, repo=leases)
    assert inner["r"]["status"] == "SKIPPED_OVERLAP"
    def steal(held):
        leases.acquire("g", 60, now=datetime.now() + timedelta(hours=1))   # lease expired: someone else takes over
        return "x"
    assert guarded_run("g", steal, 60, repo=leases)["status"] == "LEASE_LOST"


def test_real_concurrency_only_one_of_many_threads_gets_the_lease(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "c.db")
    db.init_db()
    repo = JobLeaseRepository(eng.sqlite_engine(db.DB_PATH))
    got, barrier = [], threading.Barrier(8)
    def worker():
        barrier.wait()
        got.append(repo.acquire("race", 300))
    ts = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sum(1 for g in got if g) == 1


# ---------------------------------------------------------------- watch jobs
@pytest.fixture
def world(tmp_path, monkeypatch, forbid_network_io):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "w.db")
    db.init_db()
    yield


KEV = b'{"catalogVersion":"1","dateReleased":"2026-11-01T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2024-10001","vendorProject":"X","product":"Y","vulnerabilityName":"n","shortDescription":"x","dateAdded":"2026-11-12","requiredAction":"a","dueDate":"2026-12-03"}]}'


class R:
    def __init__(self, body=KEV, code=200): self.status_code, self._b = code, body
    def iter_content(self, n): yield self._b


def test_nothing_is_scheduled_by_default():
    class S:
        def every(self, *a, **k): raise AssertionError("must not register")
    assert scheduler.register(S(), {}, lambda *a, **k: None) == 0
    assert scheduler.register(S(), {"watch": {"scheduler": {"enabled": False}}}, lambda *a, **k: None) == 0
    assert scheduler.register(S(), {"watch": {"scheduler": {"enabled": "yes"}}}, lambda *a, **k: None) == 0     # only a real True


def test_enabled_scheduler_registers_jobs_with_their_cadence_and_honours_per_job_override():
    registered = []

    class At:
        def __init__(self, t): self.t = t
        def do(self, fn): registered.append(("daily", self.t))

    class Day:
        def at(self, t): return At(t)

    class Every:
        day = Day()

    class Sched:
        def every(self, n=None): return Every()

    plan = []
    raw = {"watch": {"scheduler": {"enabled": True, "jobs": {"watch_first_epss": {"enabled": False}, "watch_fortinet": {"cadence": "daily 07:15"}}}}}
    n = scheduler.register(Sched(), raw, lambda name, cadence, fn: plan.append((name, cadence)))
    assert n == 4 and [p[0] for p in plan] == ["watch_cisa_kev", "watch_fortinet", "watch_nvd", "watch_evaluate"]    # the disabled one is absent
    assert dict(plan)["watch_fortinet"] == "daily 07:15" and ("daily", "07:15") in registered


def test_disabled_source_makes_a_registered_job_a_no_op(world):
    calls = []
    out = scheduler.run_job("watch_cisa_kev", http=lambda *a, **k: calls.append(1) or R())
    assert out["status"] == "OK" and out["result"] == {"skipped": "SOURCE_DISABLED"} and calls == []


def test_enabled_source_fetches_and_records(world):
    with db.get_conn() as c:
        service.set_source_enabled(c, "cisa_kev", True)
    out = scheduler.run_job("watch_cisa_kev", http=lambda *a, **k: R())
    assert out["status"] == "OK" and out["result"]["new"] == 1
    assert scheduler.status({"watch": {"scheduler": {"enabled": True}}})["jobs"][0]["last_success"]


def test_retries_with_backoff_then_fails_and_is_journaled(world):
    with db.get_conn() as c:
        service.set_source_enabled(c, "cisa_kev", True)
    sleeps, n = [], []
    out = scheduler.run_job("watch_cisa_kev", http=lambda *a, **k: n.append(1) or R(code=503), sleep=sleeps.append)
    assert out["status"] == "FAILED" and len(n) == 3 and sleeps == [30, 60]               # 1 try + 2 retries, growing backoff
    assert "http_503" in out["error"]
    st = {j["job"]: j for j in scheduler.status({})["jobs"]}["watch_cisa_kev"]
    assert st["last_status"] == "FAILED" and st["last_failure"] and st["next_run"] is None  # scheduler disabled: no next run


def test_a_running_job_blocks_a_second_run_of_the_same_job(world):
    with db.get_conn() as c:
        service.set_source_enabled(c, "cisa_kev", True)
    seen = {}
    def slow_http(*a, **k):
        seen["inner"] = scheduler.run_job("watch_cisa_kev", http=lambda *x, **y: R())       # started while the first is fetching
        return R()
    first = scheduler.run_job("watch_cisa_kev", http=slow_http)
    assert first["status"] == "OK" and seen["inner"]["status"] == "SKIPPED_OVERLAP"
    assert JobLeaseRepository().get("watch_cisa_kev")["overlaps_skipped"] == 1


def test_lost_lease_stops_before_writing(world):
    with db.get_conn() as c:
        service.set_source_enabled(c, "cisa_kev", True)
    def steal_then_return(*a, **k):
        JobLeaseRepository().acquire("watch_cisa_kev", 60, now=datetime.now() + timedelta(hours=2))   # someone took over meanwhile
        return R()
    out = scheduler.run_job("watch_cisa_kev", http=steal_then_return)
    assert out["status"] == "LEASE_LOST"
    with db.get_conn() as c:
        assert c.execute("SELECT COUNT(*) FROM watch_items").fetchone()[0] == 0              # the late finisher wrote nothing


def test_next_run_estimates_and_status_lists_what_cannot_be_scheduled():
    assert scheduler.next_run_estimate("daily 05:10", None, datetime(2026, 11, 16, 4, 0)) == "2026-11-16 05:10:00"
    assert scheduler.next_run_estimate("daily 05:10", None, datetime(2026, 11, 16, 6, 0)) == "2026-11-17 05:10:00"
    assert scheduler.next_run_estimate("every 6 hours", "2026-11-16 00:00:00") == "2026-11-16 06:00:00"
    assert scheduler.next_run_estimate("whenever", None) is None
    ns = scheduler.NOT_SCHEDULABLE
    assert "nvd" not in ns and "watch_nvd" in scheduler.JOBS and ns["cisco_psirt"].startswith("CONFIGURED_NOT_VALIDATED")
