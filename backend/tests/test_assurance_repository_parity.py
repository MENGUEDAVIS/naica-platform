"""Assurance repository: differential test against the FROZEN legacy store (same scenario, two databases, identical results),
then SQLite vs PostgreSQL parity of the new repository. Timestamps produced by the clock are masked; everything else must match."""
import os
import re
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.persistence import engine as eng
from naica.persistence.repositories.assurance import AssuranceRepository
from naica.persistence.repositories.devices import DeviceRepository
from tests import legacy_assurance_store as legacy

PG_URL = os.environ.get("NAICA_PG_TEST_URL")
TS = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")


def mask(v):
    if isinstance(v, dict):
        return {k: mask(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [mask(x) for x in v]
    if isinstance(v, str) and TS.match(v):
        return "<ts>"
    return v


def scenario(a):
    """Runs every store operation through `a` (legacy module or repository) and returns all observable results."""
    r = {}
    a.cache_put("cisco_eox", "WS-C2960X", {"v": 1}, 3600, "etag1")
    r["cache1"] = a.cache_get("cisco_eox", "WS-C2960X")
    a.cache_put("cisco_eox", "WS-C2960X", {"v": 2}, 7200)
    a.cache_mark_error("cisco_eox", "WS-C2960X", "boom" * 200)                 # keeps the payload, truncates the error
    r["cache_err_keeps_payload"] = a.cache_get("cisco_eox", "WS-C2960X")
    a.cache_mark_error("cisco_eox", "NEW-PID", "unreachable")                  # creates an error row without payload
    r["cache_err_new"] = a.cache_get("cisco_eox", "NEW-PID")
    r["cache_missing"] = a.cache_get("cisco_eox", "nope")
    r["cache_summary"] = sorted(a.cache_summary(), key=lambda x: x["provider"])
    for key, dates in (("WS-C2960X-24TS-L", {"end_of_sale": "2020-01-31"}), (" C9200L ", {"last_date_of_support": "2030-10-31"})):
        a.add_lifecycle_entry("product", key, dates, "curated", None, "2026-01-01 00:00:00", 0.9, "t")
    r["lifecycle"] = a.list_lifecycle_entries()
    ident = {"hostname": "SW1", "observed_at": "2026-11-01 10:00:00", "identity_state": "confirmed", "identity_confidence": 0.9,
             "product": {"exact_pid": {"value": "WS-C2960X-24TS-L", "state": "confirmed"}}, "software": {"os_family": {"value": "ios"}, "version_raw": "15.2(7)E2"}}
    a.save_identity(1, ident)
    a.save_identity(1, {**ident, "identity_state": "probable"})                # upsert
    a.save_identity(2, {"hostname": "SW2", "software": {}})
    r["identity1"], r["identity_missing"] = a.get_identity(1), a.get_identity(99)
    r["identity_many"] = a.get_identities_by_device_ids([1, 2, 99]) if hasattr(a, "get_identities_by_device_ids") else a.identities_by_device_ids([1, 2, 99])
    r["identity_rows"] = sorted(a.list_identity_rows(), key=lambda x: x["device_id"])
    c1 = a.add_conflict("SW1", "serial", {"v": "A"}, {"v": "B"}, "n1")
    r["conflict_dup_same_id"] = a.add_conflict("SW1", "serial", {"v": "A"}, {"v": "B"}) == c1
    c2 = a.add_conflict("SW2", "model", {"v": 1}, {"v": 2})
    r["conflicts_all"] = a.list_conflicts()
    r["conflicts_open_sw1"] = a.list_conflicts(status="open", subject="SW1")
    r["conflicts_limit"] = a.list_conflicts(limit=1)
    r["set_resolved_note"] = a.set_conflict_status(c1, "resolved", "fixed")
    r["set_open_no_note"] = a.set_conflict_status(c2, "ack")
    r["set_missing"] = a.set_conflict_status(9999, "resolved")
    r["conflicts_after"] = a.list_conflicts()
    a.save_advisories([{"advisory_id": "cisco-sa-a", "os_family": "ios", "title": "A"}, {"advisory_id": "cisco-sa-b", "title": "B"}])
    a.save_advisories([{"advisory_id": "cisco-sa-a", "os_family": "iosxe", "title": "A2"}])
    r["advisories"], r["advisories_empty"] = a.get_advisories(["cisco-sa-a", "cisco-sa-b", "x"]), a.get_advisories([])
    a.save_applicability(1, [{"advisory_id": "cisco-sa-a", "state": "confirmed", "confidence": 0.9, "reasons": [{"code": "X"}], "conditions": [], "installed_version": "15.2", "vendor_says_release_affected": True},
                             {"advisory_id": "cisco-sa-b", "state": "unknown", "confidence": 0.2, "reasons": [], "conditions": [{"n": 1}], "vendor_says_release_affected": None}])
    a.save_applicability(1, [{"advisory_id": "cisco-sa-b", "state": "possible", "confidence": 0.5, "reasons": [], "conditions": [], "vendor_says_release_affected": False}])
    r["appl_all"] = sorted(a.list_applicability(), key=lambda x: x["advisory_id"])
    r["appl_state"], r["appl_dev2"] = a.list_applicability(state="confirmed"), a.list_applicability(device_id=2)
    g = [{"code": "no_subnet", "scope": "vlan", "subject": "v10", "layer": 3, "message": "m", "impact": "info"}, {"code": "stale", "subject": "SW1", "message": "s", "impact": "warn"}]
    r["gaps_sync1"] = a.sync_gaps("S1", g)
    r["gaps_sync2"] = a.sync_gaps("S1", g[:1])                                  # second gap resolved, first persists
    r["gaps_default"] = [x["gap_key"] for x in a.list_gaps("S1")]
    r["gaps_all"] = sorted(x["gap_key"] for x in a.list_gaps("S1", include_resolved=True))
    r["gaps_subject"] = [x["gap_key"] for x in a.list_gaps(subject="SW1", include_resolved=True)]
    r["gaps_nosite"] = len(a.list_gaps())
    r["gaps_sync3_reopen"] = a.sync_gaps("S1", g)
    a.create_session("sess-1", "readonly", {"site": "S1"}, {"layers": [1]}, "admin")
    a.create_session("sess-2", "readonly", {}, {}, None)
    a.update_session("sess-1", status="running", started_at="2026-11-01 10:00:00", progress={"total": 3, "done": 1}, bogus="ignored")
    a.update_session("sess-1")                                                   # no allowed field: no-op
    r["session1"], r["session_missing"] = a.get_session("sess-1"), a.get_session("nope")
    r["sessions"] = sorted(a.list_sessions(10), key=lambda x: x["id"])
    r["sessions_limit"] = len(a.list_sessions(1))
    a.log_command("sess-1", "SW1", 2, "show version", 0, "2026-11-01 10:00:01", 120, "ok", 1000, None)
    a.log_command("sess-1", "SW2", None, "show cdp", 1, "2026-11-01 10:00:02", 90, "error", 0, "x" * 500)
    r["commands"], r["commands_sw2"] = a.list_commands("sess-1"), a.list_commands("sess-1", "SW2")
    a.save_device_report("sess-1", "SW1", {"ok": True})
    a.save_device_report("sess-1", "SW1", {"ok": False, "n": 2})
    a.save_device_report("sess-1", "A0", {"ok": True})
    r["reports"] = a.get_device_reports("sess-1")
    return mask(r)


def _mkdb(path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", path)
    db.init_db()
    for host in ("SW1", "SW2"):
        db.upsert_device({"hostname": host, "ip": "10.0.0.%d" % (1 if host == "SW1" else 2), "site": "S1"})


def test_repository_is_behaviourally_identical_to_the_legacy_store_on_sqlite(tmp_path, monkeypatch):
    _mkdb(tmp_path / "legacy.db", monkeypatch)
    old = scenario(legacy)
    _mkdb(tmp_path / "repo.db", monkeypatch)
    new = scenario(AssuranceRepository(eng.sqlite_engine(db.DB_PATH)))
    assert set(old) == set(new)
    for k in old:
        assert old[k] == new[k], "divergence on " + k


@pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set")
def test_repository_gives_the_same_results_on_postgresql(tmp_path, monkeypatch):
    _mkdb(tmp_path / "lite.db", monkeypatch)
    lite = scenario(AssuranceRepository(eng.sqlite_engine(db.DB_PATH)))
    e = eng.postgres_engine(PG_URL)
    with e.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE")); c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(e)
    for fk in eng.pschema.build_metadata(eng.pschema.load_manifest())[1]:
        if fk["table"] in ("asset_identity", "advisory_applicability"):
            with e.begin() as c:
                c.execute(sa.text('ALTER TABLE "%s" ADD FOREIGN KEY (%s) REFERENCES "%s" (%s)' % (fk["table"], ",".join(fk["columns"]), fk["ref_table"], ",".join(fk["ref_columns"]))))
    devs = DeviceRepository(e)
    for host in ("SW1", "SW2"):
        devs.upsert({"hostname": host, "ip": "10.0.0.%d" % (1 if host == "SW1" else 2), "site": "S1"})
    pg = scenario(AssuranceRepository(e))
    for k in lite:
        assert lite[k] == pg[k], "SQLite/PostgreSQL divergence on " + k


# ---------------------------------------------------------------- scoped cache memo (no stale reads outside an explicit block)
def test_cache_get_always_reads_the_database_outside_a_memo_block(tmp_path, monkeypatch):
    from naica.assurance import store
    _mkdb(tmp_path / "m.db", monkeypatch)
    store.cache_put("p", "k", {"v": 1}, 60)
    assert store.cache_get("p", "k")["payload"] == {"v": 1}
    with db.get_conn() as c:                                  # a writer that bypasses the store (as some tests and other processes do)
        c.execute("DELETE FROM assurance_cache WHERE provider='p'")
    assert store.cache_get("p", "k") is None                  # no stale value outside the block


def test_memo_block_serves_repeats_without_reopening_and_dies_with_the_block(tmp_path, monkeypatch):
    from naica.assurance import store
    _mkdb(tmp_path / "m2.db", monkeypatch)
    store.cache_put("p", "k", {"v": 1}, 60)
    reads = []
    real = AssuranceRepository.cache_get
    monkeypatch.setattr(AssuranceRepository, "cache_get", lambda self, p, k: (reads.append(k), real(self, p, k))[1])
    with store.cache_memo():
        assert store.cache_get("p", "k") and store.cache_get("p", "k") and store.cache_get("p", "absent") is None and store.cache_get("p", "absent") is None
        assert reads == ["k", "absent"]                       # hit AND absence retained inside the block
        store.cache_put("p", "k", {"v": 2}, 60)               # a store write invalidates the entry
        assert store.cache_get("p", "k")["payload"] == {"v": 2}
        with store.cache_memo():                              # nested block shares the outer memo
            store.cache_get("p", "absent")
        assert reads.count("absent") == 1
    reads.clear()
    store.cache_get("p", "k"); store.cache_get("p", "k")
    assert reads == ["k", "k"]                                # nothing survives the block


def test_prefetch_loads_all_keys_with_one_repository_call_and_is_inert_without_a_block(tmp_path, monkeypatch):
    from naica.assurance import store
    _mkdb(tmp_path / "m3.db", monkeypatch)
    store.cache_put("p", "a", {"v": 1}, 60)
    assert store.prefetch_cache("p", ["a", "b"]) == 0         # no block: inert
    calls = []
    real = AssuranceRepository.cache_get_many
    monkeypatch.setattr(AssuranceRepository, "cache_get_many", lambda self, p, ks: (calls.append(list(ks)), real(self, p, ks))[1])
    single = []
    real1 = AssuranceRepository.cache_get
    monkeypatch.setattr(AssuranceRepository, "cache_get", lambda self, p, k: (single.append(k), real1(self, p, k))[1])
    with store.cache_memo():
        assert store.prefetch_cache("p", ["a", "b", None]) == 2
        assert store.cache_get("p", "a")["payload"] == {"v": 1} and store.cache_get("p", "b") is None
    assert calls == [["a", "b"]] and single == []             # one batched read, no per-key read


def test_renewal_plan_batched_path_equals_the_historical_path(tmp_path, monkeypatch):
    from naica.assurance import service, store
    _mkdb(tmp_path / "rp.db", monkeypatch)
    db.upsert_device({"hostname": "SRV1", "ip": "10.0.0.9", "site": "S1", "role": "server"})
    ident = {"hostname": "SW1", "observed_at": "2026-11-01 10:00:00", "identity_state": "confirmed", "identity_confidence": 0.9,
             "product": {"exact_pid": {"value": "WS-C2960X-24TS-L", "state": "confirmed"}}, "software": {"os_family": {"value": "ios"}, "version_raw": "15.2(7)E2"}}
    store.save_identity(db.get_device_by_hostname("SW1")["id"], ident)       # SW2 deliberately has no identity and no config
    old = service.renewal_plan(identities={}, identities_complete=False)
    devices = db.list_devices()
    ids = [d["id"] for d in devices if (d.get("role") or "") != "server"]
    with monkeypatch.context() as m:
        m.setattr(service, "identity_for", lambda *_args, **_kwargs: pytest.fail("default renewal path used per-device identity lookup"))
        batched = service.renewal_plan()
    with store.cache_memo():
        store.prefetch_cache("cisco_eox", ["WS-C2960X-24TS-L"])
        explicit = service.renewal_plan(devices=devices, identities=store.get_identities_by_device_ids(ids), identities_complete=True)
    norm = lambda p: __import__("json").dumps({k: v for k, v in p.items() if k != "generated_at"}, sort_keys=True, default=str)
    assert norm(old) == norm(batched) == norm(explicit)
