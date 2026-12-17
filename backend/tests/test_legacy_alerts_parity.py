"""Legacy `alerts` writes: differential test against the FROZEN extraction of the db.py functions (same scenario, two databases, identical
return values AND identical final table state), then SQLite vs PostgreSQL parity of the repository. Clock values are masked."""
import os
import re
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.persistence import engine as eng
from naica.persistence.repositories.devices import DeviceRepository
from naica.persistence.repositories.legacy_alerts import LegacyAlertRepository
from tests import legacy_db_alerts as legacy

PG_URL = os.environ.get("NAICA_PG_TEST_URL")
TS = re.compile(r"^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d")


class RepoApi:
    """Same signatures as the legacy functions."""
    def __init__(self, engine):
        self.r = LegacyAlertRepository(engine)
    def insert_alert(self, *a, **k): return self.r.insert(*a, **k)
    def cleanup_alert_spam(self): return self.r.cleanup_spam()
    def has_active_alert(self, *a, **k): return self.r.has_active(*a, **k)
    def ack_alert(self, i): return self.r.ack(i)
    def mark_alert_notified(self, *a, **k): return self.r.mark_notified(*a, **k)
    def mark_device_reachable(self, i): return self.r.device_recovered(i)


def mask(v):
    if isinstance(v, dict):
        return {k: mask(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [mask(x) for x in v]
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, str) and TS.match(v):
        return "<ts>"
    return v


def dump(engine):
    A, D, O = eng.table("alerts"), eng.table("devices"), eng.table("operational_alerts")
    with engine.connect() as c:
        alerts = [dict(r._mapping) for r in c.execute(sa.select(A).order_by(A.c.id))]
        devs = [dict(r._mapping) for r in c.execute(sa.select(D.c.id, D.c.is_reachable, D.c.is_online, D.c.last_seen).order_by(D.c.id))]
        ops = [dict(r._mapping) for r in c.execute(sa.select(O.c.id, O.c.notified_mail, O.c.notified_teams).order_by(O.c.id))]
    return mask({"alerts": alerts, "devices": devs, "operational": ops})


def seed(engine):
    DR = DeviceRepository(engine)
    for h in ("SW1", "SW2"):
        DR.upsert({"hostname": h, "ip": "10.0.0.%d" % (1 if h == "SW1" else 2), "site": "S1"})
    O = eng.table("operational_alerts")
    with eng.transaction(engine) as c:
        c.execute(sa.insert(O).values(id="ALT-X", fingerprint="fp", site="S1", finding_type="t", target="x", title="t", source_severity="HAUTE",
                                      operational_priority="HAUTE", priority_score=1.0, priority_components_json="{}", status="OPEN", evidence_state="c",
                                      evidence_freshness="f", site_trust="HIGH", eligibility_reason="ok", first_seen="2026-11-01 00:00:00",
                                      last_seen="2026-11-01 00:00:00"))


def scenario(api, engine):
    r = {}
    r["a1"] = api.insert_alert(1, "device_down", "HAUTE", "down SW1", "d1", "fix", "llm1")
    r["a1_merged_same_id"] = api.insert_alert(1, "device_down", "CRITIQUE", "down SW1 again", "d2", "") == r["a1"]
    r["a2"] = api.insert_alert(1, "auth_failed", "HAUTE", "auth SW1", "d", "r")
    r["a3"] = api.insert_alert(None, "cve", "MOYENNE", "CVE-X", "d")
    r["a3_same_title_same_id"] = api.insert_alert(None, "cve", "HAUTE", "CVE-X", "d2", None) == r["a3"]
    r["a4_other_title_new"] = api.insert_alert(None, "cve", "MOYENNE", "CVE-Y", "d") != r["a3"]
    r["a5"] = api.insert_alert(2, "device_down", "HAUTE", "down SW2", "d", "")
    r["has"] = [api.has_active_alert("down SW1 again"), api.has_active_alert("nope"), api.has_active_alert("down SW1 again", 1),
                api.has_active_alert("down SW1 again", 2), api.has_active_alert("CVE-X", None)]
    api.ack_alert(r["a3"])
    r["a3_after_ack_is_new"] = api.insert_alert(None, "cve", "HAUTE", "CVE-X", "d3") != r["a3"]
    A = eng.table("alerts")
    with eng.transaction(engine) as c:                                    # historical duplicates (what the cleanup exists for)
        for n in range(3):
            c.execute(sa.insert(A).values(device_id=2, created_at="2026-10-0%d 00:00:00" % (n + 1), alert_type="compliance", severity="MOYENNE", title="dup", description="d"))
        for n in range(2):
            c.execute(sa.insert(A).values(device_id=None, created_at="2026-10-0%d 00:00:00" % (n + 1), alert_type="orphan", severity="MOYENNE", title="o%d" % n, description="d"))
    r["cleanup_count"] = api.cleanup_alert_spam()
    r["cleanup_again"] = api.cleanup_alert_spam()
    api.mark_alert_notified(r["a1"], mail=True)
    api.mark_alert_notified(r["a2"], teams=True)
    api.mark_alert_notified(str(r["a5"]), mail=True, teams=True)          # numeric string = legacy row
    api.mark_alert_notified("ALT-X", mail=True)                           # canonical id = operational_alerts
    api.mark_alert_notified("ALT-X", teams=True)
    api.mark_device_reachable(1)                                          # acks device 1 down/auth only, flips device flags
    r["state"] = dump(engine)
    return mask(r)


def _legacy_run(tmp_path, monkeypatch, name):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / name)
    db.init_db()
    e = eng.sqlite_engine(db.DB_PATH)
    seed(e)
    return scenario(legacy, e)


def _repo_run(tmp_path, monkeypatch, name):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / name)
    db.init_db()
    e = eng.sqlite_engine(db.DB_PATH)
    seed(e)
    return scenario(RepoApi(e), e)


def test_repository_is_behaviourally_identical_to_the_frozen_legacy_functions(tmp_path, monkeypatch):
    old = _legacy_run(tmp_path, monkeypatch, "old.db")
    new = _repo_run(tmp_path, monkeypatch, "new.db")
    assert old["state"] == new["state"], "final table state diverges"
    for k in old:
        assert old[k] == new[k], "divergence on " + k


def test_the_scenario_exercises_what_it_claims(tmp_path, monkeypatch):
    r = _repo_run(tmp_path, monkeypatch, "claims.db")
    assert r["a1_merged_same_id"] and r["a3_same_title_same_id"] and r["a4_other_title_new"] and r["a3_after_ack_is_new"]
    assert r["has"] == [True, False, True, False, True] and r["cleanup_count"] >= 3 and r["cleanup_again"] == 0
    by_id = {a["id"]: a for a in r["state"]["alerts"]}
    assert by_id[r["a1"]]["title"] == "down SW1 again" and by_id[r["a1"]]["severity"] == "CRITIQUE" and by_id[r["a1"]]["llm_analysis"] == "llm1"
    assert by_id[r["a1"]]["is_acked"] == 1 and by_id[r["a5"]]["is_acked"] == 0          # recovery of device 1 only
    assert r["state"]["operational"] == [{"id": "ALT-X", "notified_mail": 1, "notified_teams": 1}]


@pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set")
def test_repository_gives_the_same_state_on_postgresql(tmp_path, monkeypatch):
    lite = _repo_run(tmp_path, monkeypatch, "lite.db")
    e = eng.postgres_engine(PG_URL)
    with e.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE")); c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(e)
    seed(e)
    pg = scenario(RepoApi(e), e)
    assert lite["state"] == pg["state"], "SQLite/PostgreSQL final state diverges"
    for k in lite:
        assert lite[k] == pg[k], "SQLite/PostgreSQL divergence on " + k
