"""Operational read model: differential test (frozen legacy module vs repository-backed module on the SAME database), then SQLite vs
PostgreSQL parity. Read-only, so both sides can read one dataset; every observable result must match exactly."""
import json
import os
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.operational import queries as new
from naica.persistence import engine as eng
from tests import legacy_operational_queries as old

PG_URL = os.environ.get("NAICA_PG_TEST_URL")
SITES = ["Bonaberi", "Beach", "Yaounde"]
PRIOS = ["CRITICAL", "HAUTE", "HIGH", "MOYENNE", "CRITIQUE", "LOW", None]
STATUSES = ["OPEN", "REOPENED", "ACKNOWLEDGED", "SUPPRESSED", "RESOLVED"]
TYPES = ["wan_link", "reachability", "compliance", "legacy_site_outage"]


def seed(c):
    """Engine-agnostic seed through SQLAlchemy Core. Timestamps are distinct so ordering never depends on tie behaviour."""
    A, I, L, S, T = (eng.table(n) for n in ("operational_alerts", "operational_incidents", "alert_incident_correlations",
                                             "operational_site_snapshots", "operational_tickets"))
    for n in range(42):
        prio = PRIOS[n % len(PRIOS)]
        c.execute(sa.insert(A).values(
            id="ALT-%03d" % n, fingerprint="fp-%03d" % n, site=SITES[n % 3], finding_type=TYPES[n % 4], target="t%d" % n, title="Alerte %d" % n,
            description="d" if n % 2 else None, source_severity=["CRITIQUE", "HAUTE", "MOYENNE", "HIGH"][n % 4],
            operational_priority=prio or "MOYENNE", priority_score=float(n), priority_components_json=json.dumps({"n": n}),
            status=STATUSES[n % 5], evidence_state="confirmed", evidence_freshness="fresh", site_trust="HIGH" if n % 2 else "LOW",
            eligibility_reason="ok", first_seen="2026-11-%02d 10:%02d:00" % (1 + n // 3, n), last_seen="2026-11-%02d 11:%02d:00" % (1 + n // 2, 59 - n),
            occurrence_count=1 + n % 4, evidence_payload_json=json.dumps({"provider": "MTN" if n % 3 == 0 else None, "provider_source": "heuristic"}) if n % 2 else None,
            blast_radius_json=json.dumps({"devices": n}), change_correlation_json="not-json" if n == 7 else None,
            incident_id="INC-%d" % (n % 5) if n % 3 == 0 else None, notified_mail=n % 2, notified_teams=None))
    for k in range(5):
        c.execute(sa.insert(I).values(id="INC-%d" % k, incident_number=k + 1, site=SITES[k % 3], title="Incident %d" % k, kind="wan_link",
                                      status="OPEN" if k % 2 == 0 else "RESOLVED", severity=["CRITIQUE", "HAUTE", "HIGH", "CRITICAL", "MOYENNE"][k],
                                      priority_score=1.5 * k, created_at="2026-11-0%d 08:00:00" % (k + 1), updated_at="2026-11-0%d 09:00:00" % (k + 1),
                                      scope_json=json.dumps({"alerts": k}), correlation_state="confirmed" if k == 1 else None,
                                      root_cause="rc%d" % k if k < 4 else None, root_cause_state="confirmed" if k % 2 else None))
        for a in range(k + 1):
            c.execute(sa.insert(L).values(incident_id="INC-%d" % k, alert_id="ALT-%03d" % (a * 5 + k), correlated_at="2026-11-01 00:00:00", correlation_rule="r"))
    for site, trust in (("Bonaberi", "HIGH"), ("Beach", "LOW")):          # Yaounde deliberately never evaluated
        c.execute(sa.insert(S).values(site=site, evaluated_at="2026-11-16 12:00:00", payload_json=json.dumps({"trust_state": trust})))
    for n in range(9):
        c.execute(sa.insert(T).values(id="TCK-%03d" % n, ticket_type="alert", site=SITES[n % 3], target="x", title="t", severity="HAUTE", recipient_email="a@b.c", subject="s",
                                      body_preview="b", status=["OPEN", "PENDING", "RESOLVED", "RECOVERY_OBSERVED", "CLOSED"][n % 5],
                                      created_by="u", created_at="2026-11-01 00:00:00", delivery_state=["FAILED", "SENT", None][n % 3]))


def observe(q):
    r = {}
    r["alerts_default"] = q.list_alerts()
    for st in (None, ("OPEN",), ("OPEN", "REOPENED"), ("RESOLVED", "SUPPRESSED"), ("ACKNOWLEDGED",)):
        r["alerts_status_%s" % (st,)] = q.list_alerts(st)
    for site in SITES + ["Unknown"]:
        r["alerts_site_" + site] = q.list_alerts(site=site)
    for sev in ("CRITIQUE", "HAUTE", "MOYENNE", "CRITICAL", "HIGH", "LOW"):
        r["alerts_sev_" + sev] = q.list_alerts(None, severity=sev)
    for ft in TYPES:
        r["alerts_type_" + ft] = q.list_alerts(finding_type=ft)
    r["alerts_since"] = q.list_alerts(None, since="2026-11-06 00:00:00")
    r["alerts_limit"] = q.list_alerts(None, limit=5)
    r["alerts_combined"] = q.list_alerts(("OPEN", "REOPENED"), site="Beach", severity="HAUTE", finding_type="reachability", since="2026-11-01 00:00:00", limit=3)
    r["recent"] = q.recent_alerts(4)
    r["count_all"] = q.count_alerts()
    for site in SITES:
        r["count_" + site] = q.count_alerts(site)
    r["active_by_site"] = q.active_by_site()
    r["by_type_since"] = q.count_by_type_since("2026-11-05 00:00:00")
    r["incidents_default"] = q.list_incidents()
    r["incidents_all"] = q.list_incidents(("OPEN", "RESOLVED"))
    r["incidents_site"] = q.list_incidents(("OPEN", "RESOLVED"), site="Beach")
    r["incidents_limit"] = q.list_incidents(("OPEN", "RESOLVED"), limit=2)
    r["incident_counts"] = [q.count_incidents(), q.count_incidents("Bonaberi")]
    r["by_ids"] = q.get_alerts_by_ids(["ALT-005", "ALT-001", "missing", "", None, "ALT-040"])
    r["by_ids_empty"] = q.get_alerts_by_ids([])
    r["get_one"], r["get_missing"] = q.get_alert("ALT-010"), q.get_alert("nope")
    r["tickets"] = q.count_tickets()
    return r


def _same(a, b):
    assert set(a) == set(b)
    for k in a:
        assert a[k] == b[k], "divergence on " + k


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "ops.db")
    db.init_db()
    with eng.transaction(eng.sqlite_engine(db.DB_PATH)) as c:
        seed(c)
    return db.DB_PATH


def test_the_dataset_is_rich_enough_to_mean_something(seeded):
    r = observe(new)
    assert len(r["alerts_default"]) > 20 and len(r["incidents_all"]) == 5 and r["count_all"]["critical"] > 0
    assert r["tickets"]["failed"] > 0 and r["active_by_site"] and r["by_ids"] and r["alerts_sev_CRITIQUE"]
    assert any(a["current_site_trust"] for a in r["alerts_default"]) and any(a["current_site_trust"] is None for a in r["alerts_default"])


def test_repository_backed_read_model_equals_the_frozen_legacy_module_on_the_same_database(seeded):
    _same(observe(old), observe(new))


def test_missing_tables_degrade_exactly_as_before(seeded):
    with db.get_conn() as c:
        c.execute("DROP TABLE operational_tickets")
    assert old.count_tickets() == new.count_tickets() == {"total": 0, "open": 0, "failed": 0, "attention": 0}


def test_french_critique_priority_keeps_its_legacy_sort_quirk(seeded):
    """CRITICAL sorts first, but the French CRITIQUE falls in the 'other' bucket: a preserved legacy behaviour, not an endorsement."""
    a = new.list_alerts(None)
    ranks = [{"CRITICAL": 1, "HAUTE": 2, "HIGH": 2, "MOYENNE": 3}.get(x["operational_priority"], 4) for x in a]
    assert ranks == sorted(ranks)
    assert a[0]["operational_priority"] == "CRITICAL" and a[-1]["operational_priority"] in ("CRITIQUE", "LOW")


@pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set")
def test_same_results_on_postgresql(seeded, monkeypatch):
    lite = observe(new)
    e = eng.postgres_engine(PG_URL)
    with e.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE")); c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(e)
    with eng.transaction(e) as c:
        seed(c)
    monkeypatch.setenv("NAICA_DB_BACKEND", "postgres")
    monkeypatch.setenv("NAICA_PG_URL", PG_URL)
    pg = observe(new)
    _same(lite, pg)
