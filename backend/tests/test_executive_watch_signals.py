"""ExecutiveWatchSignal: DECIDE / MONITOR / INFORM, never raw items, bounded, business impact never invented."""
import json
import pytest

from naica.database import db
from naica.executive.watch_signals import project, gather
from tests.purity_support import forbid_network_io


def item(i, title, cvss=9.0, kind="VULNERABILITY", adv=None, sev=None, url=None):
    return {"id": i, "source": "fortinet_csaf", "kind": kind, "vendor": "fortinet", "advisory_id": adv or i, "title": title, "url": url or "https://x/" + i,
            "severity": sev, "cve_ids": ["CVE-2026-10001"], "published_at": "2026-11-10", "updated_at": "2026-11-11", "cvss": cvss}


def asm(item_id, state, cls, ex="HIGH", tech="HIGH", dtype=None, host="FW1", site="S1", conf=0.6, biz="UNKNOWN", kev=False):
    return {"item_id": item_id, "hostname": host, "site": site, "applicability": state, "confidence": conf, "technical_priority": tech,
            "executive_priority": ex, "business_impact": biz, "decision_class": cls, "decision_type": dtype,
            "priority_factors": json.dumps({"enrichment": {"cisa_kev": True, "cisa_due_date": "2026-12-03"} if kev else {}})}


def data(items, assessments=(), outcomes=()):
    return {"available": True, "items": {i["id"]: i for i in items}, "assessments": list(assessments), "outcomes": list(outcomes), "last_success": "2026-11-16 08:00:00"}


def test_empty_or_uninitialised_is_no_data_never_an_invented_all_clear():
    assert project(None)["state"] == "NO_DATA" and project({"available": False})["reason"] == "WATCH_NOT_INITIALISED"
    out = project(data([]))
    assert out["state"] == "NO_DATA" and out["total"] == 0


def test_decide_signal_carries_type_action_deadline_and_provenance():
    d = data([item("A", "FortiOS heap overflow")], [asm("A", "CONFIRMED", "DECIDE", "CRITICAL", "CRITICAL", "MAINTENANCE_WINDOW", kev=True, conf=0.9)])
    s = project(d)["signals"][0]
    assert s["classification"] == "DECIDE" and s["decision_required"] is True and s["decision_type"] == "MAINTENANCE_WINDOW"
    assert "fenêtre de maintenance" in s["recommended_action"]
    assert s["deadline"]["date"] == "2026-12-03" and "pas une échéance interne" in s["deadline"]["scope"]
    assert s["kev"] is True and s["confidence"]["label"] == "HIGH"
    assert s["business_impact"] == "UNKNOWN"                              # never invented
    assert s["source_refs"][0] == "https://x/A" and s["freshness"]["watch_last_success"] == "2026-11-16 08:00:00"


def test_possible_applicability_is_monitor_and_says_what_must_be_verified():
    s = project(data([item("B", "t")], [asm("B", "POSSIBLE", "MONITOR")]))["signals"][0]
    assert s["classification"] == "MONITOR" and s["decision_required"] is False and s["decision_type"] is None
    assert "Vérification technique" in s["recommended_action"] and s["possible_assets"] == 1 and s["confirmed_assets"] == 0
    assert "possiblement" in s["executive_summary"]


def test_non_impact_of_a_critical_bulletin_is_kept_as_information_only():
    out = project(data([item("C", "Critical thing", cvss=9.6), item("D", "Minor thing", cvss=5.0)], [],
                       [{"item_id": "C", "outcome": "NO_IMPACT", "summary": "Aucune version observée n'est affectée (7 équipement(s))."},
                        {"item_id": "D", "outcome": "NO_IMPACT", "summary": "x"}]))
    assert [s["classification"] for s in out["signals"]] == ["INFORM"] and out["signals"][0]["category"] == "NON_IMPACT"
    s = out["signals"][0]
    assert s["decision_required"] is False and "Aucune action" in s["recommended_action"] and s["affected_assets"] == 0


def test_ordering_cap_and_counts_cover_the_full_set():
    items = [item("I%d" % n, "t%d" % n) for n in range(9)]
    assessments = [asm("I0", "CONFIRMED", "DECIDE", "HIGH", "HIGH", "MAINTENANCE_WINDOW")] + [asm("I%d" % n, "POSSIBLE", "MONITOR", ex="MEDIUM") for n in range(1, 8)]
    outcomes = [{"item_id": "I8", "outcome": "NO_IMPACT", "summary": "x"}]
    out = project(data(items, assessments, outcomes), limit=5)
    assert out["shown"] == 5 and out["total"] == 9 and out["counts"] == {"DECIDE": 1, "MONITOR": 7, "INFORM": 1}
    assert out["signals"][0]["classification"] == "DECIDE"                # decisions first, whatever the volume of monitors


def test_kev_on_an_unassessed_finding_is_operator_work_not_a_direction_signal():
    d = data([item("K", "KEV thing")], [asm("K", "NOT_EVALUATED", "MONITOR", "UNASSESSED", "UNASSESSED", kev=True)])
    assert project(d)["signals"] == [] and project(d)["counts"]["MONITOR"] == 0


def test_unassessed_and_not_applicable_never_reach_the_direction():
    d = data([item("E", "t"), item("F", "t")], [asm("E", "NOT_EVALUATED", "NONE", "UNASSESSED", "UNASSESSED"), asm("F", "NOT_APPLICABLE", "NONE", "NONE", "NONE")])
    assert project(d)["signals"] == [] and project(d)["state"] == "NO_DATA"


@pytest.fixture
def world(tmp_path, monkeypatch, forbid_network_io):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "x.db")
    db.init_db()
    yield


def test_overview_exposes_the_projection_and_stays_read_only(world):
    from naica.executive.facts import get_overview
    from tests.purity_support import logical_db_snapshot
    before = logical_db_snapshot(db.DB_PATH)
    o = get_overview(fresh=True)
    assert o["watch"]["state"] == "NO_DATA"
    ws = o["watch_sources"]                                  # contract key kept; no longer claims NOT_IMPLEMENTED
    assert ws["state"] == "NO_DATA" and "nvd" in ws["not_implemented"] and "cisco_psirt" in ws["configured_not_validated"]
    assert logical_db_snapshot(db.DB_PATH) == before


def test_overview_end_to_end_from_a_real_csaf(world):
    from pathlib import Path
    from naica.executive.facts import get_overview
    from naica.watch import service
    doc = json.loads((Path(__file__).parent / "fixtures" / "watch" / "csaf_FG-IR-26-273.json").read_text(encoding="utf-8"))
    db.upsert_device({"hostname": "FGT-A", "ip": "10.0.0.2", "site": "S1", "role": "firewall", "protocol": "none"})
    with db.get_conn() as c:
        c.execute("INSERT INTO fortigate_snapshots (hostname,site,host_ip,collected_at,ok,errors,data) VALUES ('FGT-A','S1','10.0.0.2','2026-11-01 00:00:00',1,'[]',?)",
                  (json.dumps({"model": "FortiGate", "version": "v7.4.9"}),))
        service.ingest(c, "fortinet_csaf", doc, mode="OFFLINE_IMPORT", actor="t")
        service.evaluate(c)
    w = get_overview(fresh=True)["watch"]
    assert w["counts"]["MONITOR"] == 1 and w["counts"]["DECIDE"] == 0
    s = w["signals"][0]
    assert s["classification"] == "MONITOR" and s["possible_assets"] == 1 and "FG-IR-26-273" in s["executive_summary"]
