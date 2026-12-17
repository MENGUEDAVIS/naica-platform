"""Applicability (5 states), relevance (3 priorities with visible factors), decision classes, canonical sources, non-impacts."""
import json
from datetime import datetime
from pathlib import Path
import pytest

from naica.database import db
from naica.watch import assess as A, service, versions as vs
from naica.watch import parsers
from tests.purity_support import forbid_network_io

FIX = Path(__file__).parent / "fixtures" / "watch"
NOW = datetime(2026, 11, 16, 12, 0, 0)


def csaf_item():
    return parsers.parse("fortinet_csaf", (FIX / "csaf_FG-IR-26-273.json").read_bytes())[0]


def asset(version, role="firewall", vendor="fortinet", family="fortios", bc="UNKNOWN", **kw):
    return {"id": 1, "hostname": "FW1", "site": "S1", "role": role, "vendor": vendor, "family": family, "version": version,
            "pid": None, "pid_confirmed": False, "model": kw.get("model"), "business_criticality": bc, "business_criticality_source": "default", **kw}


# ------------------------------------------------------------------ version specs (real FortiOS formats)
@pytest.mark.parametrize("text,spec", [
    ("8.0.0", {"kind": "exact", "version": "8.0.0"}),
    (">=7.4.0|<=7.4.12", {"kind": "range", "min": "7.4.0", "min_inclusive": True, "max": "7.4.12", "max_inclusive": True}),
    ("7.0 all versions", {"kind": "train_all", "train": "7.0"}),
    ("<7.2.5", {"kind": "range", "max": "7.2.5", "max_inclusive": False}),
])
def test_parse_spec(text, spec):
    assert vs.parse_spec(text) == spec


def test_parse_spec_rejects_garbage():
    assert vs.parse_spec("see advisory") is None and vs.parse_spec(">=banana") is None


@pytest.mark.parametrize("installed,spec,expect", [
    ("v7.4.9,build1517", {"kind": "range", "min": "7.4.0", "max": "7.4.12", "min_inclusive": True, "max_inclusive": True}, True),
    ("7.4.13", {"kind": "range", "min": "7.4.0", "max": "7.4.12", "min_inclusive": True, "max_inclusive": True}, False),
    ("7.4.12", {"kind": "range", "max": "7.4.12", "max_inclusive": False}, False),
    ("7.0.5", {"kind": "train_all", "train": "7.0"}, True),
    ("7.2.9", {"kind": "train_all", "train": "7.0"}, False),
    ("7.4", {"kind": "exact", "version": "7.4.0"}, True),            # missing trailing zero is equal, not different
    (None, {"kind": "exact", "version": "7.4.0"}, None),             # unknown stays unknown
    ("garbage", {"kind": "exact", "version": "7.4.0"}, None),
])
def test_in_spec(installed, spec, expect):
    assert vs.in_spec(installed, spec) is expect


# ------------------------------------------------------------------ real CSAF -> applicability
@pytest.mark.parametrize("version,state,code", [
    ("v7.4.9", A.POSSIBLE, "VERSION_IN_AFFECTED_RANGE"),
    ("7.0.5", A.POSSIBLE, "VERSION_IN_AFFECTED_RANGE"),
    ("8.0.0", A.POSSIBLE, "VERSION_IN_AFFECTED_RANGE"),
    ("7.4.13", A.NOT_APPLICABLE, "VENDOR_LISTS_NOT_AFFECTED"),
    ("7.5.0", A.NOT_APPLICABLE, "VERSION_OUTSIDE_AFFECTED_RANGES"),
    (None, A.UNKNOWN, "VERSION_UNKNOWN"),
])
def test_real_fortinet_csaf_applicability(version, state, code):
    app = A.applicability_vendor_selectors(csaf_item(), asset(version))
    assert app["applicability"] == state and app["reasons"][0]["code"] == code


def test_version_match_alone_is_never_confirmed_because_configuration_is_unevaluated():
    app = A.applicability_vendor_selectors(csaf_item(), asset("7.4.9"))
    assert app["applicability"] == A.POSSIBLE
    assert any(r["code"] == "CONFIG_DEPENDENCY_NOT_EVALUATED" for r in app["reasons"])
    assert {c["name"]: c["status"] for c in app["conditions"]}["configuration"] == "unknown"


def test_other_vendor_or_family_is_out_of_scope_not_not_applicable():
    assert A.applicability_vendor_selectors(csaf_item(), asset("15.2", vendor="cisco", family="ios")) is None
    assert A.applicability_vendor_selectors(csaf_item(), asset("7.4.9", family="fortiswitch")) is None


# ------------------------------------------------------------------ lifecycle: exact PID first, no vendor-wide generalisation
LC = {"kind": "LIFECYCLE", "product_id": "WS-C2960X-24TS-L", "factors": {"milestones": {"end_of_security_support": "2026-01-31"}}}


def test_lifecycle_match_levels_and_confidence():
    exact = A.applicability_lifecycle(LC, asset(None, vendor="cisco", family="ios", pid="WS-C2960X-24TS-L", pid_confirmed=True))
    assert (exact["applicability"], exact["match_level"]) == (A.CONFIRMED, "EXACT_PID") and exact["confidence"] > 0.9
    norm = A.applicability_lifecycle(LC, asset(None, pid="ws-c2960x-24ts-l=", pid_confirmed=True))
    assert (norm["applicability"], norm["match_level"]) == (A.POSSIBLE, "NORMALIZED_PID")
    model = A.applicability_lifecycle(LC, asset(None, model="WS-C2960X-24TS-L"))
    assert (model["applicability"], model["match_level"]) == (A.POSSIBLE, "MODEL_DECLARED") and model["confidence"] < norm["confidence"]
    fam = A.applicability_lifecycle({**LC, "product_id": "X", "factors": {"family_prefix": "WS-C2960X"}}, asset(None, model="WS-C2960X-48TS-L"))
    assert fam["match_level"] == "FAMILY" and fam["applicability"] == A.POSSIBLE and fam["confidence"] < model["confidence"]
    assert A.applicability_lifecycle(LC, asset(None, model="WS-C3850-24P")) is None
    assert A.applicability_lifecycle(LC, asset(None, model="Catalyst")) is None        # never vendor/series-wide


# ------------------------------------------------------------------ relevance: three separate priorities with visible factors
CVE_ITEM = {"kind": "VULNERABILITY", "severity": None, "selectors": [], "cve_ids": ["CVE-1"]}
HOT = {"cvss": 9.8, "cisa_kev": True, "epss_score": 0.91, "epss_percentile": 0.99, "fix_available": True}


def rel(state, asset_, factors=HOT):
    app = {"applicability": state, "confidence": 0.9, "match_level": "X", "reasons": [], "conditions": []}
    return A.relevance(CVE_ITEM, app, asset_, factors, NOW)


def test_brief_example_critical_technically_high_executively_business_unknown():
    r = rel(A.CONFIRMED, asset("7.4.9", role="core"))
    assert r["technical_priority"] == "CRITICAL" and r["executive_priority"] == "HIGH" and r["business_impact"] == "UNKNOWN"
    names = {f["factor"] for f in r["priority_factors"]}
    assert {"severity", "cisa_kev", "epss", "asset_role", "business_criticality"} <= names     # every factor visible
    assert r["needs_maintenance_window"] is True


def test_declared_business_criticality_changes_executive_priority_only():
    assert rel(A.CONFIRMED, asset("7.4.9", role="core", bc="CRITICAL"))["executive_priority"] == "CRITICAL"
    low = rel(A.CONFIRMED, asset("7.4.9", role="core", bc="LOW"))
    assert low["technical_priority"] == "CRITICAL" and low["executive_priority"] == "MEDIUM"
    mid = rel(A.CONFIRMED, asset("7.4.9", role="core", bc="MEDIUM"))
    assert mid["executive_priority"] == "HIGH"
    assert rel(A.CONFIRMED, asset("7.4.9", role="core", bc="LOW"), {"cvss": 7.5})["executive_priority"] == "LOW"


def test_non_critical_role_lowers_executive_priority_without_inventing_business_value():
    r = rel(A.CONFIRMED, asset("15.2", role="access"))
    assert r["technical_priority"] == "CRITICAL" and r["executive_priority"] == "HIGH" and r["business_impact"] == "UNKNOWN"
    assert rel(A.CONFIRMED, asset("15.2", role="access"), {"cvss": 5.0})["executive_priority"] == "LOW"


def test_possible_is_capped_below_critical_and_unassessed_states_withhold_priority():
    assert rel(A.POSSIBLE, asset("7.4.9", role="core"))["technical_priority"] == "HIGH"
    for st in (A.UNKNOWN, A.NOT_EVALUATED):
        r = rel(st, asset("7.4.9", role="core"))
        assert (r["technical_priority"], r["executive_priority"]) == ("UNASSESSED", "UNASSESSED")
    assert rel(A.NOT_APPLICABLE, asset("7.4.9", role="core"))["technical_priority"] == "NONE"


def test_unknown_severity_is_not_invented_as_high():
    r = rel(A.CONFIRMED, asset("7.4.9", role="core"), {})
    assert r["technical_priority"] == "MEDIUM"
    assert any("unknown severity" in f["effect"] for f in r["priority_factors"] if f["factor"] == "severity")


# ------------------------------------------------------------------ decision classes
def decide(state, asset_, factors=HOT, item=CVE_ITEM):
    app = {"applicability": state, "confidence": 0.9, "match_level": "X", "reasons": [], "conditions": []}
    r = A.relevance(item, app, asset_, factors, NOW)
    return A.decide(item, app, r, factors)


def test_decisions():
    assert decide(A.CONFIRMED, asset("7.4.9", role="core")) == ("DECIDE", "MAINTENANCE_WINDOW")
    assert decide(A.CONFIRMED, asset("7.4.9", role="core"), {**HOT, "fix_available": False}) == ("DECIDE", "MITIGATE_OR_ACCEPT")
    assert decide(A.POSSIBLE, asset("7.4.9", role="core"))[0] == "MONITOR"          # verification incomplete: no DSI decision yet
    assert decide(A.NOT_EVALUATED, asset("7.4.9"), {"cisa_kev": True})[0] == "MONITOR"
    assert decide(A.NOT_EVALUATED, asset("7.4.9"), {"cvss": 9.8})[0] == "NONE"
    assert decide(A.NOT_APPLICABLE, asset("7.4.9"))[0] == "NONE"


def test_lifecycle_decision_needs_confirmed_exact_pid_and_a_critical_role():
    item = {**LC, "factors": {"milestones": {"end_of_security_support": "2026-01-31"}}}
    ap = lambda st: {"applicability": st, "confidence": 0.9, "match_level": "EXACT_PID", "reasons": [], "conditions": []}
    a = asset(None, role="core")
    r = A.relevance(item, ap(A.CONFIRMED), a, item["factors"], NOW)
    assert A.decide(item, ap(A.CONFIRMED), r, item["factors"]) == ("DECIDE", "RENEWAL_PLANNING")
    r2 = A.relevance(item, ap(A.POSSIBLE), a, item["factors"], NOW)
    assert A.decide(item, ap(A.POSSIBLE), r2, item["factors"])[0] == "MONITOR"


# ------------------------------------------------------------------ end to end on a disposable database
@pytest.fixture
def world(tmp_path, monkeypatch, forbid_network_io):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "w.db")
    db.init_db()
    def add(host, version, role="firewall", site="S1"):
        db.upsert_device({"hostname": host, "ip": "10.0.0.%d" % (abs(hash(host)) % 200 + 1), "site": site, "role": role, "protocol": "none"})
        with db.get_conn() as c:
            c.execute("INSERT INTO fortigate_snapshots (hostname,site,host_ip,collected_at,ok,errors,data) VALUES (?,?,?,?,1,'[]',?)",
                      (host, site, "10.0.0.1", "2026-11-01 00:00:00", json.dumps({"model": "FortiGate", "version": version})))
    with db.get_conn() as c:
        yield c, add


def run(c, source, payload):
    return service.ingest(c, source, payload, mode="OFFLINE_IMPORT", actor="t")


def test_affected_fleet_gives_possible_and_monitor_never_decide(world):
    c, add = world
    add("FGT-A", "v7.4.9"); add("FGT-B", "v7.4.13"); add("FGT-C", "v8.0.1")
    run(c, "fortinet_csaf", json.loads((FIX / "csaf_FG-IR-26-273.json").read_text(encoding="utf-8")))
    out = service.evaluate(c)
    rows = {r[0]: r[1:] for r in c.execute("SELECT d.hostname, a.applicability, a.technical_priority, a.decision_class FROM watch_assessments a JOIN devices d ON d.id=a.device_id")}
    assert tuple(rows["FGT-A"]) == (A.POSSIBLE, "HIGH", "MONITOR")
    assert rows["FGT-B"][0] == A.NOT_APPLICABLE and rows["FGT-C"][0] == A.NOT_APPLICABLE
    assert out["decisions"]["DECIDE"] == 0
    o = c.execute("SELECT outcome, possible, not_applicable FROM watch_item_outcomes").fetchone()
    assert tuple(o) == ("POSSIBLE_IMPACT", 1, 2)


def test_non_impact_is_kept_as_information(world):
    c, add = world
    add("FGT-B", "v7.4.13")
    run(c, "fortinet_csaf", json.loads((FIX / "csaf_FG-IR-26-273.json").read_text(encoding="utf-8")))
    service.evaluate(c)
    assert c.execute("SELECT outcome FROM watch_item_outcomes").fetchone()[0] == "NO_IMPACT"
    assert c.execute("SELECT COUNT(*) FROM watch_assessments WHERE decision_class IN ('DECIDE','MONITOR')").fetchone()[0] == 0


def test_advisory_for_a_family_we_do_not_own_is_no_impact_observed_with_caveat(world):
    c, add = world
    add("FGT-B", "v7.4.9")
    doc = json.loads((FIX / "csaf_FG-IR-26-273.json").read_text(encoding="utf-8"))
    for b in doc["product_tree"]["branches"][0]["branches"]:
        b["name"] = "FortiWeb"
        for sub in b.get("branches", []):
            sub["name"] = sub["name"].replace("FortiOS", "FortiWeb")
    run(c, "fortinet_csaf", doc)
    service.evaluate(c)
    o = c.execute("SELECT outcome, summary FROM watch_item_outcomes").fetchone()
    assert o[0] == "NO_IMPACT_OBSERVED" and "incomplet" in o[1]


def test_csaf_without_structured_scope_is_not_evaluated_never_invented(world):
    c, add = world
    add("FGT-A", "v7.4.9")
    run(c, "fortinet_csaf", json.loads((FIX / "csaf_FG-IR-26-187.json").read_text(encoding="utf-8")))
    service.evaluate(c)
    assert c.execute("SELECT outcome FROM watch_item_outcomes").fetchone()[0] == "NOT_EVALUATED"
    assert c.execute("SELECT COUNT(*) FROM watch_assessments").fetchone()[0] == 0


RSS = """<?xml version='1.0' encoding='UTF-8'?><rss xmlns:csaf="https://fortiguard.fortinet.com/rss/ns/csaf" version="2.0"><channel><item>
<title>Heap overflow</title><link>https://fortiguard.fortinet.com/psirt/FG-IR-26-273</link>
<description><![CDATA[<p><strong>CVSSv3 Score:</strong> 9.0</p><p>CVE-2026-126259</p>]]></description>
<guid isPermaLink="true">https://fortiguard.fortinet.com/psirt/FG-IR-26-273</guid><pubDate>Tue, 10 Nov 2026 00:00:00 -0700</pubDate>
<csaf:link>https://filestore.fortinet.com/fortiguard/psirt/csaf_x_fg-ir-26-273.json</csaf:link></item></channel></rss>"""


def test_rss_and_csaf_of_the_same_bulletin_are_one_signal(world):
    c, add = world
    add("FGT-A", "v7.4.9")
    run(c, "fortinet_rss", RSS)
    row = c.execute("SELECT external_id, advisory_id, kind, payload FROM watch_items").fetchone()
    assert (row[0], row[1], row[2]) == ("FG-IR-26-273", "FG-IR-26-273", "ADVISORY_DISCOVERY")
    assert json.loads(row[3])["factors"]["csaf_url"].endswith("fg-ir-26-273.json") and json.loads(row[3])["factors"]["cvss"] == 9.0
    run(c, "fortinet_csaf", json.loads((FIX / "csaf_FG-IR-26-273.json").read_text(encoding="utf-8")))
    service.evaluate(c)
    outs = dict(c.execute("SELECT i.source_id, o.outcome FROM watch_item_outcomes o JOIN watch_items i ON i.id=o.item_id").fetchall())
    assert outs == {"fortinet_rss": "SUPERSEDED", "fortinet_csaf": "POSSIBLE_IMPACT"}      # not counted twice
    assert c.execute("SELECT COUNT(DISTINCT item_id) FROM watch_assessments").fetchone()[0] == 1


def test_rss_alone_is_discovery_only(world):
    c, add = world
    add("FGT-A", "v7.4.9")
    run(c, "fortinet_rss", RSS)
    service.evaluate(c)
    assert c.execute("SELECT outcome FROM watch_item_outcomes").fetchone()[0] == "NOT_EVALUATED"


def test_kev_enriches_an_existing_applicability_and_never_creates_one(world):
    c, add = world
    add("FGT-A", "v7.4.9")
    run(c, "fortinet_csaf", json.loads((FIX / "csaf_FG-IR-26-273.json").read_text(encoding="utf-8")))
    kev = {"catalogVersion": "1", "dateReleased": "2026-11-01T00:00:00Z", "count": 1, "vulnerabilities": [
        {"cveID": "CVE-2026-126259", "vendorProject": "Fortinet", "product": "FortiOS", "vulnerabilityName": "n", "shortDescription": "x",
         "dateAdded": "2026-11-12", "requiredAction": "Apply", "dueDate": "2026-12-03"}]}
    run(c, "cisa_kev", kev)
    service.evaluate(c)
    r = c.execute("SELECT applicability, technical_priority, priority_factors FROM watch_assessments a JOIN watch_items i ON i.id=a.item_id WHERE i.source_id='fortinet_csaf'").fetchone()
    assert r[0] == A.POSSIBLE and r[1] == "HIGH"                    # KEV raised priority but possible stays capped, never CONFIRMED
    assert json.loads(r[2])["enrichment"]["cisa_kev"] is True
    assert c.execute("SELECT COUNT(*) FROM watch_assessments a JOIN watch_items i ON i.id=a.item_id WHERE i.source_id='cisa_kev'").fetchone()[0] == 0


def test_legacy_finding_is_not_evaluated_until_assessed(world):
    c, add = world
    add("FGT-A", "v7.4.9")
    dev = db.get_device_by_hostname("FGT-A")["id"]
    run(c, "cisa_kev", {"catalogVersion": "1", "dateReleased": "2026-11-01T00:00:00Z", "count": 1, "vulnerabilities": [
        {"cveID": "CVE-2024-10001", "vendorProject": "X", "product": "Y", "vulnerabilityName": "n", "shortDescription": "x", "dateAdded": "2026-11-12", "requiredAction": "a", "dueDate": "2026-12-03"}]})
    c.execute("INSERT INTO cve_findings (device_id,cve_id,cvss_score,detected_at,is_resolved) VALUES (?,?,9.8,'2026-11-01 00:00:00',0)", (dev,"CVE-2024-10001"))
    c.commit()
    service.evaluate(c)
    r = c.execute("SELECT applicability, technical_priority, decision_class FROM watch_assessments").fetchone()
    assert tuple(r) == (A.NOT_EVALUATED, "UNASSESSED", "MONITOR")
    c.execute("UPDATE cve_findings SET applicability='confirmed'"); c.commit()
    service.evaluate(c)
    r = c.execute("SELECT applicability, technical_priority, executive_priority, decision_class, decision_type FROM watch_assessments").fetchone()
    assert tuple(r) == (A.CONFIRMED, "CRITICAL", "HIGH", "DECIDE", "MITIGATE_OR_ACCEPT")   # firewall role, business criticality UNKNOWN


def test_declared_business_criticality_flows_into_the_executive_priority(world):
    from naica.persistence.repositories.criticality import CriticalityRepository
    c, add = world
    add("FGT-A", "v7.4.9")
    dev = db.get_device_by_hostname("FGT-A")["id"]
    c.execute("INSERT INTO cve_findings (device_id,cve_id,cvss_score,detected_at,is_resolved,applicability) VALUES (?,?,9.8,'2026-11-01 00:00:00',0,'confirmed')", (dev, "CVE-2024-10001"))
    c.commit()
    run(c, "cisa_kev", {"catalogVersion": "1", "dateReleased": "2026-11-01T00:00:00Z", "count": 1, "vulnerabilities": [
        {"cveID": "CVE-2024-10001", "vendorProject": "X", "product": "Y", "vulnerabilityName": "n", "shortDescription": "x", "dateAdded": "2026-11-12", "requiredAction": "a", "dueDate": "2026-12-03"}]})
    service.evaluate(c)
    assert c.execute("SELECT executive_priority, business_impact FROM watch_assessments").fetchone()[:] == ("HIGH", "UNKNOWN")
    CriticalityRepository().set("site", "S1", "CRITICAL", "admin")
    service.evaluate(c)
    assert c.execute("SELECT executive_priority, business_impact FROM watch_assessments").fetchone()[:] == ("CRITICAL", "CRITICAL")


def test_cisco_psirt_cache_and_existing_applicability_are_reused_not_recomputed(world):
    c, add = world
    db.upsert_device({"hostname": "SW1", "ip": "10.0.0.50", "site": "S1", "role": "core", "model": "C9200L-24P-4G", "ios_version": "17.9.3"})
    dev = db.get_device_by_hostname("SW1")["id"]
    adv = {"advisory_id": "cisco-sa-test", "title": "IOS XE flaw", "cve_ids": ["CVE-2026-1"], "cvss": 9.8, "vendor_severity": "Critical",
           "first_fixed": ["17.9.5"], "summary": "", "required_features": [], "feature_independent": False}
    c.execute("INSERT INTO psirt_advisories (advisory_id, os_family, payload, retrieved_at) VALUES (?,?,?,?)",
              ("cisco-sa-test", "iosxe", json.dumps(adv), "2026-11-10 00:00:00"))
    c.execute("INSERT INTO advisory_applicability (device_id,advisory_id,state,confidence,reasons,conditions,installed_version,vendor_says_release_affected,assessed_at) VALUES (?,?,?,?,?,?,?,?,?)",
              (dev, "cisco-sa-test", "confirmed", 0.9, "[]", "[]", "17.9.3", 1, "2026-11-10 00:00:00"))
    c.commit()
    out = service.evaluate(c)
    assert out["bridged"]["psirt"] == 1
    r = c.execute("SELECT applicability, match_level, technical_priority, decision_class, decision_type FROM watch_assessments").fetchone()
    assert (r[0], r[1], r[2]) == (A.CONFIRMED, "ASSURANCE_ENGINE", "CRITICAL") and r[3] == "DECIDE"
    assert r[4] == "MAINTENANCE_WINDOW"                                                # fix exists (first_fixed), core role
    assert c.execute("SELECT COUNT(*) FROM watch_items WHERE source_id='cisco_psirt'").fetchone()[0] == 1


def test_cisco_without_assessments_is_unverified_not_possible(world):
    c, _ = world
    adv = {"advisory_id": "cisco-sa-x", "title": "t", "cve_ids": ["CVE-2026-2"], "cvss": 9.8, "first_fixed": [], "summary": "", "required_features": []}
    c.execute("INSERT INTO psirt_advisories (advisory_id, os_family, payload, retrieved_at) VALUES (?,?,?,?)", ("cisco-sa-x", "ios", json.dumps(adv), "2026-11-10 00:00:00"))
    c.commit()
    service.evaluate(c)
    assert c.execute("SELECT outcome FROM watch_item_outcomes").fetchone()[0] == "NOT_EVALUATED"
    assert c.execute("SELECT COUNT(*) FROM watch_assessments").fetchone()[0] == 0


def test_lifecycle_entries_feed_the_same_pipeline(world):
    c, _ = world
    db.upsert_device({"hostname": "SW9", "ip": "10.0.0.99", "site": "S1", "role": "core", "model": "WS-C2960X-24TS-L"})
    c.execute("INSERT INTO lifecycle_entries (scope_kind,key,dates,source_label,source_url,retrieved_at,confidence,entered_by,imported_at) VALUES (?,?,?,?,?,?,?,?,?)",
              ("product", "WS-C2960X-24TS-L", json.dumps({"end_of_security_support": "2026-01-31"}), "curated", None, "2026-11-01 00:00:00", 0.9, "t", "2026-11-01 00:00:00"))
    c.commit()
    service.evaluate(c)
    r = c.execute("SELECT applicability, match_level, technical_priority FROM watch_assessments").fetchone()
    assert (r[0], r[1], r[2]) == (A.POSSIBLE, "MODEL_DECLARED", "HIGH")   # model declared, PID not confirmed -> possible, not confirmed


def test_fortinet_refresh_follows_csaf_links_with_allowlist_and_skips_unchanged(world, monkeypatch):
    c, add = world
    add("FGT-A", "v7.4.9")
    monkeypatch.setattr("time.sleep", lambda s: None)
    csaf_body = (FIX / "csaf_FG-IR-26-273.json").read_bytes()
    calls = []

    class R:
        def __init__(self, body, code=200): self.status_code, self._b = code, body
        def iter_content(self, n): yield self._b

    def http(url, **kw):
        calls.append(url)
        assert kw["allow_redirects"] is False
        return R(RSS.encode()) if url.endswith("ir.xml") else R(csaf_body)

    out = service.refresh_fortinet(c, actor="t", http=http, pause_s=0)
    assert out["rss"]["status"] == "OK" and out["csaf_fetched"] == 1 and out["csaf_failed"] == 0
    again = service.refresh_fortinet(c, actor="t", http=http, pause_s=0)
    assert again["csaf_skipped_unchanged"] == 1 and again["csaf_fetched"] == 0
    assert all(u.startswith("https://filestore.fortinet.com/") for u in calls)


def test_fortinet_refresh_refuses_foreign_hosts_and_survives_a_bad_document(world, monkeypatch):
    c, _ = world
    monkeypatch.setattr("time.sleep", lambda s: None)
    evil = RSS.replace("https://filestore.fortinet.com/fortiguard/psirt/csaf_x_fg-ir-26-273.json", "https://evil.example/x.json")

    class R:
        def __init__(self, body): self.status_code, self._b = 200, body
        def iter_content(self, n): yield self._b

    calls = []
    def http(url, **kw):
        calls.append(url)
        return R(evil.encode())
    out = service.refresh_fortinet(c, actor="t", http=http, pause_s=0)
    assert out["csaf_failed"] == 1 and out["csaf_fetched"] == 0 and calls == ["https://filestore.fortinet.com/fortiguard/rss/ir.xml"]
    # a malformed CSAF document is journaled and skipped, not fatal
    good_url = RSS
    def http2(url, **kw):
        return R(RSS.encode()) if url.endswith("ir.xml") else R(b"{not json")
    out2 = service.refresh_fortinet(c, actor="t", http=http2, pause_s=0)
    assert out2["csaf_failed"] == 1 and out2["rss"]["status"] == "OK"


def test_same_cve_listed_twice_in_one_csaf_is_merged_not_rejected():
    doc = json.loads((FIX / "csaf_FG-IR-26-273.json").read_text(encoding="utf-8"))
    dup = json.loads(json.dumps(doc["vulnerabilities"][0]))
    dup["product_status"] = {"known_affected": ["FortiOS 8.0.0"], "known_not_affected": ["FortiOS-9.9.9"]}
    dup["scores"][0]["cvss_v3"]["baseScore"] = 9.5
    doc["vulnerabilities"].append(dup)
    items = parsers.parse("fortinet_csaf", json.dumps(doc).encode())
    assert len(items) == 1
    assert items[0]["factors"]["cvss"] == 9.5 and any(s["version"] == "9.9.9" for s in items[0]["factors"]["known_not_affected"])
    assert len(items[0]["selectors"]) == 5                      # identical selectors are not duplicated


def test_kev_without_any_asset_finding_leaves_no_noise(world):
    c, add = world
    add("FGT-A", "v7.4.9")
    run(c, "cisa_kev", {"catalogVersion": "1", "dateReleased": "2026-11-01T00:00:00Z", "count": 1, "vulnerabilities": [
        {"cveID": "CVE-2024-10002", "vendorProject": "X", "product": "Y", "vulnerabilityName": "n", "shortDescription": "x", "dateAdded": "2026-11-12", "requiredAction": "a", "dueDate": "2026-12-03"}]})
    service.evaluate(c)
    assert c.execute("SELECT COUNT(*) FROM watch_item_outcomes").fetchone()[0] == 0
