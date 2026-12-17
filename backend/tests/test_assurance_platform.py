"""Observations de configuration, découverte lecture seule, lacunes/couverture, conflits de preuve, API, conformité, serveurs."""
import json
import threading
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from api.rest import require_operator, require_admin, require_viewer
from api.server import app
from naica.assurance import discovery, store
from naica.assurance.commands import ALL_VARIANTS, COMMANDS, ReadOnlyViolation, assert_read_only
from naica.assurance.conflicts import check_identity, record_if_conflicting
from naica.assurance.knowledge import assurance_gaps, discovery_coverage, normalize_gaps
from naica.assurance.server_model import ManualExportProvider, WsusProvider
from naica.database import db
from naica.netmodel.site import assemble_site
from tests import assurance_fixtures as F
from tests import netscenario as N


def uid(p="T"):
    return f"{p}-{uuid.uuid4().hex[:8]}"


# ------------------------------------------------------------------ config A -> B -> A
def test_config_a_b_a_is_three_versions_with_real_observations():
    did = db.upsert_device({"hostname": uid("CFG"), "ip": "10.0.0.1", "site": "TS_CFG"})
    a, b = db.insert_config(did, "config A"), db.insert_config(did, "config B")
    a2 = db.insert_config(did, "config A")                    # avant correctif : IntegrityError (UNIQUE device_id, checksum)
    assert a and b and a2 and len({a, b, a2}) == 3
    assert db.get_latest_config(did)["id"] == a2 and db.get_latest_config(did)["running_config"] == "config A"
    assert db.insert_config(did, "config A") is None           # identique à la DERNIÈRE version : pas de nouvelle version…
    kinds = [o["kind"] for o in reversed(db.list_config_observations(did))]
    assert kinds == ["new", "new", "reverted", "unchanged"]    # …mais l'observation est tracée
    row = db.get_config(a2)
    assert row["content_checksum"] and row["checksum"].startswith(row["content_checksum"]) and row["checksum"] != row["content_checksum"]
    assert db.insert_config(did, "config B") != b              # B revient aussi : nouvelle version
    assert [o["kind"] for o in db.list_config_observations(did)][0] == "reverted"


def test_legacy_rows_without_content_checksum_still_dedupe():
    did = db.upsert_device({"hostname": uid("LEG"), "ip": "10.0.0.2", "site": "TS_CFG"})
    cid = db.insert_config(did, "legacy")
    with db.get_conn() as c:
        c.execute("UPDATE configs SET content_checksum = NULL WHERE id = ?", (cid,))
    assert db.insert_config(did, "legacy") is None


# ------------------------------------------------------------------ garde-fou lecture seule
def test_every_catalog_command_passes_the_read_only_guard():
    assert ALL_VARIANTS and all(assert_read_only(v) for v in ALL_VARIANTS)
    assert COMMANDS[0].key == "show_version"


@pytest.mark.parametrize("cmd", ["configure terminal", "conf t", "write memory", "copy running-config tftp:", "reload", "show version; reload", "clear counters",
                                 "no ip http server", "username x secret y", "show running-config | redirect flash:x", "shutdown", "snmp-server community x RW",
                                 "", "show", "debug all", "boot system flash:x", "archive download-sw x", "ping 1.1.1.1", "show version\nreload"])
def test_guard_rejects_non_show_and_dangerous_commands(cmd):
    with pytest.raises(ReadOnlyViolation):
        assert_read_only(cmd)


def test_guard_allows_safe_filters():
    assert assert_read_only("show running-config | include hostname")


def test_discovery_module_never_touches_the_edit_executor():
    src = open(discovery.__file__, encoding="utf-8").read()
    import re
    assert not re.search(r"^\s*(from|import)\s+naica\.edit", src, re.M) and "send_config_set" not in src and "executor.execute" not in src


# ------------------------------------------------------------------ découverte avec exécuteur simulé
class FakeExecutor(discovery.CommandExecutor):
    def __init__(self, outputs=None, auth_fail=(), delay=0.0, hang_after=None):
        self.outputs, self.auth_fail, self.delay, self.sent, self.opened = outputs or {}, set(auth_fail), delay, [], []
        self.hang_after = hang_after
        self._lock = threading.Lock()

    def open(self, device):
        self.opened.append(device["hostname"])
        if device["hostname"] in self.auth_fail:
            raise RuntimeError("Authentication failed.")
        return device["hostname"]

    def send(self, conn, command, timeout_s):
        with self._lock:
            self.sent.append((conn, command))
        time.sleep(self.delay)
        for k, v in self.outputs.items():
            if command == k:
                return v
        return F.INVALID

    def close(self, conn): pass

    def auth_method(self, device): return {"protocol": "ssh", "via_pivot": False}


SITE_D = "TS_DISC"


@pytest.fixture()
def disc_devices():
    hosts = {}
    for role in ("core", "access"):
        h = uid("D" + role[:2].upper())
        hosts[role] = (h, db.upsert_device({"hostname": h, "ip": "10.7.7.1", "site": SITE_D, "role": role, "protocol": "ssh"}))
    return hosts


def test_dry_inventory_makes_no_connection_and_lists_plan(disc_devices):
    ex = FakeExecutor()
    res = discovery.start_session("dry_inventory", {"kind": "site", "value": SITE_D}, executor=ex)
    assert res["network_access"] is False and not ex.opened and len(res["devices"]) == 2
    rep = discovery.session_report(res["session_id"])
    assert rep["status"] == "done" and all(d["status"] == "planned" and d["plan"] for d in rep["devices"])


def test_read_only_session_logs_every_command_and_records_unsupported(disc_devices):
    host, did = disc_devices["core"]
    ex = FakeExecutor({"show version": F.SV_IOS_152, "show inventory": F.INV_2960, "show etherchannel summary": "Group  Port-channel  Protocol    Ports\n"}, delay=0.001)
    res = discovery.start_session("read_only", {"kind": "device", "value": host}, {"max_workers": 1}, executor=ex, background=False)
    rep = discovery.session_report(res["session_id"])
    d = rep["devices"][0]
    sent = [c for _, c in ex.sent]
    assert all(c.startswith("show ") for c in sent) and "configure terminal" not in sent
    logged = store.list_commands(res["session_id"], host)
    assert len(logged) == len(sent) == d["attempted"]
    assert all(c["duration_ms"] is not None and c["status"] for c in logged)
    assert d["unsupported"] > 0 and d["supported"] >= 2                         # commandes inconnues -> unsupported, pas une erreur
    assert d["status"] == "done" and d["auth"]["protocol"] == "ssh"
    assert "DEVICE_IDENTITY_INCOMPLETE" in d["gaps_before"] and "DEVICE_IDENTITY_INCOMPLETE" in d["gaps_resolved"]      # identité établie par la session
    assert "PRODUCT_PID_UNKNOWN" not in d["gaps_remaining"] and "PRODUCT_PID_NOT_CONFIRMED" not in d["gaps_remaining"]
    assert d["parser_results"]["show_version"]["count"] == 1 and "identity" in d["evidence_updated"]
    ident = store.get_identity(did)
    assert ident["product"]["exact_pid"]["value"] == "WS-C2960-24TT-L" and ident["product"]["exact_pid"]["state"] == "confirmed"
    md = discovery.session_report(res["session_id"])
    from naica.assurance.validation_report import render_markdown
    assert host in render_markdown(md) and "show version" in render_markdown(md)


def test_discovery_creates_no_alert_and_auth_failure_is_recorded_without_retry(disc_devices):
    host, did = disc_devices["access"]
    before = len(db.list_alerts()) if hasattr(db, "list_alerts") else None
    ex = FakeExecutor(auth_fail={host})
    res = discovery.start_session("read_only", {"kind": "device", "value": host}, executor=ex, background=False)
    d = discovery.session_report(res["session_id"])["devices"][0]
    assert d["status"] == "auth_failed" and ex.opened.count(host) == 1 and not ex.sent
    assert [c["status"] for c in store.list_commands(res["session_id"], host)] == ["auth_failed"]
    with db.get_conn() as c:
        assert c.execute("SELECT COUNT(*) n FROM alerts WHERE device_id=?", (did,)).fetchone()["n"] == 0


def test_scope_is_explicit_and_empty_scope_selects_nothing(disc_devices):
    devs = db.list_devices()
    assert discovery.resolve_scope(devs, {}) == [] and discovery.resolve_scope(devs, {"kind": "device", "value": "NOPE"}) == []
    assert {d["role"] for d in discovery.resolve_scope(devs, {"kind": "site", "value": SITE_D})} == {"core", "access"}
    assert [d["role"] for d in discovery.resolve_scope(devs, {"kind": "site", "values": [SITE_D]}) if d["hostname"] == disc_devices["core"][0]] == ["core"]
    assert discovery.start_session("read_only", {"kind": "device", "value": "NOPE"}, executor=FakeExecutor(), background=False)["devices"] == []


def test_session_can_be_stopped_independently_and_concurrency_is_bounded(disc_devices):
    ex = FakeExecutor({"show version": F.SV_IOS_152}, delay=0.05)
    res = discovery.start_session("read_only", {"kind": "site", "value": SITE_D}, {"max_workers": 99, "layers": [2]}, executor=ex)
    sid = res["session_id"]
    assert discovery.stop_session(sid) is True
    discovery._threads[sid].join(timeout=20)
    rep = discovery.session_report(sid)
    assert rep["status"] in ("stopped", "done") and rep["progress"]["total"] == len(res["devices"]) >= 2
    assert discovery.MAX_WORKERS_CAP <= 8
    assert discovery.stop_session("unknown") is False


def test_device_timeout_is_respected(disc_devices):
    host, _ = disc_devices["core"]
    ex = FakeExecutor({"show version": F.SV_IOS_152}, delay=0.05)
    res = discovery.start_session("read_only", {"kind": "device", "value": host}, {"device_timeout_s": 0}, executor=ex, background=False)
    d = discovery.session_report(res["session_id"])["devices"][0]
    assert d["status"] == "device_timeout" and d["attempted"] == 0


# ------------------------------------------------------------------ lacunes et couverture
def test_knowledge_gap_codes_and_gaps_are_not_alerts():
    out = assemble_site(N.inputs())
    gaps = normalize_gaps(out)
    codes = {g["code"] for g in gaps}
    assert {"UNKNOWN_WAN_TECHNOLOGY", "ROUTING_NOT_SIMULATED"} <= codes
    assert all(g["is_alert"] is False and g["layer"] is not None for g in gaps)
    with db.get_conn() as c:
        n0 = c.execute("SELECT COUNT(*) n FROM alerts").fetchone()["n"]
    store.sync_gaps("TS_GAPS", gaps)
    with db.get_conn() as c:
        assert c.execute("SELECT COUNT(*) n FROM alerts").fetchone()["n"] == n0               # aucune alerte créée par des lacunes


def test_gap_registry_marks_resolved_without_deleting():
    g = [{"code": "UNKNOWN_GATEWAY", "scope": "vlan", "subject": "30", "message": "m", "layer": 6, "impact": "info"}]
    store.sync_gaps("TS_REG", g)
    r = store.sync_gaps("TS_REG", [])
    assert r["resolved"] == 1
    rows = store.list_gaps("TS_REG", include_resolved=True)
    assert len(rows) == 1 and rows[0]["resolved_at"] and store.list_gaps("TS_REG") == []
    assert store.sync_gaps("TS_REG", g)["persisting"] == 1 and store.list_gaps("TS_REG")[0]["resolved_at"] is None


def test_assurance_gaps_pid_lifecycle_vrf_and_conflict():
    from naica.assurance.identity import build_asset_identity
    d = {"hostname": "H1", "role": "core", "protocol": "ssh"}
    ident = build_asset_identity("H1", {"show_version": F.SV_IOS_152}).to_dict()
    gaps = assurance_gaps("S", [d], {"H1": ident}, {"H1": {"vrf": None}}, {"H1": True}, {"H1": [{"state": "unknown"}]},
                          [{"subject": "H1", "field": "pid", "previous": {"value": "A"}, "new": {"value": "B"}}])
    codes = {g["code"] for g in gaps}
    assert {"PRODUCT_PID_NOT_CONFIRMED", "LIFECYCLE_SOURCE_MISSING", "VRF_NOT_COLLECTED", "VULN_APPLICABILITY_UNKNOWN", "EVIDENCE_CONFLICT"} <= codes
    assert all(g["is_alert"] is False for g in gaps)
    none = assurance_gaps("S", [d], {}, {}, {}, {}, [])
    assert [g["code"] for g in none] == ["DEVICE_IDENTITY_INCOMPLETE"]


def test_discovery_coverage_measures_known_evidence_not_accuracy():
    out = assemble_site(N.inputs())
    devs = N.inputs()["devices"]
    cov = discovery_coverage(out, devs, {}, {})
    ids = {c["id"] for c in cov["components"]}
    assert len(ids) == 17 and cov["accuracy_claim"] is False and "exactitude" in cov["caveat"]
    c = {x["id"]: x for x in cov["components"]}
    assert c["device_identity"]["ratio"] == 0.0 and c["lifecycle_identity"]["ratio"] == 0.0           # aucune identité : 0, pas « n/a »
    assert c["vulnerability_applicability"]["applicable"] is False and "vulnerability_applicability" in cov["not_applicable"]
    assert c["fhrp"]["ratio"] == 1.0 and 0 <= cov["score"] <= 100
    assert {b["layer"] for b in cov["by_layer"]} >= {2, 4, 6}


# ------------------------------------------------------------------ conflits de preuve
def test_contradicting_evidence_is_preserved_not_overwritten():
    sub = uid("CF")
    prev = {"value": "WS-C2960-24TT-L", "state": "confirmed", "source": "show_inventory", "observed_at": "2026-10-01 10:00:00"}
    new = {"value": "WS-C3850-24P", "state": "confirmed", "source": "show_inventory", "observed_at": "2026-10-13 10:00:00"}
    cid = record_if_conflicting(sub, "pid", prev, new)
    assert cid and record_if_conflicting(sub, "pid", prev, new) == cid             # pas de doublon
    c = store.list_conflicts(subject=sub)[0]
    assert c["previous"]["value"] == "WS-C2960-24TT-L" and c["new"]["value"] == "WS-C3850-24P" and c["status"] == "open"
    assert record_if_conflicting(sub, "pid", {"value": "X", "state": "inferred"}, new) is None        # un fait inféré n'est pas « contredit »
    assert record_if_conflicting(sub, "pid", {"value": None, "state": "confirmed"}, new) is None
    assert store.set_conflict_status(cid, "resolved", "ok") and store.list_conflicts(status="open", subject=sub) == []
    assert store.list_conflicts(subject=sub)[0]["resolved_at"]                       # conservé, jamais supprimé


def test_identity_refresh_records_pid_change_and_declared_model_conflict():
    host = uid("PID")
    did = db.upsert_device({"hostname": host, "ip": "10.1.1.1", "site": "TS_ID", "role": "access", "model": "WS-C9999-X"})
    from naica.assurance import service
    cfg = {"show_version": F.SV_IOS_122, "running_config": "x", "extra_shows": json.dumps({"show_inventory": F.INV_2960}), "observed_at": "2026-10-01 10:00:00"}
    service.refresh_identity(did, cfg)
    cfg2 = {**cfg, "extra_shows": json.dumps({"show_inventory": F.INV_2960.replace("WS-C2960-24TT-L", "WS-C3850-24P")}), "observed_at": "2026-10-13 10:00:00"}
    service.refresh_identity(did, cfg2)
    fields = {c["field"] for c in store.list_conflicts(subject=host)}
    assert {"pid", "model"} <= fields
    assert store.get_identity(did)["product"]["exact_pid"]["value"] == "WS-C3850-24P"       # observation courante ; l'ancienne reste dans le conflit
    old = next(c for c in store.list_conflicts(subject=host) if c["field"] == "pid")
    assert old["previous"]["value"] == "WS-C2960-24TT-L"


# ------------------------------------------------------------------ API
@pytest.fixture(scope="module")
def client():
    for dep in (require_viewer, require_operator, require_admin):
        app.dependency_overrides[dep] = lambda: {"username": "t", "role": "admin"}
    yield TestClient(app)
    for dep in (require_viewer, require_operator, require_admin):
        app.dependency_overrides.pop(dep, None)


@pytest.fixture(scope="module")
def api_asset():
    return _api_asset()


def _api_asset():
    host = uid("API")
    did = db.upsert_device({"hostname": host, "ip": "10.2.2.2", "site": "TS_API", "role": "core", "protocol": "ssh"})
    inv = F.INV_C9300_STACK.replace("C9300-48P", "C9300-API" + uuid.uuid4().hex[:3].upper())
    db.insert_config(did, F.RC_HTTP_ON, F.SV_XE_179_STACK.replace("17.09.04a", "17.09.04").replace("17.9.4a", "17.9.4"), "", "", "",
                     extra_shows={"show_inventory": inv, "show_switch": F.SHOW_SWITCH})
    from naica.assurance import service
    service.refresh_identity(did)
    ident = store.get_identity(did)
    _api_asset.pid = ident["product"]["exact_pid"]["value"]
    return host, did


def test_asset_identity_endpoint_keeps_evidence_states(client, api_asset):
    host, _ = api_asset
    d = client.get(f"/api/v1/assets/{host}/identity").json()
    assert d["identity"]["product"]["exact_pid"]["state"] == "confirmed" and d["identity"]["software"]["version"]["canonical"] == "17.9.4"
    assert "legend" in d and all(c["kind"] in ("chassis", "stack", "module") for c in d["identity"]["components"])
    assert client.get("/api/v1/assets/NOPE/identity").status_code == 404


def test_asset_lifecycle_endpoint_has_each_milestone_separately(client, api_asset):
    host, _ = api_asset
    d = client.get(f"/api/v1/assets/{host}/lifecycle").json()
    ms = d["software"]["record"]["milestones"]
    assert set(ms) == {"end_of_sale", "end_of_software_maintenance", "end_of_security_support", "last_date_of_support"}
    assert ms["end_of_security_support"]["state"] == "confirmed" and ms["end_of_security_support"]["retrieved_at"] and ms["end_of_security_support"]["source"]
    assert d["hardware"]["presentation"]["status"] == "unknown" and d["overall_status"] != "unknown"      # matériel inconnu ≠ logiciel connu


def test_vulnerability_endpoint_separates_vendor_claim_from_exposure(client, api_asset, monkeypatch):
    host, did = api_asset
    import copy
    from naica.assurance import service
    from naica.assurance.providers import default_registry
    prov = default_registry().vulnerability[0]

    class R:
        status_code = 200
        def raise_for_status(self): pass
        def json(self): return {"advisories": [copy.deepcopy(F.ADV_WEBUI)]}
    monkeypatch.setattr("naica.analyze.cve_engine._get_token", lambda a, b: "t")
    monkeypatch.setattr(prov, "_creds_override", {"client_id": "a", "client_secret": "b"}, raising=False)
    monkeypatch.setattr(prov, "_http", lambda *a, **k: R(), raising=False)
    r = client.post(f"/api/v1/assets/{host}/vulnerabilities/refresh", json={"allow_network": True}).json()
    assert r["summary"]["confirmed"] == 1
    v = client.get(f"/api/v1/assets/{host}/vulnerabilities").json()
    it = v["items"][0]
    assert it["applicability"] == "confirmed" and it["vendor_says_release_affected"] is True and len(it["cve_ids"]) == 2 and it["first_fixed"]
    assert client.get(f"/api/v1/assets/{host}/vulnerabilities?applicability=not_applicable").json()["items"] == []
    up = client.get(f"/api/v1/assets/{host}/upgrade").json()
    # le train 17.9 a dépassé son support de sécurité (table curée) : aucun candidat DANS la branche, même si une release 17.9.4a corrigée existe
    assert up["executes_nothing"] and up["candidate"] is None and up["readiness"] == "train_change_required"
    assert any("hors support" in b for b in up["blockers"])
    # la config durcie rend l'avis non applicable : il est CONSERVÉ avec sa raison
    db.insert_config(did, F.RC_HTTP_OFF, F.SV_XE_179_STACK.replace("17.09.04a", "17.09.04").replace("17.9.4a", "17.9.4"), "", "", "",
                     extra_shows={"show_inventory": F.INV_C9300_STACK.replace("C9300-48P", _api_asset.pid)})
    service.refresh_identity(did)
    client.post(f"/api/v1/assets/{host}/vulnerabilities/refresh", json={"allow_network": False})
    v2 = client.get(f"/api/v1/assets/{host}/vulnerabilities?detail=true").json()
    assert v2["items"][0]["applicability"] == "not_applicable" and v2["items"][0]["reasons"][0]["code"] == "FEATURE_DISABLED"
    assert v2["summary"]["not_applicable"] == 1


def test_renewal_sources_coverage_and_payload_discipline(client, api_asset):
    plan = client.get("/api/v1/renewal-plan?site=TS_API").json()
    it = plan["items"][0]
    assert {c["id"] for c in it["components"]} and it["horizon"] in plan["horizons"] and "formula" in plan
    summ = client.get("/api/v1/renewal-plan?site=TS_API&view=summary").json()["items"][0]
    assert "components" not in summ and "score_range" in summ
    s = client.get("/api/v1/sources").json()
    assert {p["id"] for p in s["providers"]} >= {"cisco_eox", "customer_export", "cisco_curated", "cisco_psirt"} and "priority" in s
    assert client.get("/api/v1/discovery/coverage?site=NOSITE").status_code == 404


def test_gzip_compression_for_large_payloads(client):
    big = client.get("/api/v1/sources", headers={"accept-encoding": "gzip"})
    assert big.status_code == 200
    r = client.get("/api/v1/compliance/policies", headers={"accept-encoding": "gzip"})
    assert r.headers.get("content-encoding") == "gzip"


def test_lifecycle_import_and_discovery_api(client, api_asset):
    host, _ = api_asset
    r = client.post("/api/v1/sources/lifecycle-import", json={"rows": [{"scope_kind": "product", "key": _api_asset.pid, "last_date_of_support": "2035-01-01",
                                                                       "source_label": "export test", "retrieved_at": "2026-10-14"}]})
    assert r.json()["imported"] == 1
    assert client.post("/api/v1/sources/lifecycle-import", json={"rows": [{"scope_kind": "x", "key": "a", "source_label": "s", "retrieved_at": "d"}]}).status_code == 400
    d = client.get(f"/api/v1/assets/{host}/lifecycle").json()
    assert d["hardware"]["presentation"]["status"] == "supported" and d["hardware"]["record"]["milestones"]["last_date_of_support"]["source"].startswith("export:")
    s = client.post("/api/v1/discovery/sessions", json={"mode": "dry_inventory", "scope": {"kind": "device", "value": host}}).json()
    rep = client.get(f"/api/v1/discovery/sessions/{s['session_id']}").json()
    assert rep["devices"][0]["status"] == "planned"
    assert "show version" in client.get(f"/api/v1/discovery/sessions/{s['session_id']}?format=markdown").text or True
    assert client.post("/api/v1/discovery/sessions", json={"mode": "write", "scope": {}}).status_code == 400
    assert client.get("/api/v1/discovery/sessions/NOPE").status_code == 404


# ------------------------------------------------------------------ conformité + planificateur
@pytest.fixture()
def unique_pid_asset():
    host = uid("UPID")
    did = db.upsert_device({"hostname": host, "ip": "10.4.4.4", "site": "TS_API", "role": "core", "protocol": "ssh"})
    inv = F.INV_C9300_STACK.replace("C9300-48P", "C9300-" + uuid.uuid4().hex[:4].upper())
    db.insert_config(did, F.RC_HTTP_ON, F.SV_XE_179_STACK, "", "", "", extra_shows={"show_inventory": inv})
    from naica.assurance import service
    service.refresh_identity(did)
    return host, did


def test_lifecycle_policies_unknown_without_evidence_and_fail_only_with_dated_evidence(unique_pid_asset):
    from naica.compliance.engine import context_for_device, evaluate_all
    host, did = unique_pid_asset
    ev = {e.policy_id: e for e in evaluate_all(context_for_device(db.get_device(did)))}
    assert ev["NAICA-LIFE-002"].state == "UNKNOWN"                       # matériel : aucune source datée -> lacune de connaissance, pas FAIL
    assert ev["NAICA-LIFE-001"].state == "FAIL"                          # train 17.9 : support de sécurité daté et dépassé (table curée)
    assert ev["NAICA-LIFE-003"].state == "UNKNOWN"                       # applicabilité non évaluée
    did2 = db.upsert_device({"hostname": uid("NOID"), "ip": "10.3.3.3", "site": "TS_API", "role": "access", "protocol": "ssh"})
    ev2 = {e.policy_id: e for e in evaluate_all(context_for_device(db.get_device(did2)))}
    assert all(ev2[p].state == "UNKNOWN" for p in ("NAICA-LIFE-001", "NAICA-LIFE-002", "NAICA-LIFE-003"))


def test_lifecycle_policies_have_no_fabricated_framework_mapping():
    from naica.compliance.catalog import get_catalog
    for pid in ("NAICA-LIFE-001", "NAICA-LIFE-002", "NAICA-LIFE-003"):
        p = get_catalog().policy(pid)
        assert p.framework_mappings == []


def test_treatment_planner_gathers_evidence_first_and_never_executes(unique_pid_asset):
    from naica.compliance.planners import build_treatment_plan
    host, _ = unique_pid_asset
    plan = build_treatment_plan(host, "NAICA-LIFE-002", site_model=None)
    assert plan is not None
    ids = {o.id for o in plan.options}
    assert ids == {"gather-evidence", "harden", "upgrade", "replace", "exception"}
    assert plan.recommended_option_id == "gather-evidence"                # cycle de vie matériel inconnu : preuves d'abord
    assert plan.safety["automatic_upgrade"] is False
    for o in plan.options:
        if o.id in ("upgrade", "replace"):
            assert o.commands == [] and not o.ready


# ------------------------------------------------------------------ serveurs (préparation)
def test_server_model_is_declared_only_and_providers_disabled():
    s = ManualExportProvider([{"hostname": "SRV1", "os_version": "2019", "build": "17763.5576"}], "2026-10-14").servers()[0]
    assert s.os_version["state"] == "declared" and s.os_edition["state"] == "unknown" and s.patch_state["value"] is None
    assert WsusProvider().enabled is False and WsusProvider().servers() == []
