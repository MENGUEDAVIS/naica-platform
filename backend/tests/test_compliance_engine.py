"""Moteur de conformité v3 : états, preuves, catalogue, mappings, pas de doublon, pas de LLM."""
import copy
from datetime import datetime

import pytest

from naica.compliance import model as M
from naica.compliance.catalog import get_catalog, CatalogError, MAX_FREE_TEXT
from naica.compliance.engine import EvalContext, evaluate_policy, evaluate_all
from naica.compliance.evaluators import EVALUATORS, allowed_vlans

NOW = datetime(2026, 10, 14, 12, 0, 0)
FRESH = "2026-10-14 10:00:00"
CAT = get_catalog()


def ctx(cfg, role="access", ip="10.0.0.2", ios="15.2(7)E4", at=FRESH, **kw):
    return EvalContext(device={"id": 1, "hostname": "T", "role": role, "ip": ip, "ios_version": ios},
                       running_config=cfg, collected_at=at, now=NOW, **kw)


def ev(pid, c):
    return evaluate_policy(CAT.policy(pid), c)


VTY_SSH = "line vty 0 4\n login local\n transport input ssh\n!\n"
VTY_BOTH = "line vty 0 4\n login local\n transport input ssh telnet\n!\n"


# ---------------- états ----------------

def test_pass_with_cited_evidence():
    e = ev("NAICA-MGMT-001", ctx(VTY_SSH))
    assert e.state == M.PASS and e.evidence and e.evidence[0].excerpt and e.evaluator_version == "2.0"
    assert e.evidence[0].collected_at == FRESH and "transport input ssh" in e.evidence[0].excerpt[0]


def test_fail_telnet_even_when_ssh_is_also_listed():
    e = ev("NAICA-MGMT-001", ctx(VTY_BOTH))          # le moteur historique répondait PASS
    assert e.state == M.FAIL and "ssh telnet" in e.evidence[0].excerpt[0]


def test_unknown_when_default_transport_depends_on_release():
    e = ev("NAICA-MGMT-001", ctx("line vty 0 4\n login local\n!\n"))
    assert e.state == M.UNKNOWN and "par défaut" in e.reason


def test_unknown_when_vty_block_missing_not_fail():
    assert ev("NAICA-MGMT-001", ctx("hostname X\n")).state == M.UNKNOWN


def test_missing_required_evidence_is_never_pass():
    for cfg in (None, "", "   "):
        for p in CAT.active_policies():
            e = evaluate_policy(p, ctx(cfg))
            assert e.state in (M.UNKNOWN, M.NOT_APPLICABLE), (p.id, e.state)
    e = ev("NAICA-MGMT-001", ctx(None))
    assert e.state == M.UNKNOWN and "running_config" in e.reason


def test_not_applicable_by_vendor_role_and_capability():
    assert ev("NAICA-MGMT-001", ctx(VTY_SSH, role="firewall")).state == M.NOT_APPLICABLE
    assert ev("NAICA-L2-001", ctx("hostname R\n", role="router")).state == M.NOT_APPLICABLE
    assert ev("NAICA-MGMT-001", ctx(VTY_SSH, role="server")).state == M.NOT_APPLICABLE


def test_unknown_when_role_needed_for_applicability_is_missing():
    e = ev("NAICA-L2-001", ctx("hostname X\n", role=None))
    assert e.state == M.UNKNOWN and "Rôle" in e.reason


def test_evaluator_exception_is_error_not_fail(monkeypatch):
    def boom(c):
        raise RuntimeError("regex catastrophique")
    monkeypatch.setitem(EVALUATORS, "vty_transport_no_telnet", boom)
    e = ev("NAICA-MGMT-001", ctx(VTY_SSH))
    assert e.state == M.ERROR and "RuntimeError" in e.reason


def test_invalid_evaluator_state_is_error(monkeypatch):
    monkeypatch.setitem(EVALUATORS, "vty_transport_no_telnet", lambda c: type("O", (), {"state": "MAYBE", "reason": "", "evidence": [], "details": {}})())
    assert ev("NAICA-MGMT-001", ctx(VTY_SSH)).state == M.ERROR


def test_stale_evidence_does_not_carry_a_pass():
    e = ev("NAICA-MGMT-001", ctx(VTY_SSH, at="2026-09-01 10:00:00"))
    assert e.state == M.UNKNOWN and e.stale
    f = ev("NAICA-MGMT-001", ctx(VTY_BOTH, at="2026-09-01 10:00:00"))
    assert f.state == M.FAIL and f.stale                # un FAIL ancien reste un FAIL, signalé


# ---------------- corrections des faux positifs / négatifs constatés dans l'audit ----------------

def test_vlan1_parsing_fixes():
    def tr(allowed):
        return f"interface Gi0/1\n switchport mode trunk\n{allowed}!\n"
    assert ev("NAICA-L2-001", ctx(tr(" switchport trunk allowed vlan 21,30\n"))).state == M.PASS      # FP historique « 1, »
    assert ev("NAICA-L2-001", ctx(tr(" switchport trunk allowed vlan except 1\n"))).state == M.PASS   # FP historique
    assert ev("NAICA-L2-001", ctx(tr(""))).state == M.FAIL                                              # FN historique : défaut = tous
    assert ev("NAICA-L2-001", ctx(tr(" switchport trunk allowed vlan 1,9\n"))).state == M.FAIL
    assert ev("NAICA-L2-001", ctx(tr(" switchport trunk allowed vlan 1-100\n"))).state == M.FAIL
    assert ev("NAICA-L2-001", ctx(tr(" switchport trunk allowed vlan 9,30\n switchport trunk allowed vlan add 40\n"))).state == M.PASS
    assert allowed_vlans(["switchport trunk allowed vlan all", "switchport trunk allowed vlan remove 1"]).isdisjoint({1})


def test_vlan1_operational_show_trunk_overrides_a_clean_config():
    cfg = "interface Gi0/1\n switchport mode trunk\n switchport trunk allowed vlan 9,30\n!\n"
    st = "Port Mode Encapsulation Status Native vlan\nGi0/1 on 802.1q trunking 1\n\nPort Vlans allowed on trunk\nGi0/1 1,9,30\n\nPort Vlans allowed and active in management domain\nGi0/1 1,9,30\n"
    e = ev("NAICA-L2-001", ctx(cfg, show_trunk=st, show_trunk_at=FRESH))
    assert e.state == M.FAIL and any(i.kind == "show_trunk" for i in e.evidence)


def test_trunks_without_explicit_list_fail_explicit_policy():
    assert ev("NAICA-L2-002", ctx("interface Gi0/1\n switchport mode trunk\n!\n")).state == M.FAIL     # FN historique
    assert ev("NAICA-L2-002", ctx("interface Gi0/1\n switchport mode trunk\n switchport trunk allowed vlan 9\n!\n")).state == M.PASS


def test_management_vlan_uses_the_real_management_ip():
    shut = "interface Vlan1\n no ip address\n shutdown\n!\ninterface Vlan9\n ip address 10.0.0.2 255.255.255.0\n!\n"
    assert ev("NAICA-MGMT-005", ctx(shut)).state == M.PASS                                              # FP historique
    on1 = "interface Vlan1\n ip address 10.0.0.2 255.255.255.0\n!\n"
    e = ev("NAICA-MGMT-005", ctx(on1))
    assert e.state == M.FAIL and e.details["vlan"] == "1"
    assert ev("NAICA-MGMT-005", ctx("interface Vlan9\n ip address 10.9.9.9 255.255.255.0\n!\n")).state == M.UNKNOWN  # IP inconnue du config


def test_vty_acl_must_exist_and_not_be_permit_any():
    base = "ip access-list standard MGMT\n {}\n!\nline vty 0 4\n access-class MGMT in\n transport input ssh\n!\n"
    assert ev("NAICA-MGMT-002", ctx(base.format("permit 10.0.0.0 0.0.0.255"))).state == M.PASS
    assert ev("NAICA-MGMT-002", ctx(base.format("permit any"))).state == M.FAIL
    assert ev("NAICA-MGMT-002", ctx("line vty 0 4\n access-class GHOST in\n!\n")).state == M.UNKNOWN
    assert ev("NAICA-MGMT-002", ctx(VTY_SSH)).state == M.FAIL


def test_http_snmp_enable_stp():
    assert ev("NAICA-MGMT-004", ctx("ip http server\n")).state == M.FAIL
    assert ev("NAICA-MGMT-004", ctx("no ip http server\nip http secure-server\n")).state == M.PASS
    assert ev("NAICA-MGMT-003", ctx("snmp-server community PUBLIC RO\n")).state == M.FAIL
    assert ev("NAICA-MGMT-003", ctx("snmp-server community xK9!z RO 10\n")).state == M.PASS
    assert ev("NAICA-AUTH-001", ctx("enable password cisco\n")).state == M.FAIL
    assert ev("NAICA-AUTH-001", ctx("enable secret 9 $9$x\n")).state == M.PASS
    assert ev("NAICA-AUTH-001", ctx("aaa authentication enable default group tacacs+\n")).state == M.UNKNOWN
    assert ev("NAICA-L2-003", ctx("spanning-tree mode pvst\n")).state == M.FAIL
    assert ev("NAICA-L2-003", ctx("spanning-tree mode rapid-pvst\n")).state == M.PASS
    assert ev("NAICA-L2-003", ctx("hostname X\n")).state == M.UNKNOWN


# ---------------- catalogue / référentiels ----------------

def test_catalog_separates_authoritative_mappings_from_vendor_references():
    for p in CAT.policies.values():
        assert all(r.kind in M.REFERENCE_KINDS for r in p.references)
        for m in p.framework_mappings:
            assert m.framework in CAT.frameworks
            if m.control_id:
                assert m.control_id in CAT.frameworks[m.framework].controls
            else:
                assert m.topic and m.review_status != "verified"      # pas de numéro de section affirmé sans vérification
    assert all(r.kind != "framework_control" for p in CAT.policies.values() for r in p.references)


def test_questionable_legacy_mapping_is_downgraded():
    p = CAT.by_legacy_id("ISO-A.8.14")
    m = p.framework_mappings[0]
    assert p.id == "NAICA-L2-003" and m.review_status == "needs_review" and m.confidence == "low" and m.relationship == "related"
    assert CAT.by_legacy_id("CIS-1.5.2").id == "NAICA-MGMT-001" and CAT.by_legacy_id("CIS-BPDUGUARD") is None


def test_no_normative_text_is_stored():
    for p in CAT.policies.values():
        for txt in (p.title, p.description, p.security_objective, p.rationale):
            assert len(txt) <= MAX_FREE_TEXT
    for f in CAT.frameworks.values():
        for c in f.controls.values():
            assert len(c.interpretation) <= MAX_FREE_TEXT and not c.verified           # rien n'est présenté comme recoupé avec la norme
        assert f.url.startswith("https://")


def test_framework_views_list_each_policy_once_and_find_internal_only():
    for fid in CAT.frameworks:
        ids = [p.id for p in CAT.policies_for_framework(fid)]
        assert len(ids) == len(set(ids))
    iso = {p.id for p in CAT.policies_for_framework("ISO-27001-2022")}
    cis = {p.id for p in CAT.policies_for_framework("CIS-IOS")}
    anssi = {p.id for p in CAT.policies_for_framework("ANSSI")}
    assert "NAICA-MGMT-001" in iso & cis & anssi and "NAICA-MGMT-004" in iso and "NAICA-MGMT-004" not in anssi
    assert isinstance(CAT.internal_only(), list)


def test_one_evaluation_per_policy_regardless_of_mapping_count():
    evs = evaluate_all(ctx(VTY_BOTH))
    ids = [e.policy_id for e in evs]
    assert len(ids) == len(set(ids)) == len(CAT.active_policies())


def test_catalog_rejects_unknown_evaluator(monkeypatch, tmp_path):
    import naica.compliance.catalog as cat
    import yaml, shutil
    shutil.copytree(cat.CATALOG_DIR, tmp_path / "c")
    p = tmp_path / "c" / "policies.yaml"
    d = yaml.safe_load(p.read_text()); d["policies"][0]["evaluator"] = "exec_arbitrary"; p.write_text(yaml.dump(d))
    monkeypatch.setattr(cat, "CATALOG_DIR", tmp_path / "c")
    with pytest.raises(CatalogError):
        cat._load()


def test_evaluators_and_engine_never_touch_the_llm():
    import ast, inspect, naica.compliance.engine as eng, naica.compliance.evaluators as evs
    for mod in (eng, evs):
        for node in ast.walk(ast.parse(inspect.getsource(mod))):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] + [a.name for a in node.names] if isinstance(node, ast.ImportFrom) else [])
            assert not any("llm" in n.lower() or "ollama" in n.lower() for n in names), (mod.__name__, names)
