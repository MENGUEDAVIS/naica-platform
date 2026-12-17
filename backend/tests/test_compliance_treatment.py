"""Planificateurs de traitement : VLAN 1 (architecture-aware) et Telnet→SSH. Aucune commande n'est jamais « par défaut »."""
import json
from datetime import datetime

import pytest

from naica.compliance import model as M
from naica.compliance.engine import EvalContext, evaluate_all
from naica.compliance.planners import common, telnet, vlan1
from naica.compliance.treatment import SiteView, AUTOMATION_LEVELS
from naica.netmodel.site import assemble_site
from tests import netscenario as N

NOW = datetime(2026, 10, 13, 11, 0, 0)          # = N.inputs()["now"]
OBS = "2026-10-13 10:00:00"


def plan_input(dev, cfg, extra=None, site=None, attest=None, collector_ip=None, show_trunk=None):
    ctx = EvalContext(device=dev, running_config=cfg, extra=extra or {}, collected_at=OBS, now=NOW,
                      show_trunk=show_trunk, show_trunk_at=OBS)
    evs = {e.policy_id: e for e in evaluate_all(ctx)}
    return common.PlanInput(device=dev, ctx=ctx, evaluations=evs, site=SiteView(site), attestations=attest or {},
                            attested_by="op", collector_ip=collector_ip, now=NOW)


def opt(plan, oid):
    return next(o for o in plan.options if o.id == oid)


# =============== Telnet -> SSH ===============

TELNET_CFG = "hostname SW\nusername admin privilege 15 secret 9 $9$x\nip domain-name cfao.local\nip ssh version 2\nline vty 0 4\n login local\n transport input telnet\n!\n"
D_TELNET = {"id": None, "hostname": "SW-POE", "role": "poe", "ip": "10.68.0.241", "ios_version": "15.2(7)E4", "protocol": "telnet"}


def test_telnet_not_safe_when_naica_never_authenticated_through_ssh():
    p = telnet.build_plan(plan_input(D_TELNET, TELNET_CFG))
    assert p.assessment["state"] == M.FAIL
    assert p.safety["immediate_ssh_only"] == "NOT_SAFE"
    assert any("n'a jamais prouvé d'accès SSH" in r for r in p.safety["reasons"])
    assert p.recommended_option_id == "validate-ssh"
    assert any("PAS SÛRE" in x for x in p.recommendation) and any("valider/créer l'accès SSH" in x for x in p.recommendation)
    c = opt(p, "ssh-only")
    assert not c.ready and c.automation_level == "approval_required" and any("ssh-validated" in b for b in c.blockers)
    assert opt(p, "validate-ssh").recommended and opt(p, "validate-ssh").automation_level == "assisted"


def test_ssh_only_recommended_only_when_every_prerequisite_is_a_fact():
    dev = {**D_TELNET, "protocol": "ssh"}
    extra = {"show_ip_ssh": "SSH Enabled - version 2.0\n"}
    p = telnet.build_plan(plan_input(dev, TELNET_CFG, extra, attest={"console_fallback": "console série Bonaberi"}))
    c = opt(p, "ssh-only")
    assert c.ready and p.recommended_option_id == "ssh-only" and p.safety["immediate_ssh_only"] == "SAFE"
    assert c.automation_level == "approval_required" and c.guardrails["submittable"] and c.guardrails["violations"] == []
    assert "transport input ssh" in " ".join(c.commands[0].commands)
    assert any("SANS write memory" in v or "SANS" in v for v in c.validation_steps) and "console" in c.rollback_strategy


def test_ssh_only_blocked_without_console_attestation():
    dev = {**D_TELNET, "protocol": "ssh"}
    p = telnet.build_plan(plan_input(dev, TELNET_CFG, {"show_ip_ssh": "SSH Enabled - version 2.0"}))
    assert not opt(p, "ssh-only").ready and p.safety["immediate_ssh_only"] == "UNKNOWN"
    assert any("console-fallback" in b for b in opt(p, "ssh-only").blockers)


def test_pivot_through_jump_host_makes_ssh_only_unsafe():
    dev = {**D_TELNET, "protocol": "ssh", "requires_jump": 1, "jump_host_hostname": "CORE-JUMP"}
    p = telnet.build_plan(plan_input(dev, TELNET_CFG, {"show_ip_ssh": "SSH Enabled"}))
    assert p.safety["immediate_ssh_only"] == "NOT_SAFE" and any("pivot" in r for r in p.safety["reasons"])
    assert p.recommended_option_id == "fix-access-path" and p.options[0].id == "fix-access-path"


def test_missing_account_is_unsafe_and_plan_prepares_one_with_placeholders():
    cfg = "hostname SW\nline vty 0 4\n login\n transport input telnet\n!\n"
    p = telnet.build_plan(plan_input({**D_TELNET, "protocol": "ssh"}, cfg))
    assert p.safety["immediate_ssh_only"] == "NOT_SAFE"
    a = opt(p, "validate-ssh")
    cmds = " ".join(a.commands[0].commands)
    assert "username <COMPTE>" in cmds and "ip domain-name <DOMAINE>" in cmds and "transport input ssh telnet" in cmds   # Telnet conservé
    assert not a.guardrails["submittable"] and "<SECRET>" in a.guardrails["open_parameters"]                            # paramètres ouverts


def test_management_acl_must_cover_the_naica_source():
    cfg = TELNET_CFG.replace(" login local\n", " login local\n access-class MGMT in\n") + "ip access-list standard MGMT\n permit 10.9.0.0 0.0.0.255\n"
    p_no_ip = telnet.build_plan(plan_input({**D_TELNET, "protocol": "ssh"}, cfg))
    assert next(x for x in opt(p_no_ip, "ssh-only").prerequisites if x.id == "mgmt-acl").status == "unknown"
    p_bad = telnet.build_plan(plan_input({**D_TELNET, "protocol": "ssh"}, cfg, collector_ip="10.68.0.10"))
    assert next(x for x in opt(p_bad, "ssh-only").prerequisites if x.id == "mgmt-acl").status == "unmet"
    p_ok = telnet.build_plan(plan_input({**D_TELNET, "protocol": "ssh"}, cfg, collector_ip="10.9.0.7"))
    assert next(x for x in opt(p_ok, "ssh-only").prerequisites if x.id == "mgmt-acl").status == "met"


def test_no_recommendation_when_telnet_policy_is_not_failing():
    p = telnet.build_plan(plan_input(D_TELNET, "line vty 0 4\n transport input ssh\n!\n"))
    assert p.recommended_option_id is None and p.assessment["state"] == M.PASS


def test_every_option_has_a_valid_automation_level_and_no_autonomous_mode():
    p = telnet.build_plan(plan_input(D_TELNET, TELNET_CFG))
    assert {o.automation_level for o in p.options} <= set(AUTOMATION_LEVELS) and "autonomous" not in AUTOMATION_LEVELS
    assert opt(p, "exception").automation_level == "advisory" and not opt(p, "exception").ready


# =============== VLAN 1 / VLAN de gestion ===============

def site_model(mgmt_on_vlan1_peers=()):
    """Site Network Truth avec un sous-réseau de gestion VLAN 1 (10.68.1.0/24) porté par les cœurs."""
    inp = N.inputs()
    extra_svi = " interface Vlan1\n  ip address 10.68.1.2 255.255.255.0\n"
    inp["load_running"] = lambda ids: {i: {"config_id": 7000 + i, "running_config": rc, "observed_at": N.NOW}
                                       for i, rc in ((2, N.RC_CORE1 + "interface Vlan1\n ip address 10.68.1.2 255.255.255.0\n"),
                                                     (3, N.RC_CORE2 + "interface Vlan1\n ip address 10.68.1.3 255.255.255.0\n"),
                                                     (4, N.RC_DS01)) if i in ids}
    for d in inp["devices"] + inp["all_devices"]:
        if d["hostname"] in mgmt_on_vlan1_peers:
            d["ip"] = mgmt_on_vlan1_peers[d["hostname"]]
    return assemble_site(inp)


AC01_V1 = "hostname NT-AC01\ninterface Vlan1\n ip address 10.68.1.11 255.255.255.0\n!\ninterface Gi0/24\n switchport mode trunk\n switchport trunk allowed vlan 1,9,30\n!\nline vty 0 4\n transport input ssh\n!\n"
D_AC01 = {"id": None, "hostname": "NT-AC01", "role": "access", "ip": "10.68.1.11", "ios_version": "15.2(7)E4", "protocol": "ssh", "site": N.SITE}


def test_vlan1_migration_not_recommended_while_prerequisites_are_unknown():
    p = vlan1.build_plan(plan_input(D_AC01, AC01_V1, site=site_model({"NT-AC01": "10.68.1.11"})))
    assert p.assessment["mgmt_vlan1"] == M.FAIL
    a = opt(p, "migrate-mgmt-vlan")
    assert not a.ready and p.recommended_option_id != "migrate-mgmt-vlan"
    assert any("target-vlan" in b for b in a.blockers) and any("naica-reachability" in b for b in a.blockers)
    assert any("MAINTENANT" in x for x in p.recommendation)
    assert p.recommended_option_id == "interim-hardening"                      # durcissement d'abord


def test_vlan_999_is_never_proposed_by_default():
    p = vlan1.build_plan(plan_input(D_AC01, AC01_V1, site=site_model({"NT-AC01": "10.68.1.11"})))
    blob = json.dumps(p.to_dict(), ensure_ascii=False)
    assert "999" not in blob
    a = opt(p, "migrate-mgmt-vlan")
    assert "<VLAN-CIBLE>" in a.guardrails["open_parameters"] or any(c.startswith("interface Vlan9") for c in a.commands[0].commands)
    assert not a.guardrails["submittable"]


def test_existing_management_vlan_is_suggested_from_evidence_but_needs_operator_confirmation():
    p = vlan1.build_plan(plan_input(D_AC01, AC01_V1, site=site_model({"NT-AC01": "10.68.1.11"})))
    t = next(x for x in opt(p, "migrate-mgmt-vlan").prerequisites if x.id == "target-vlan")
    assert t.status == "unknown" and "VLAN 9" in t.evidence[0] and "aucun choix automatique" in t.evidence[0]
    assert p.safety["existing_management_vlan_candidates"] == ["9"]


def test_dependents_sharing_the_vlan1_management_subnet_are_listed_and_block():
    sm = site_model({"NT-AC01": "10.68.1.11", "NT-AC02": "10.68.1.12", "NT-DS01": "10.68.1.4"})
    p = vlan1.build_plan(plan_input(D_AC01, AC01_V1, site=sm))
    assert set(p.safety["dependents"]) == {"NT-AC02", "NT-DS01"}
    a = opt(p, "migrate-mgmt-vlan")
    assert set(a.affected_assets) >= {"NT-AC01", "NT-AC02", "NT-DS01"} and any("dependents" in b for b in a.blockers)
    assert any("même sous-réseau" in d for d in a.dependencies)
    assert any("migrer" in x.how_to_establish.lower() for x in a.prerequisites if x.id == "dependents")


def test_migration_ready_only_with_facts_plus_explicit_attestations():
    sm = site_model({"NT-AC01": "10.68.1.11"})
    st = "Port Mode Encapsulation Status Native vlan\nGi0/24 on 802.1q trunking 1\n\nPort Vlans allowed on trunk\nGi0/24 1,9,30\n"
    att = {"target_vlan": "9", "new_ip": "10.68.9.55", "naica_reachability": "route via FW01 vérifiée",
           "console_fallback": "console série", "dependents_plan": "n/a"}
    p = vlan1.build_plan(plan_input(D_AC01, AC01_V1, site=sm, attest=att, show_trunk=st))
    a = opt(p, "migrate-mgmt-vlan")
    # la liste de VLAN du trunk n'est pas dans le modèle de ce site : « target-on-path » reste inconnu => pas prêt malgré les attestations
    assert not a.ready and [b.split(":")[0] for b in a.blockers] == ["target-on-path"]
    assert p.recommended_option_id != "migrate-mgmt-vlan"
    assert "10.68.9.55" in " ".join(a.commands[0].commands) and "255.255.255.0" in " ".join(a.commands[0].commands)
    assert a.commands[0].commands[-1] == "ip default-gateway 10.68.9.1"          # passerelle issue de Network Truth (VIP HSRP)
    assert a.commands[1].phase == "cleanup"                                        # la libération du VLAN 1 est une phase distincte
    assert a.automation_level == "approval_required"


def test_ready_migration_is_recommended_when_everything_is_established():
    sm = site_model({"NT-AC01": "10.68.1.11"})
    # preuve de transport du VLAN 9 sur le trunk du chemin : on l'ajoute au lien observé
    for l in sm["links"]:
        if "NT-AC01" in (l["from"], l["to"]):
            l["trunk"] = {"mode": "on", "status": "trunking", "native_vlan": "1", "vlans": "1,9,30", "allowed": "1,9,30", "via": "Gi0/24"}
    att = {"target_vlan": "9", "new_ip": "10.68.9.55", "naica_reachability": "ok", "console_fallback": "série", "dependents_plan": "ok"}
    p = vlan1.build_plan(plan_input(D_AC01, AC01_V1, site=sm, attest=att))
    a = opt(p, "migrate-mgmt-vlan")
    assert a.ready, a.blockers
    assert p.recommended_option_id == "migrate-mgmt-vlan" and a.guardrails["submittable"]
    assert "Tous les prérequis" in " ".join(a.why)


def test_attested_target_vlan_unknown_to_the_site_is_unmet():
    p = vlan1.build_plan(plan_input(D_AC01, AC01_V1, site=site_model({"NT-AC01": "10.68.1.11"}), attest={"target_vlan": "777"}))
    t = next(x for x in opt(p, "migrate-mgmt-vlan").prerequisites if x.id == "target-vlan")
    assert t.status == "unmet" and "777" in t.evidence[0]


def test_no_management_vlan_candidate_recommends_hardening_not_migration():
    inp = N.inputs()
    for c in inp["configs"]:
        ex = json.loads(c["extra_shows"]); c["extra_shows"] = json.dumps(ex)
    sm = site_model({"NT-AC01": "10.68.1.11"})
    for v in sm["vlans"]:
        v["name"] = "USERS"                                                    # plus aucun nom évoquant la gestion
    p = vlan1.build_plan(plan_input(D_AC01, AC01_V1, site=sm))
    t = next(x for x in opt(p, "migrate-mgmt-vlan").prerequisites if x.id == "target-vlan")
    assert t.status == "unmet" and "aucun VLAN" in t.evidence[0]
    assert p.recommended_option_id in ("interim-hardening", "exception")


def test_exception_is_recommended_only_when_nothing_safe_can_be_applied():
    cfg = AC01_V1.replace(" transport input ssh\n", " access-class MGMT in\n transport input ssh\n").replace("allowed vlan 1,9,30", "allowed vlan 9,30")
    sm = site_model({"NT-AC01": "10.68.1.11"})
    p = vlan1.build_plan(plan_input(D_AC01, cfg, site=sm))
    assert not opt(p, "interim-hardening").commands                              # ACL déjà en place, aucun trunk à élaguer
    assert p.recommended_option_id == "exception" and any("dernier recours" in x for x in p.recommendation)
    assert opt(p, "exception").automation_level == "advisory"


def test_trunks_toward_dependencies_are_never_pruned_by_interim_hardening():
    sm = site_model({"NT-AC01": "10.68.1.11", "NT-DS01": "10.68.1.4"})
    for l in sm["links"]:
        if "NT-AC01" in (l["from"], l["to"]):
            l["trunk"] = {"mode": "on", "status": "trunking", "native_vlan": "1", "vlans": "1,9", "allowed": "1,9", "via": "Gi0/24"}
    p = vlan1.build_plan(plan_input(D_AC01, AC01_V1, site=sm))
    b = opt(p, "interim-hardening")
    assert not any("allowed vlan remove 1" in c for blk in b.commands for c in blk.commands)    # DS01 dépend du VLAN 1
    assert any("NT-DS01" in d for d in b.dependencies)


def test_prune_option_when_management_is_already_off_vlan1():
    cfg = "hostname NT-AC01\ninterface Vlan9\n ip address 10.68.9.11 255.255.255.0\n!\ninterface Gi0/24\n switchport mode trunk\n!\nline vty 0 4\n transport input ssh\n!\n"
    dev = {**D_AC01, "ip": "10.68.9.11"}
    p = vlan1.build_plan(plan_input(dev, cfg, site=assemble_site(N.inputs())))
    assert p.assessment["mgmt_vlan1"] == M.PASS and p.assessment["vlan1_on_trunks"] == M.FAIL
    pr = opt(p, "prune-vlan1-trunks")
    assert pr.automation_level == "approval_required" and any("remove 1" in c for c in pr.commands[0].commands)
    assert not pr.ready                                                         # console non attestée : jamais d'automatisme implicite


def test_unknown_evaluation_yields_no_treatment():
    p = vlan1.build_plan(plan_input({**D_AC01, "ip": "10.99.99.99"}, "hostname X\ninterface Vlan9\n ip address 10.9.9.9 255.255.255.0\n", site=site_model()))
    assert p.recommended_option_id is None and "UNKNOWN" in " ".join(p.recommendation)
