"""Reconstruction de site de bout en bout (parseurs -> modèle -> assembleur), sur sorties synthétiques réalistes.

Les parseurs sont testés seuls dans test_parsers_network_truth.py ; ici on teste le RAISONNEMENT : ce que le
modèle accepte de dire, et surtout ce qu'il refuse d'affirmer sans preuve."""
import copy
import json

import pytest

from naica.netmodel.evidence import OBSERVED_SOURCES, STATES
from naica.netmodel.site import assemble_site
from tests import netscenario as N


@pytest.fixture(scope="module")
def site():
    return assemble_site(N.inputs())


def vlan(site, vid):
    return next(v for v in site["vlans"] if v["id"] == vid)


# ---------------- L2 : port-channels, trunks, double uplink ----------------

def test_port_channel_parallel_links_and_trunk_via_po(site):
    po = [l for l in site["links"] if l.get("bundle")]
    assert len(po) == 2 and {l["from_port"] for l in po} == {"Gi1/0/1", "Gi1/0/2"}        # deux liens physiques
    assert all(l["bundle"]["protocol"] == "lacp" and l["bundle"]["evidence"]["state"] == "confirmed" for l in po)
    assert all(l["trunk"]["via"] == "Po1" and l["trunk"]["allowed"] == "1-4094" for l in po)
    pcs = {p["device"]: p for p in site["port_channels"]}
    assert pcs["NT-CORE1"]["remote_devices"] == ["NT-CORE2"] and pcs["NT-CORE1"]["remote_channel"] == "Po1"
    assert pcs["NT-CORE1"]["protocol"] == "lacp" and len(pcs["NT-CORE1"]["link_ids"]) == 2


def test_dual_uplink_without_etherchannel_stays_two_independent_links(site):
    ds = [l for l in site["links"] if "NT-DS01" in (l["from"], l["to"]) and {l["from"], l["to"]} & {"NT-CORE1", "NT-CORE2"}]
    assert len(ds) == 2 and all(not l.get("bundle") for l in ds)
    assert {l["from"] for l in ds} == {"NT-CORE1", "NT-CORE2"}


# ---------------- HSRP / VRRP ----------------

def test_hsrp_gateway_operational_state_comes_from_show_standby(site):
    g = vlan(site, "30")["gateways"][0]
    assert g["type"] == "hsrp" and g["ip"] == "10.68.30.253" and g["owners"] == ["NT-CORE1", "NT-CORE2"]
    op = g["operational"]
    assert op["state"] == "observed" and op["active"]["device"] == "NT-CORE1" and op["standby"]["device"] == "NT-CORE2"
    assert op["evidence"]["state"] == "confirmed" and op["evidence"]["source"] == "show_standby"
    assert g["evidence"]["detail"].startswith("adresse virtuelle configurée")           # config ≠ état


def test_without_operational_output_the_active_member_is_unknown_not_guessed():
    out = assemble_site(N.inputs(configs=N.configs(with_standby=False)))
    g = vlan(out, "30")["gateways"][0]
    assert g["operational"]["state"] == "unknown" and g["operational"]["active"] is None
    assert g["operational"]["evidence"]["state"] == "unknown"
    # CORE1 a la priorité 120 + preempt en configuration : cela ne le rend pas « actif »
    assert all(grp["state"] == "configured_only" and grp["active"] is None for grp in out["fhrp"] if grp["group"] in ("9", "30"))
    assert any(k["kind"] == "state_unknown" for k in out["knowledge_gaps"])


def test_vrrp_v3_master_is_read_from_show_vrrp(site):
    g = vlan(site, "70")["gateways"][0]
    assert g["type"] == "vrrp" and g["ip"] == "10.68.70.1"
    assert g["operational"]["active"]["device"] == "NT-DS01" and g["operational"]["evidence"]["source"] == "show_vrrp"


# ---------------- VLAN <-> subnet <-> gateway ----------------

def test_conflicting_vlan_names_are_represented_not_arbitrated(site):
    v = vlan(site, "30")
    assert v["name_consistency"] == "conflict" and v["names"] == {"AFTER-SALES": 2, "APRES-VENTE": 1} or set(v["names"]) == {"AFTER-SALES", "APRES-VENTE"}
    assert vlan(site, "60")["name_consistency"] == "conflict"
    assert vlan(site, "9")["name_consistency"] == "consistent"


def test_unknown_subnet_is_unknown_with_observed_on(site):
    v = vlan(site, "40")
    assert v["subnets"] == [] and v["gateways"] == [] and v["gateway"] is None and v["status"] == "unresolved"
    assert v["subnet_evidence"]["state"] == "unknown"                                    # pas de /24 supposé
    assert set(v["observed_on"]) >= {"NT-AC01", "NT-AC02", "NT-AC03"}
    assert any(g["id"] == "vlan:no_subnet:40" and g["impact"] == "limits_analysis" for g in site["knowledge_gaps"])


def test_vlan_routed_on_fortigate_has_firewall_gateway_confirmed_by_shared_mac(site):
    v = vlan(site, "50")
    g = v["gateway"]
    assert g["type"] == "firewall" and g["owners"] == ["NT-FW01"] and g["ip"] == "10.68.50.1" and v["subnets"] == ["10.68.50.0/24"]
    assert g["evidence"]["state"] == "confirmed" and v["firewall"]["corroborated_by_mac"] is True
    assert v["firewall"]["relation"] == "gateway"


def test_vlan_to_fortigate_mapping_is_only_inferred_without_a_shared_mac():
    raw = N.fw_raw()
    raw["arp"] = [a for a in raw["arp"] if a["interface"] != "VLAN50"]                    # plus de MAC commune
    out = assemble_site(N.inputs(fw_snapshots=[N.fw_snapshot(raw=raw)]))
    g = vlan(out, "50")["gateway"]
    assert g["type"] == "firewall" and g["evidence"]["state"] == "inferred" and g["evidence"]["source"] == "vlan_id_match"
    assert g["evidence"]["confidence"] <= 0.6


def test_fortigate_vlan_with_no_switch_side_vlan_is_still_listed_as_inferred():
    raw = N.fw_raw()
    raw["interfaces_config"].append({"name": "VLAN99", "type": "vlan", "vlanid": 99, "interface": "port3", "ip": "10.68.99.1 255.255.255.0", "status": "up"})
    out = assemble_site(N.inputs(fw_snapshots=[N.fw_snapshot(raw=raw)]))
    v = vlan(out, "99")
    assert v["defined_on"] == [] and v["evidence"]["state"] == "inferred" and v["gateway"]["evidence"]["state"] == "inferred"


def test_svi_without_virtual_ip_is_an_inferred_gateway():
    rc = N.RC_CORE1.replace(" standby 30 ip 10.68.30.253\n", "").replace(" standby 30 priority 120\n", "").replace(" standby 30 preempt\n", "")
    running = {2: {"config_id": 9101, "running_config": rc, "observed_at": N.NOW}}
    out = assemble_site(N.inputs(load_running=lambda ids: {i: running[i] for i in ids if i in running}))
    g = vlan(out, "30")["gateway"]
    assert g["type"] == "svi" and g["evidence"]["state"] == "inferred" and g["operational"] is None


def test_same_vlan_two_different_subnets_is_a_conflict_not_a_choice():
    rc2 = N.RC_CORE2.replace("10.68.30.252 255.255.255.0", "10.68.31.252 255.255.255.0")
    running = {2: {"config_id": 9201, "running_config": N.RC_CORE1, "observed_at": N.NOW},
               3: {"config_id": 9202, "running_config": rc2, "observed_at": N.NOW}}
    out = assemble_site(N.inputs(load_running=lambda ids: {i: running[i] for i in ids if i in running}))
    v = vlan(out, "30")
    assert v["subnet_conflict"] is True and set(v["subnets"]) == {"10.68.30.0/24", "10.68.31.0/24"} and v["status"] == "partial"


def test_vlan_gateway_on_both_cisco_and_fortigate_is_flagged():
    raw = N.fw_raw()
    raw["interfaces_config"].append({"name": "VLAN30", "type": "vlan", "vlanid": 30, "interface": "port3", "ip": "10.68.30.250 255.255.255.0", "status": "up"})
    out = assemble_site(N.inputs(fw_snapshots=[N.fw_snapshot(raw=raw)]))
    assert any(g.get("also_on_cisco") for g in vlan(out, "30")["gateways"] if g["type"] == "firewall")
    assert any(k["kind"] == "dual_gateway" for k in out["knowledge_gaps"])


def test_vlan_detail_lists_ports_and_trunks_without_bloating_the_main_payload(site):
    assert "access_ports" in site["vlans"][0] and isinstance(site["vlans"][0]["access_ports"], dict)
    assert all(isinstance(n, int) for n in vlan(site, "40")["access_ports"].values())       # compte, pas la liste
    assert vlan(site, "40")["access_port_total"] == 4


# ---------------- Pare-feu <-> site ----------------

def test_firewall_is_linked_only_with_inferred_l2_and_arp_confirmed_l3(site):
    fl = [l for l in site["links"] if "NT-FW01" in (l["from"], l["to"])]
    assert len(fl) == 1 and fl[0]["to"] == "NT-CORE1" and fl[0]["to_port"] == "Gi1/0/48" and fl[0]["from_port"] == "port3"
    assert fl[0]["evidence"]["state"] == "inferred" and fl[0]["evidence"]["source"] == "mac_arp"      # une MAC apprise n'est pas un câble
    adj = {a["b_device"]: a for a in site["l3_adjacencies"]}
    assert adj["NT-CORE1"]["evidence"]["state"] == "confirmed" and adj["NT-CORE1"]["evidence"]["confidence"] == 0.97
    assert adj["NT-CORE2"]["evidence"]["state"] == "inferred" and adj["NT-CORE2"]["evidence"]["source"] == "subnet_match"


def test_firewall_without_any_evidence_stays_isolated():
    snap = N.fw_snapshot()
    snap["data"]["interfaces"] = [i for i in snap["data"]["interfaces"] if i["name"] in ("port1", "port2")]
    snap["data"]["arp"] = []
    out = assemble_site(N.inputs(fw_snapshots=[snap]))
    n = next(x for x in out["nodes"] if x["id"] == "NT-FW01")
    assert n["linked"] is False and not [l for l in out["links"] if "NT-FW01" in (l["from"], l["to"])]
    assert out["l3_adjacencies"] == []
    assert any(k["id"] == "firewall:no_relation:NT-FW01" for k in out["knowledge_gaps"])


def test_roles_alone_never_link_a_firewall_with_the_core():
    out = assemble_site(N.inputs(fw_snapshots=[]))
    assert [l for l in out["links"] if "NT-FW01" in (l["from"], l["to"])] == []
    assert next(f for f in out["firewalls"] if f["device"] == "NT-FW01")["state"] == "no_snapshot"
    assert any(k["id"] == "firewall:no_snapshot:NT-FW01" for k in out["knowledge_gaps"])


def test_declared_link_is_declared_and_never_overrides_observed():
    dl = [{"a": "NT-FW01", "a_port": "port3", "b": "NT-CORE2", "b_port": "Gi1/0/47", "note": "câblage manuel"},
          {"a": "NT-CORE1", "b": "NT-CORE2"}]                                              # déjà confirmé par CDP -> ignoré
    out = assemble_site(N.inputs(declared_links=dl, fw_snapshots=[]))
    d = [l for l in out["links"] if l["evidence"]["state"] == "declared"]
    assert len(d) == 1 and d[0]["evidence"]["source"] == "manual" and d[0]["from"] == "NT-FW01"


# ---------------- Routage ----------------

def test_egress_follows_collected_default_routes_to_the_firewall(site):
    grp = next(g for g in site["routing"]["egress"] if g["from"] == "NT-CORE1")
    assert "10.68.30.0/24" in grp["subnets"]
    st = grp["steps"][0]
    assert st["next_hop"] == "10.68.9.254" and st["next_hop_owner"]["device"] == "NT-FW01"
    assert st["next_hop_owner"]["evidence"]["state"] == "confirmed"                         # égalité exacte d'adresse
    assert grp["exit"]["type"] == "firewall" and {e["interface"] for e in grp["exit"]["interfaces"]} == {"port1", "port2"}
    assert "non vérifiée" in grp["method"]


def test_default_route_to_unknown_next_hop_is_not_attributed():
    route = ROUTE = "Gateway of last resort is 192.0.2.1 to network 0.0.0.0\n\nS*   0.0.0.0/0 [1/0] via 192.0.2.1\n"
    cfgs = N.configs()
    for c in cfgs:
        ex = json.loads(c["extra_shows"]); ex["show_ip_route"] = ROUTE; c["extra_shows"] = json.dumps(ex)
    out = assemble_site(N.inputs(configs=cfgs))
    grp = next(g for g in out["routing"]["egress"] if g["from"] == "NT-CORE1")
    assert grp["exit"]["type"] == "external" and grp["exit"]["evidence"]["state"] == "unknown"


def test_static_default_in_config_is_declared_when_no_route_table():
    cfgs = N.configs()
    for c in cfgs:
        ex = json.loads(c["extra_shows"]); ex["show_ip_route"] = ""; c["extra_shows"] = json.dumps(ex)
    out = assemble_site(N.inputs(configs=cfgs))
    d = next(x for x in out["default_routes"] if x["device"] == "NT-CORE1")
    assert d["next_hop"] == "10.68.9.254" and d["evidence"]["state"] == "declared"
    assert any(g["kind"] == "no_route_table" for g in out["knowledge_gaps"])


# ---------------- WAN ----------------

def test_wan_declared_and_observed_are_separate_and_technology_is_never_invented(site):
    w = site["wan"]
    assert w["technology"] is None
    by = {l["local_interface"]: l for l in w["links"]}
    assert by["port1"]["declared"]["operator"] == "Orange" and by["port1"]["observed"]["status"] == "ok"
    assert by["port1"]["operator_evidence"]["state"] == "declared"
    assert by["port2"]["declared"] is None and by["port2"]["observed"]["status"] == "down"
    assert by["port2"]["operator"] == "MTN" and by["port2"]["operator_evidence"]["state"] == "inferred"   # heuristique, non déclarée
    assert all(l["technology"] is None and l["technology_evidence"]["state"] == "unknown" for l in w["links"])
    assert by["port1"]["gateway"] == "198.51.100.145" and by["port1"]["interface_info"]["alias"].startswith("WAN-ORANGE")
    assert by["port1"]["evidence"]["state"] == "confirmed"


def test_stale_wan_measure_is_not_confirmed():
    wf = N.inputs()["wan_facts"]
    for o in wf["observed"]:
        o["probed_at"] = "2026-10-10 10:00:00"
    out = assemble_site(N.inputs(wan_facts=wf))
    assert all(l["evidence"]["state"] == "inferred" for l in out["wan"]["links"] if l["observed"])


def test_declared_link_never_measured_is_listed():
    wf = {"declared": [{"operator": "Camtel", "target": "203.0.113.1", "source_ip": None, "updated_at": None}], "observed": []}
    out = assemble_site(N.inputs(wan_facts=wf, fw_snapshots=[]))
    l = out["wan"]["links"][0]
    assert l["operator"] == "Camtel" and l["observed"] is None and l["status"] is None and l["technology"] is None
    assert any(g["kind"] == "not_measured" for g in out["knowledge_gaps"])


# ---------------- Couverture ----------------

def test_coverage_is_explained_and_never_called_accuracy(site):
    c = site["coverage"]
    assert c["label"] == "Network Knowledge Coverage" and 0 <= c["score"] <= 100
    assert "exactitude" in c["caveat"] and "Σ(poids" in c["formula"]
    ids = {x["id"] for x in c["components"]}
    assert ids == {"config_freshness", "neighbor_discovery", "role_coverage", "interface_knowledge", "firewall_knowledge",
                   "vlan_subnet_mapping", "gateway_resolution", "fhrp_state"}
    for comp in c["components"]:
        assert comp["denominator"] >= comp["numerator"] and "detail" in comp
    assert "accuracy" not in json.dumps(site).lower().replace("exactitude", "")


def test_coverage_drops_when_evidence_disappears(site):
    poor = assemble_site(N.inputs(configs=N.configs(with_standby=False), fw_snapshots=[]))
    assert poor["coverage"]["score"] < site["coverage"]["score"]
    comps = {x["id"]: x for x in poor["coverage"]["components"]}
    assert comps["fhrp_state"]["numerator"] == 0 and comps["firewall_knowledge"]["numerator"] == 0


def test_non_applicable_component_is_excluded_not_counted_as_perfect():
    devs = [d for d in N.DEVICES if d["hostname"] != "NT-FW01"]
    out = assemble_site(N.inputs(devices=devs, all_devices=devs, fw_snapshots=[]))
    assert "firewall_knowledge" in out["coverage"]["not_applicable"]


def test_stale_configs_reduce_freshness():
    old = N.configs(ts="2026-10-01 10:00:00")
    out = assemble_site(N.inputs(configs=old))
    f = next(x for x in out["coverage"]["components"] if x["id"] == "config_freshness")
    assert f["numerator"] == 0 and any(g["kind"] == "stale_config" for g in out["knowledge_gaps"])


def test_unresolved_expected_infrastructure_caps_coverage_score():
    """Un site avec un pare-feu isolé et zéro commutateur (Ngaoundéré) ne peut atteindre 100 %."""
    fw_only = [d for d in N.DEVICES if d["hostname"] == "NT-FW01"]
    out = assemble_site(N.inputs(devices=fw_only, all_devices=fw_only, configs=[]))
    cov = out["coverage"]
    assert "config_freshness" in cov["unresolved_expected_infrastructure"]
    assert "neighbor_discovery" in cov["unresolved_expected_infrastructure"]
    assert cov["applicable_coverage"] == 100
    assert cov["known_scope_coverage"] < 100
    assert cov["score"] == cov["known_scope_coverage"]       # score borné par le périmètre connu, pas 100 %


def test_stale_observations_propagate_stale_metadata_to_links():
    """Un lien issu d'une observation ancienne (> 48 h) propage stale=True."""
    old_cfgs = N.configs(ts="2026-06-24 14:00:00")
    out = assemble_site(N.inputs(configs=old_cfgs))
    confirmed_links = [l for l in out["links"] if l["evidence"]["state"] == "confirmed"]
    assert len(confirmed_links) > 0
    assert all(l["evidence"].get("stale") is True for l in confirmed_links)
    assert all(l.get("stale") is True for l in confirmed_links)


# ---------------- Garde-fous : aucune certitude fabriquée ----------------

def _walk(obj, path=""):
    if isinstance(obj, dict):
        if set(obj) >= {"state", "source", "observed_at", "confidence", "detail"}:
            yield path, obj
        for k, v in obj.items():
            yield from _walk(v, f"{path}/{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{path}[{i}]")


def _clean(o):
    o = copy.copy(o)
    o.pop("_vlan_detail", None); o.pop("_ctx", None)
    return o


def test_every_evidence_in_the_payload_is_well_formed_and_confirmed_only_on_observation(site):
    seen = 0
    for path, ev in _walk(_clean(site)):
        seen += 1
        assert ev["state"] in STATES, path
        if ev["state"] == "confirmed":
            assert ev["source"] in OBSERVED_SOURCES, (path, ev)
    assert seen > 50


def test_no_empty_input_produces_a_confirmed_relation():
    """Aucune config, aucun instantané : le modèle ne contient aucun lien, aucune passerelle, aucune adjacence."""
    out = assemble_site(N.inputs(configs=[], fw_snapshots=[], wan_facts={"declared": [], "observed": []}, load_running=lambda ids: {}))
    assert out["links"] == [] and out["vlans"] == [] and out["subnets"] == [] and out["l3_adjacencies"] == []
    assert out["port_channels"] == [] and out["fhrp"] == []
    for path, ev in _walk(_clean(out)):
        assert ev["state"] != "confirmed", path
    kinds = {g["kind"] for g in out["knowledge_gaps"]}
    assert {"no_config", "no_snapshot", "no_l3_config"} <= kinds


def test_inventory_roles_alone_yield_no_links_no_vlans_no_gateways():
    out = assemble_site(N.inputs(configs=[], fw_snapshots=[], load_running=lambda ids: {}))
    assert out["summary"]["by_kind"] == {"firewall": 1, "core": 2, "distribution": 1, "access": 2, "unknown": 1}
    assert out["links"] == [] and out["vlans"] == []
    assert all(n["linked"] is False for n in out["nodes"])


def test_assembling_a_site_is_pure_and_does_not_mutate_the_shared_graph_cache():
    cfgs = N.configs()
    inp = N.inputs(configs=cfgs)
    assemble_site(inp)
    from naica.topology import cached_graph
    g = cached_graph(inp["all_devices"], cfgs)
    assert all("bundle" not in l for l in g["links"]) and all(l["trunk"] is None for l in g["links"])


def test_payload_stays_small_and_excludes_raw_config(site):
    blob = json.dumps(_clean(site), default=str)
    assert len(blob) < 65_000
    assert "snmp-server" not in blob and "interface Vlan9" not in blob and "channel-group 1 mode" not in blob
