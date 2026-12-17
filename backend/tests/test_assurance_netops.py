import copy
import json

from naica.assurance.dhcp import FortiGateDhcpProvider, ManualIpamDhcpProvider, gateway_corroboration
from naica.assurance.fusion import fuse_firewall_switch
from naica.netmodel.operational import build_dynamic_routing
from naica.netmodel.site import assemble_site
from naica.parsers import parse_l3_interfaces, parse_standby, parse_vrrp
from naica.parsers_ext import (
    decode_lacp_state, lacp_operational, parse_bgp_summary, parse_lacp_neighbor, parse_ospf_interfaces, parse_ospf_neighbors, parse_vrf_config, parse_vrf_list,
)
from tests import assurance_fixtures as F
from tests import netscenario as N


# ------------------------------------------------------------------ LACP
def test_lacp_neighbor_parsing_and_state_decoding():
    r = parse_lacp_neighbor(F.LACP_NEIGHBOR)
    n = r["neighbors"][0]
    assert n["local_port"] == "Gi1/0/1" and n["channel_group"] == "1" and n["partner_system_id"] == "0023.04ab.cd00" and n["in_sync_bundle"]
    assert decode_lacp_state("0x3D")["distributing"] and not decode_lacp_state("0x45")["synchronization"]
    d = parse_lacp_neighbor(F.LACP_NEIGHBOR_DEFAULTED)["neighbors"][0]
    assert d["has_partner"] is False and d["in_sync_bundle"] is False


def test_lacp_unsupported_is_unknown_not_failure():
    pcs = [{"name": "Po1", "group": "1", "protocol": "lacp", "members": [{"port": "Gi1/0/1", "state": "bundled"}], "remote_devices": ["CORE2"]}]
    op = lacp_operational(pcs, parse_lacp_neighbor(F.INVALID))["Po1"]
    assert op["state"] == "unknown" and "pas une panne" in op["detail"]
    assert lacp_operational(pcs, None)["Po1"]["state"] == "configured_only"          # non collecté ≠ opérationnel


def test_configured_port_channel_is_distinct_from_operational_with_expected_partner():
    pcs = [{"name": "Po1", "group": "1", "protocol": "lacp", "members": [{"port": "Gi1/0/1"}, {"port": "Gi1/0/2"}], "remote_devices": ["NT-CORE2"]}]
    op = lacp_operational(pcs, parse_lacp_neighbor(F.LACP_NEIGHBOR), {"Po1": "NT-CORE2"})["Po1"]
    assert op["state"] == "operational_expected_partner" and op["bundled_count"] == 2 and op["evidence"]["state"] == "confirmed"
    assert lacp_operational(pcs, parse_lacp_neighbor(F.LACP_NEIGHBOR))["Po1"]["state"] == "operational_partner_unverified"
    assert lacp_operational(pcs, parse_lacp_neighbor(F.LACP_NEIGHBOR_DEFAULTED))["Po1"]["state"] == "not_operational"
    split = F.LACP_NEIGHBOR.replace("0023.04ab.cd00   5s", "0023.04ab.ffff   5s")
    assert lacp_operational(pcs, parse_lacp_neighbor(split))["Po1"]["state"] == "operational_split_partners"


def test_site_exposes_port_channel_operational_state():
    cfgs = N.configs()
    for c in cfgs:
        if c["hostname"] == "NT-CORE1":
            ex = json.loads(c["extra_shows"])
            ex["show_lacp_neighbor"] = F.LACP_NEIGHBOR.replace("Gi1/0/1", "Gi1/0/1")
            c["extra_shows"] = json.dumps(ex)
    out = assemble_site(N.inputs(configs=cfgs))
    po = {(p["device"], p["name"]): p for p in out["port_channels"]}
    assert po[("NT-CORE1", "Po1")]["operational"]["state"].startswith("operational")
    assert po[("NT-CORE2", "Po1")]["operational"]["state"] == "configured_only"        # non collecté de ce côté : jamais supposé


# ------------------------------------------------------------------ FHRP
def test_fhrp_old_ios_brief_formats_and_no_state_inferred_from_priority():
    g = parse_standby(F.STANDBY_BRIEF_122)
    assert [(x["interface"], x["state"], x["active_is_local"]) for x in g] == [("Vl9", "active", True), ("Vl30", "standby", False)]
    assert g[1]["active_peer"] == "10.68.30.251" and g[0]["virtual_ip"] == "10.68.9.1"
    assert parse_standby(F.INVALID) == [] and parse_vrrp(F.INVALID) == []
    v = parse_vrrp(F.VRRP_BRIEF)
    assert v[0]["state"] == "master" and v[0]["active_is_local"]
    # configuré avec priorité 120 mais aucune sortie show : l'état reste « configured_only »
    out = assemble_site(N.inputs(configs=N.configs(with_standby=False)))
    assert out["fhrp"] and all(f["state"] == "configured_only" and f["active"] is None for f in out["fhrp"] if f["protocol"] == "hsrp")


# ------------------------------------------------------------------ VRF / OSPF / BGP
def test_vrf_parsing_detection_and_context_keyed_networks():
    v = parse_vrf_list(F.VRF_LIST)
    assert [x["name"] for x in v["vrfs"]] == ["MGMT", "CORP"] and v["vrfs"][1]["interfaces"] == ["Vl10", "Vl20"]
    assert parse_vrf_list("")["vrfs"] == [] and parse_vrf_list(F.INVALID)["supported"] is False
    rc = "interface Vlan10\n ip vrf forwarding CORP\n ip address 10.9.0.1 255.255.255.0\n!\ninterface Vlan11\n vrf forwarding GUEST\n ip address 10.9.0.1 255.255.255.0\n!\ninterface Vlan12\n ip address 10.9.0.1 255.255.255.0\n"
    ifs = {i["name"]: i for i in parse_l3_interfaces(rc)}
    assert ifs["Vl10"]["vrf"] == "CORP" and ifs["Vl11"]["vrf"] == "GUEST" and ifs["Vl12"]["vrf"] is None
    assert parse_vrf_config(rc) == {"CORP": ["Vl10"], "GUEST": ["Vl11"]}


def test_identical_cidr_in_two_vrfs_are_distinct_networks():
    rc = N.RC_CORE1 + "interface Vlan200\n ip vrf forwarding CORP\n ip address 10.68.9.9 255.255.255.0\ninterface Vlan201\n ip vrf forwarding GUEST\n ip address 10.68.9.9 255.255.255.0\n"
    base = N.inputs()
    run = base["load_running"]
    base["load_running"] = lambda ids: {i: ({**r, "running_config": rc, "config_id": 99001} if i == 2 else r) for i, r in run(ids).items()}
    out = assemble_site(base)
    nets = out["routing"]["context_networks"]
    keys = {n["key"] for n in nets}
    assert keys == {"vrf:CORP|10.68.9.0/24", "vrf:GUEST|10.68.9.0/24"}
    # le sous-réseau global 10.68.9.0/24 n'a PAS absorbé les interfaces VRF
    glob = next(s for s in out["subnets"] if s["cidr"] == "10.68.9.0/24")
    assert all(o["interface"] not in ("Vl200", "Vl201") for o in glob["owners"])
    assert {c["id"] for c in out["routing"]["contexts"]} >= {"global", "vrf:CORP", "vrf:GUEST"}


def test_ospf_bgp_parsers_and_not_applicable_vs_unknown():
    o = parse_ospf_neighbors(F.OSPF_NBR)["neighbors"]
    assert o[0]["state"] == "full" and o[0]["role"] == "DR" and o[1]["role"] is None and o[0]["local_interface"] == "Vl10" and o[0]["remote_address"] == "10.1.1.2"
    assert parse_ospf_interfaces("Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C\nVl10         1     0               10.1.1.1/24        1     DR    1/1\n")["interfaces"][0]["area"] == "0"
    b = parse_bgp_summary(F.BGP_SUMMARY)
    assert b["local_as"] == 65001 and [n["state"] for n in b["neighbors"]] == ["established", "idle"] and b["neighbors"][0]["learned_routes"] == 5
    assert parse_bgp_summary("% BGP not active\n")["applicable"] is False
    assert parse_ospf_neighbors(F.INVALID)["supported"] is False
    parsed = {"A": {"ospf": None, "bgp": None}, "B": {"ospf": {"neighbors": parse_ospf_neighbors(F.INVALID), "interfaces": {"interfaces": []}}, "bgp": parse_bgp_summary("% BGP not active")}}
    prun = {"A": {"routing": {"ospf": {}, "bgp": {}}}, "B": {"routing": {"ospf": {"1": {}}, "bgp": {"x": 1}}}}
    st = build_dynamic_routing(parsed, prun, {})["status"]
    assert st["A:ospf"]["state"] == "not_applicable" and st["B:ospf"]["state"] == "unknown" and st["B:bgp"]["state"] == "not_applicable"


# ------------------------------------------------------------------ pare-feu ↔ commutateur
def _fw_snap_with_lldp(lldp=None):
    s = N.fw_snapshot()
    s["data"] = copy.deepcopy(s["data"])
    s["data"]["lldp"] = lldp or []
    return s


def _parsed_and_l3():
    from naica.topology import parsed_config
    parsed = {c["hostname"]: parsed_config(c) for c in N.configs()}
    from naica.parsers import parse_l3_interfaces
    return parsed, {"NT-CORE1": parse_l3_interfaces(N.RC_CORE1), "NT-CORE2": parse_l3_interfaces(N.RC_CORE2)}


def test_mac_plus_subnet_without_lldp_stays_inferred_even_at_high_confidence():
    parsed, l3 = _parsed_and_l3()
    res = fuse_firewall_switch([_fw_snap_with_lldp()], parsed, l3, {h: N.NOW for h in parsed})
    f = next(r for r in res if r["switch"] == "NT-CORE1" and r["firewall_interface"] == "port3")
    assert {s["signal"] for s in f["signals"]} == {"mac_on_port", "subnet"} and f["switch_port"] == "Gi1/0/48"
    assert f["evidence"]["state"] == "inferred" and f["evidence"]["confidence"] >= 0.85 and f["direct_adjacency_proven"] is False
    assert "NON établi" in f["evidence"]["detail"]


def test_lldp_peer_with_mac_and_subnet_is_confirmed_adjacency():
    parsed, l3 = _parsed_and_l3()
    lldp = [{"interface": "port3", "chassis_id": "00:11:22:33:44:01", "port_id": "Gi1/0/48", "system_name": "NT-CORE1", "port_description": None}]
    res = fuse_firewall_switch([_fw_snap_with_lldp(lldp)], parsed, l3, {h: N.NOW for h in parsed})
    f = next(r for r in res if r["switch"] == "NT-CORE1" and r["firewall_interface"] == "port3")
    assert f["evidence"]["state"] == "confirmed" and f["evidence"]["source"] == "fortigate_lldp" and f["direct_adjacency_proven"]


def test_lldp_alone_one_sided_is_not_confirmed_and_declared_only_is_declared():
    parsed, l3 = _parsed_and_l3()
    lldp = [{"interface": "port2", "chassis_id": None, "port_id": "Gi9", "system_name": "NT-AC01"}]
    res = fuse_firewall_switch([_fw_snap_with_lldp(lldp)], parsed, l3, {h: N.NOW for h in parsed})
    f = next(r for r in res if r["switch"] == "NT-AC01" and r["firewall_interface"] == "port2")
    assert f["evidence"]["state"] == "inferred"
    res2 = fuse_firewall_switch([_fw_snap_with_lldp()], parsed, {}, {}, declared_links=[{"a": "NT-FW01", "b": "NT-AC02", "note": "plan de câblage"}])
    assert any(r["switch"] == "NT-AC02" and r["evidence"]["state"] == "declared" for r in res2)


def test_site_upgrades_link_only_with_proof():
    out = assemble_site(N.inputs())
    assert all(f["evidence"]["state"] != "confirmed" for f in out["firewall_switch_evidence"])
    s = N.fw_snapshot()
    s["data"]["lldp"] = [{"interface": "port3", "chassis_id": None, "port_id": "Gi1/0/48", "system_name": "NT-CORE1"}]
    out2 = assemble_site(N.inputs(fw_snapshots=[s]))
    assert any(f["direct_adjacency_proven"] for f in out2["firewall_switch_evidence"])


# ------------------------------------------------------------------ DHCP
def test_dhcp_default_router_is_evidence_not_confirmation():
    subnets = [{"cidr": "10.68.30.0/24", "gateway": {"ip": "10.68.30.253"}}, {"cidr": "10.68.40.0/24", "gateway": None}, {"cidr": "10.68.50.0/24", "gateway": {"ip": "10.68.50.1"}}]
    scopes = ManualIpamDhcpProvider([{"scope": "a", "subnet": "10.68.30.0/24", "default_router": "10.68.30.253"},
                                     {"scope": "b", "subnet": "10.68.40.0/24", "default_router": "10.68.40.1"},
                                     {"scope": "c", "subnet": "10.68.50.0/24", "default_router": "10.68.50.254"}]).scopes()
    res = {r["scope"]: r for r in gateway_corroboration(subnets, scopes)}
    assert res["a"]["status"] == "corroborates" and res["b"]["status"] == "candidate" and res["c"]["status"] == "mismatch"
    assert all(r["evidence"]["state"] == "inferred" for r in res.values())                 # jamais « confirmed »


def test_fortigate_dhcp_provider_normalises_scopes():
    s = N.fw_snapshot()
    s["data"]["dhcp"] = [{"interface": "port3", "default_router": "10.68.9.254", "netmask": "255.255.255.0", "dns": ["8.8.8.8"], "lease_range": ["10.68.9.100-10.68.9.200"], "observed_at": N.NOW}]
    sc = FortiGateDhcpProvider([s]).scopes()[0]
    assert sc.subnet == "10.68.9.0/24" and sc.default_router == "10.68.9.254" and sc.source == "dhcp_fortigate" and sc.dns == ["8.8.8.8"]
