"""Parseurs Network Truth v2, testés SEULS (aucun graphe, aucune base) sur des sorties réalistes
IOS 12.2 / 15.x / IOS-XE."""
from pathlib import Path

from naica.parsers import (
    parse_etherchannel_summary, parse_channel_groups, parse_standby, parse_vrrp, parse_ip_route,
    parse_vlans, parse_trunks, parse_l3_interfaces, parse_svis, expand_vlan_list, parse_routing_config,
)

FX = Path(__file__).parent / "fixtures" / "network"


def fx(name: str) -> str:
    return (FX / name).read_text()


# ---------------- EtherChannel ----------------

def test_etherchannel_ios122_protocols_come_only_from_the_protocol_column():
    ch = {c["name"]: c for c in parse_etherchannel_summary(fx("etherchannel_ios122.txt"))}
    assert set(ch) == {"Po1", "Po2", "Po3"}
    assert ch["Po1"]["protocol"] == "lacp" and ch["Po1"]["layer"] == "L2" and ch["Po1"]["state"] == "up"
    assert [(m["port"], m["state"]) for m in ch["Po1"]["members"]] == [("Gi0/1", "bundled"), ("Gi0/2", "bundled")]
    assert ch["Po2"]["protocol"] == "static"            # « - » = mode on, établi par la sortie
    assert ch["Po3"]["protocol"] == "pagp" and ch["Po3"]["state"] == "down"
    assert [(m["port"], m["state"]) for m in ch["Po3"]["members"]] == [("Gi0/10", "down"), ("Gi0/11", "suspended")]


def test_etherchannel_ios15_wrapped_member_lines_and_layer3():
    ch = {c["name"]: c for c in parse_etherchannel_summary(fx("etherchannel_ios15_wrapped.txt"))}
    assert [m["port"] for m in ch["Po10"]["members"]] == ["Te1/1/1", "Te1/1/2", "Te1/1/3", "Te1/1/4"]
    assert ch["Po20"]["layer"] == "L3"
    assert [(m["port"], m["state"]) for m in ch["Po20"]["members"]] == [("Gi1/0/47", "bundled"), ("Gi1/0/48", "waiting")]


def test_etherchannel_never_guesses_lacp_without_protocol_column():
    ch = parse_etherchannel_summary(fx("etherchannel_noprotocol_col.txt"))
    assert len(ch) == 1 and ch[0]["protocol"] is None
    assert [m["port"] for m in ch[0]["members"]] == ["Fa0/23", "Fa0/24"]


def test_etherchannel_empty_and_error_outputs():
    assert parse_etherchannel_summary(fx("etherchannel_none.txt")) == []
    assert parse_etherchannel_summary("% Invalid input detected at '^' marker.") == []
    assert parse_etherchannel_summary("") == []


def test_channel_groups_from_running_config_is_configuration_not_state():
    rc = """interface Port-channel1
 description UPLINK-CORE
 switchport mode trunk
!
interface GigabitEthernet0/1
 channel-group 1 mode active
!
interface GigabitEthernet0/2
 channel-group 1 mode passive
!
interface GigabitEthernet0/3
 channel-group 2 mode on
!
interface GigabitEthernet0/4
 channel-group 3 mode desirable
"""
    r = parse_channel_groups(rc)
    assert r["members"]["Gi0/1"] == {"group": "1", "mode": "active", "protocol": "lacp"}
    assert r["members"]["Gi0/3"]["protocol"] == "static" and r["members"]["Gi0/4"]["protocol"] == "pagp"
    assert r["channels"]["Po1"]["description"] == "UPLINK-CORE" and r["channels"]["Po1"]["switchport_mode"] == "trunk"


# ---------------- HSRP / VRRP ----------------

def test_standby_brief_ios122():
    g = {x["group"]: x for x in parse_standby(fx("standby_brief_ios122.txt"))}
    assert g["9"]["state"] == "active" and g["9"]["active_is_local"] and g["9"]["standby_peer"] == "10.68.9.3"
    assert g["9"]["priority"] == 110 and g["9"]["preempt"] is True and g["9"]["virtual_ip"] == "10.68.9.1"
    assert g["30"]["state"] == "standby" and g["30"]["active_peer"] == "10.68.30.252" and g["30"]["standby_is_local"]
    assert g["30"]["preempt"] is False
    assert g["40"]["state"] == "speak" and g["40"]["active_peer"] is None and not g["40"]["active_is_local"]


def test_standby_detail_ios15():
    g = {x["group"]: x for x in parse_standby(fx("standby_detail_ios15.txt"))}
    a, b = g["30"], g["9"]
    assert a["interface"] == "Vl30" and a["state"] == "active" and a["active_is_local"]
    assert a["standby_peer"] == "10.68.30.252" and a["standby_priority"] == 100 and a["priority"] == 110
    assert a["preempt"] is True and a["virtual_ip"] == "10.68.30.253" and a["virtual_mac"] == "0000.0c07.ac1e"
    assert b["state"] == "standby" and b["active_peer"] == "10.68.9.2" and b["active_priority"] == 120
    assert b["standby_is_local"] and b["preempt"] is False


def test_standby_errors_and_empty_are_not_state():
    assert parse_standby("") == []
    assert parse_standby("% Invalid input detected at '^' marker.") == []
    assert parse_standby("      \n") == []


def test_standby_group_zero_brief_and_detail():
    """Vl1 group 0 (HSRP implicite sans numéro de groupe sur IOS 12.2)."""
    brief_group0 = (
        "                     P indicates configured to preempt.\n"
        "                     |\n"
        "Interface   Grp  Pri P State   Active          Standby         Virtual IP\n"
        "Vl1         0    100   Active  local           10.68.30.251    10.68.30.253\n"
    )
    res_b = parse_standby(brief_group0)
    assert len(res_b) == 1
    g0 = res_b[0]
    assert g0["interface"] == "Vl1" and g0["group"] == "0" and g0["state"] == "active"
    assert g0["active_is_local"] is True and g0["standby_peer"] == "10.68.30.251"
    assert g0["virtual_ip"] == "10.68.30.253"

    detail_group0 = (
        "Vlan1 - Group 0\n"
        "  State is Standby\n"
        "  Virtual IP address is 10.68.30.253\n"
        "  Active router is 10.68.30.252, priority 100\n"
        "  Standby router is local\n"
        "  Priority 100\n"
    )
    res_d = parse_standby(detail_group0)
    assert len(res_d) == 1
    d0 = res_d[0]
    assert d0["interface"] == "Vl1" and d0["group"] == "0" and d0["state"] == "standby"
    assert d0["active_peer"] == "10.68.30.252" and d0["standby_is_local"] is True
    assert d0["virtual_ip"] == "10.68.30.253"


def test_vrrp_brief_and_detail():
    b = {x["group"]: x for x in parse_vrrp(fx("vrrp_brief_ios15.txt"))}
    assert b["50"]["state"] == "master" and b["50"]["active_is_local"] and b["50"]["virtual_ip"] == "10.68.50.1"
    assert b["51"]["state"] == "backup" and b["51"]["active_peer"] == "10.68.51.3"
    d = {x["group"]: x for x in parse_vrrp(fx("vrrp_detail_iosxe.txt"))}
    assert d["60"]["state"] == "master" and d["60"]["active_is_local"] and d["60"]["priority"] == 120
    assert d["61"]["state"] == "backup" and d["61"]["active_peer"] == "10.68.61.3" and not d["61"]["active_is_local"]


# ---------------- Routes ----------------

def test_ip_route_inherits_mask_only_from_subnetted_parent():
    r = parse_ip_route(fx("route_ios122_subnetted.txt"))
    by = {x["network"]: x for x in r["routes"]}
    assert by["172.16.1.0/24"]["prefix"] == "172.16.1.0/24" and by["172.16.1.0/24"]["iface"] == "Vlan5"
    assert by["10.68.30.0/24"]["proto"] == "connected"
    assert by["10.99.0.0/16"]["via"] == "10.68.9.254"
    assert r["gateway_of_last_resort"] == "10.68.0.254"
    d = [x for x in r["routes"] if x["default"]]
    assert len(d) == 1 and d[0]["next_hops"] == [{"ip": "10.68.0.254", "interface": None}]


def test_ip_route_ecmp_continuation_lines_are_kept():
    r = parse_ip_route(fx("route_ios122_subnetted.txt"))
    ospf = next(x for x in r["routes"] if x["proto"] == "ospf")
    assert [h["ip"] for h in ospf["next_hops"]] == ["10.68.9.9", "10.68.9.10"]
    assert ospf["distance"] == 110 and ospf["metric"] == 20 and ospf["iface"] == "Vlan9"


def test_ip_route_iosxe_wrapped_and_bgp():
    r = parse_ip_route(fx("route_iosxe_wrapped.txt"))
    by = {x["network"]: x for x in r["routes"]}
    assert by["10.68.60.0/24"]["via"] == "10.68.40.9" and by["10.68.60.0/24"]["iface"] == "Vlan40"
    assert by["10.200.0.0/16"]["proto"] == "bgp" and by["10.200.0.0/16"]["via"] == "10.68.40.99"
    assert by["10.68.40.2/32"]["proto"] == "local"


def test_ip_route_without_subnetted_parent_keeps_unknown_mask_as_none():
    r = parse_ip_route("C       172.16.1.0 is directly connected, Vlan5\n")
    assert r["routes"][0]["prefix"] is None          # masque jamais supposé


def test_static_routes_keep_prefix_and_distance():
    rc = "ip route 0.0.0.0 0.0.0.0 10.68.0.254\nip route 10.99.0.0 255.255.0.0 10.68.9.1 200\nip route 10.5.0.0 255.255.0.0 Null0\n"
    s = {r["network"]: r for r in parse_routing_config(rc)["static_routes"]}
    assert s["10.99.0.0"]["prefix"] == "10.99.0.0/16" and s["10.99.0.0"]["distance"] == 200
    assert s["0.0.0.0"]["default"] and s["10.5.0.0"]["next_hop"] == "Null0"


# ---------------- VLAN / trunk ----------------

def test_vlan_brief_wrapped_port_lists():
    v = {x["id"]: x for x in parse_vlans(fx("vlan_brief_wrapped.txt"))}
    assert v["1"]["port_list"] == ["Gi0/3", "Gi0/4", "Gi0/5", "Gi0/6", "Gi0/7", "Gi0/8"]
    assert v["30"]["port_list"] == ["Gi0/2", "Gi0/9"] and v["1002"]["port_list"] == []


def test_trunk_allowed_and_wrapped_active_lists():
    t = {x["port"]: x for x in parse_trunks(fx("trunk_wrapped.txt"))}
    assert t["Po1"]["allowed_vlans"] == "1-4094"
    assert t["Po1"]["active_vlans"] == "1,9,30,40,50,60-70"
    assert t["Gi0/24"]["allowed_vlans"] == "1,9,30"


def test_expand_vlan_list():
    assert expand_vlan_list("1,9-11,30") == {1, 9, 10, 11, 30}
    assert expand_vlan_list("") == set() and expand_vlan_list("none") == set()


# ---------------- Interfaces L3 ----------------

RC_12_2 = """hostname CORE
interface Vlan9
 description MGMT
 ip address 10.68.9.2 255.255.255.0
 ip address 10.68.19.2 255.255.255.0 secondary
 standby 9 ip 10.68.9.1
 standby 9 priority 120
 standby 9 preempt
!
interface Vlan30
 ip address 10.68.30.251 255.255.255.0
 standby 30 ip 10.68.30.253
 shutdown
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
!
interface GigabitEthernet0/48
 no switchport
 ip address 10.68.0.2 255.255.255.252
!
interface Vlan99
 no ip address
"""

RC_XE_VRRP3 = """interface Vlan40
 ip address 10.68.40.2 255.255.255.0
 vrrp 40 address-family ipv4
  address 10.68.40.1 primary
  priority 120
  no preempt
 exit-vrrp
!
interface Vlan41
 ip address 10.68.41.2 255.255.255.0
 vrrp 41 ip 10.68.41.1
 vrrp 41 priority 90
"""


def test_hsrp_ios122_standby_ip_without_group_is_group_zero():
    """« standby ip » sans numéro = groupe 0 (IOS 12.2, cœurs Bonabéri)."""
    rc = "interface Vlan1\n ip address 10.68.0.252 255.255.255.0\n standby ip 10.68.0.253\n standby priority 100\n standby preempt\n"
    g = parse_l3_interfaces(rc)[0]["hsrp"]
    assert g == [{"group": "0", "vip": "10.68.0.253", "priority": 100, "preempt": True}]


def test_l3_interfaces_cover_svi_routed_loopback_secondary_and_hsrp_config():
    ifs = {i["name"]: i for i in parse_l3_interfaces(RC_12_2)}
    assert set(ifs) == {"Vl9", "Vl30", "Lo0", "Gi0/48"}                  # Vlan99 sans IP ignorée
    assert ifs["Gi0/48"]["kind"] == "routed" and ifs["Gi0/48"]["cidr"] == "10.68.0.0/30"
    assert ifs["Lo0"]["kind"] == "loopback"
    v9 = ifs["Vl9"]
    assert v9["secondary"] == [{"ip": "10.68.19.2", "mask": "255.255.255.0", "cidr": "10.68.19.0/24"}]
    assert v9["hsrp"] == [{"group": "9", "vip": "10.68.9.1", "priority": 120, "preempt": True}]
    assert ifs["Vl30"]["shutdown"] is True


def test_svis_vrrp_v3_address_family_is_parsed():
    s = {x["vlan"]: x for x in parse_svis(RC_XE_VRRP3)}
    assert s["40"]["vrrp"] == [{"group": "40", "vip": "10.68.40.1", "priority": 120, "preempt": False}]
    assert s["41"]["vrrp"][0]["vip"] == "10.68.41.1" and s["41"]["vrrp"][0]["priority"] == 90
