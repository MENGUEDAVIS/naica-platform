"""Graphe de topologie : chaque lien doit venir d'une preuve (CDP/LLDP/MAC-ARP), jamais des rôles."""
import itertools
import json

from naica.topology import derive_graph, role_kind, evidence, cached_graph, parsed_config
from naica.parsers import parse_svis


def cdp(dev, ip, platform, local, remote):
    return (f"Device ID: {dev}\nIP address: {ip}\nPlatform: cisco {platform},  Capabilities: Switch\n"
            f"Interface: {local},  Port ID (outgoing port): {remote}\n-------------------------\n")


def dev(i, host, role, site="S1", ip=None):
    return {"id": i, "hostname": host, "role": role, "site": site, "ip": ip or f"10.0.0.{i}"}


_ids = itertools.count(10_000_000)  # config_id unique (comme l'AUTOINCREMENT en base) : clé du cache de parsing


def cfg(i, host, cdp_text="", mac="", arp="", trunk="", ts="2026-10-13 08:00:00"):
    return {"config_id": next(_ids), "device_id": i, "hostname": host, "collected_at": ts,
            "show_trunk": trunk, "show_vlan": "",
            "extra_shows": json.dumps({"show_cdp_neighbors": cdp_text, "show_mac_table": mac, "show_ip_arp": arp})}


def test_cdp_seen_from_both_sides_is_one_confirmed_link():
    devices = [dev(1, "CORE01", "core"), dev(2, "AC01", "access")]
    configs = [
        cfg(1, "CORE01", cdp("AC01.cfao.local", "10.0.0.2", "WS-C2960", "GigabitEthernet1/0/1", "GigabitEthernet0/1")),
        cfg(2, "AC01", cdp("CORE01.cfao.local", "10.0.0.1", "C9300", "GigabitEthernet0/1", "GigabitEthernet1/0/1")),
    ]
    g = derive_graph(devices, configs)
    assert len(g["links"]) == 1
    l = g["links"][0]
    assert l["evidence"]["state"] == "confirmed" and l["evidence"]["source"] == "cdp"
    assert l["evidence"]["confidence"] == 0.95
    assert l["evidence"]["observed_at"] == "2026-10-13 08:00:00"
    assert {l["from_port"], l["to_port"]} == {"Gi1/0/1", "Gi0/1"}
    # le voisin CDP « AC01.cfao.local » doit se résoudre sur l'inventaire (pas de doublon « hors inventaire »)
    assert sorted(g["nodes"]) == ["AC01", "CORE01"]
    assert all(n["known"] for n in g["nodes"].values())


def test_single_sided_observation_has_lower_confidence():
    devices = [dev(1, "CORE01", "core"), dev(2, "AC01", "access")]
    configs = [cfg(1, "CORE01", cdp("ac01", "10.0.0.2", "WS-C2960", "Gi1/0/1", "Gi0/1")), cfg(2, "AC01")]
    l = derive_graph(devices, configs)["links"][0]
    assert l["evidence"]["confidence"] == 0.8


def test_roles_alone_never_create_links():
    devices = [dev(1, "FW01", "firewall"), dev(2, "CORE01", "core"), dev(3, "DS01", "distribution"),
               dev(4, "AC01", "access")]
    g = derive_graph(devices, [cfg(i, d["hostname"]) for i, d in enumerate(devices, 1)])
    assert g["links"] == []


def test_missing_role_is_unknown_not_access():
    assert role_kind(None) == "unknown" and role_kind("") == "unknown"
    assert role_kind("poe") == "access" and role_kind("Access Point") == "ap" and role_kind("FortiGate") == "firewall"
    g = derive_graph([dev(1, "X1", None)], [])
    assert g["nodes"]["X1"]["kind"] == "unknown" and g["nodes"]["X1"]["role"] is None


def test_unmanaged_neighbour_is_flagged_and_phones_are_counted_not_drawn():
    devices = [dev(1, "AC01", "access")]
    text = (cdp("SW-EXT.cfao.local", "10.9.9.9", "WS-C3850", "Gi0/48", "Gi1/1")
            + cdp("SEP001122334455", "10.1.1.5", "IP Phone 8841", "Gi0/3", "Port 1")
            + cdp("SEP001122334466", "10.1.1.6", "IP Phone 8841", "Gi0/4", "Port 1"))
    g = derive_graph(devices, [cfg(1, "AC01", text)])
    assert g["nodes"]["SW-EXT"]["known"] is False
    assert len(g["links"]) == 1 and g["links"][0]["to"] == "SW-EXT"
    assert g["phones"] == {"AC01": 2}
    assert not any("SEP" in n for n in g["nodes"])


def test_parallel_links_between_same_pair_are_kept():
    devices = [dev(1, "CORE01", "core"), dev(2, "DS01", "distribution")]
    text = cdp("DS01", "10.0.0.2", "C9300", "Gi1/0/1", "Gi1/0/1") + cdp("DS01", "10.0.0.2", "C9300", "Gi1/0/2", "Gi1/0/2")
    g = derive_graph(devices, [cfg(1, "CORE01", text), cfg(2, "DS01")])
    assert len(g["links"]) == 2


def test_server_attachment_is_inferred_from_arp_and_mac():
    devices = [dev(1, "CORE01", "core", ip="10.0.0.1"), dev(2, "AC01", "access", ip="10.0.0.2"),
               dev(3, "SRV01", "server", ip="10.0.5.10")]
    arp = "Internet  10.0.5.10  5  aaaa.bbbb.cccc  ARPA  Vlan50\n"
    mac = "  50  aaaa.bbbb.cccc  DYNAMIC  Gi0/12\n"
    g = derive_graph(devices, [cfg(1, "CORE01", arp=arp), cfg(2, "AC01", mac=mac)])
    assert len(g["links"]) == 1
    l = g["links"][0]
    assert l["evidence"]["state"] == "inferred" and l["evidence"]["source"] == "mac_arp"
    assert l["from"] == "SRV01" and l["to"] == "AC01" and l["to_port"] == "Gi0/12"
    assert l["evidence"]["confidence"] < 0.95


def test_trunk_is_attached_to_link_when_port_is_a_trunk():
    devices = [dev(1, "CORE01", "core"), dev(2, "AC01", "access")]
    trunk = ("Port        Mode         Encapsulation  Status        Native vlan\n"
             "Gi0/1       on           802.1q         trunking      1\n"
             "Port        Vlans allowed on trunk\nGi0/1       1-4094\n"
             "Port        Vlans allowed and active in management domain\nGi0/1       1,9,20\n")
    configs = [cfg(1, "CORE01", cdp("AC01", "10.0.0.2", "WS-C2960", "Gi1/0/1", "Gi0/1")), cfg(2, "AC01", trunk=trunk)]
    l = derive_graph(devices, configs)["links"][0]
    assert l["trunk"] and l["trunk"]["native_vlan"] == "1" and l["trunk"]["vlans"] == "1,9,20"


def test_graph_cache_and_parse_cache_are_keyed_on_config_ids():
    devices = [dev(1, "CORE01", "core"), dev(2, "AC01", "access")]
    configs = [cfg(1, "CORE01", cdp("AC01", "10.0.0.2", "WS-C2960", "Gi1/0/1", "Gi0/1")), cfg(2, "AC01")]
    g1 = cached_graph(devices, configs)
    assert cached_graph(devices, configs) is g1
    assert parsed_config(configs[0]) is parsed_config(configs[0])
    configs2 = [dict(configs[0], config_id=999)] + configs[1:]
    assert cached_graph(devices, configs2) is not g1


def test_evidence_defaults_to_unknown():
    assert evidence("bogus")["state"] == "unknown"
    e = evidence("unknown")
    assert e["observed_at"] is None and e["confidence"] is None


def test_parse_svis_reads_mask_hsrp_and_ignores_unaddressed_svis():
    rc = """interface Vlan9
 description MGMT
 ip address 10.68.0.244 255.255.255.0
 standby 9 ip 10.68.0.1
!
interface Vlan20
 ip address 10.68.20.2 255.255.254.0
 vrrp 20 ip 10.68.20.1
!
interface Vlan30
 no ip address
!
interface GigabitEthernet0/1
 ip address 1.1.1.1 255.255.255.0
"""
    s = {x["vlan"]: x for x in parse_svis(rc)}
    assert set(s) == {"9", "20"}
    assert s["9"]["cidr"] == "10.68.0.0/24" and (s["9"]["hsrp"][0]["group"], s["9"]["hsrp"][0]["vip"]) == ("9", "10.68.0.1")
    assert s["20"]["cidr"] == "10.68.20.0/23" and s["20"]["vrrp"][0]["vip"] == "10.68.20.1"
