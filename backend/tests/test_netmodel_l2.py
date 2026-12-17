"""Port-channels et trunks : assemblage L2 testé hors base, sans jamais deviner LACP."""
import json
import itertools

from naica.netmodel.l2 import collect_channels, attach_port_channels, annotate_trunks, vlan_in_spec
from naica.topology import derive_graph, parsed_config

_ids = itertools.count(20_000_000)


def cdp(dev, ip, local, remote, platform="WS-C3850"):
    return (f"Device ID: {dev}\nIP address: {ip}\nPlatform: cisco {platform},  Capabilities: Switch\n"
            f"Interface: {local},  Port ID (outgoing port): {remote}\n-------------------------\n")


def cfg(did, host, cdp_text="", ec="", trunk="", ts="2026-10-13 08:00:00"):
    return {"config_id": next(_ids), "device_id": did, "hostname": host, "collected_at": ts, "observed_at": ts,
            "show_trunk": trunk, "show_vlan": "",
            "extra_shows": json.dumps({"show_cdp_neighbors": cdp_text, "show_etherchannel": ec})}


def ec_text(group, po, proto, ports):
    return ("Group  Port-channel  Protocol    Ports\n------+-------------+-----------+-----\n"
            f"{group}      {po}(SU)         {proto}      " + "  ".join(f"{p}(P)" for p in ports) + "\n")


DEVS = [{"id": 1, "hostname": "CORE", "role": "core", "site": "S", "ip": "10.0.0.1"},
        {"id": 2, "hostname": "DS", "role": "distribution", "site": "S", "ip": "10.0.0.2"}]

TRUNK = ("Port        Mode             Encapsulation  Status        Native vlan\nPo1         on               802.1q         trunking      1\n\n"
         "Port        Vlans allowed on trunk\nPo1         1-4094\n\nPort        Vlans allowed and active in management domain\nPo1         1,9,30\n")


def _setup(core_ec, ds_ec, extra_core_cdp=""):
    configs = [
        cfg(1, "CORE", cdp("DS", "10.0.0.2", "Gi1/0/1", "Gi0/1") + cdp("DS", "10.0.0.2", "Gi1/0/2", "Gi0/2") + extra_core_cdp,
            ec=core_ec, trunk=TRUNK),
        cfg(2, "DS", cdp("CORE", "10.0.0.1", "Gi0/1", "Gi1/0/1") + cdp("CORE", "10.0.0.1", "Gi0/2", "Gi1/0/2"), ec=ds_ec, trunk=TRUNK),
    ]
    g = derive_graph(DEVS, configs)
    host_data = {c["hostname"]: {"parsed": parsed_config(c), "observed_at": c["observed_at"]} for c in configs}
    return g, host_data, configs


def test_parallel_links_are_preserved_and_annotated_with_the_bundle():
    g, hd, _ = _setup(ec_text(1, "Po1", "LACP", ["Gi1/0/1", "Gi1/0/2"]), ec_text(1, "Po1", "LACP", ["Gi0/1", "Gi0/2"]))
    assert len(g["links"]) == 2                                              # deux liens physiques, pas un seul
    links, pcs, idx = attach_port_channels(g["links"], collect_channels(hd))
    assert len(links) == 2 and all(l["kind"] == "port-channel-member" for l in links)
    b = links[0]["bundle"]
    assert b["protocol"] == "lacp" and len(b["ends"]) == 2 and b["evidence"]["state"] == "confirmed"
    assert links[0]["bundle"]["id"] == links[1]["bundle"]["id"]
    core = next(p for p in pcs if p["device"] == "CORE")
    assert core["remote_devices"] == ["DS"] and core["remote_channel"] == "Po1" and not core["multi_chassis"]
    assert len(core["link_ids"]) == 2 and core["evidence"]["source"] == "show_etherchannel"
    assert g["links"][0].get("bundle") is None                               # le graphe mis en cache n'est pas muté


def test_lacp_is_not_inferred_when_the_cli_does_not_say_so():
    noproto = ("Group  Port-channel  Ports\n------+-------------+-----\n1      Po1(SU)       Gi1/0/1(P)  Gi1/0/2(P)\n")
    g, hd, _ = _setup(noproto, noproto.replace("Gi1/0/1", "Gi0/1").replace("Gi1/0/2", "Gi0/2"))
    links, pcs, _ = attach_port_channels(g["links"], collect_channels(hd))
    assert links[0]["bundle"]["protocol"] is None
    assert all(p["protocol"] is None for p in pcs)


def test_static_channel_is_reported_as_static_not_lacp():
    g, hd, _ = _setup(ec_text(1, "Po1", "-", ["Gi1/0/1", "Gi1/0/2"]), ec_text(1, "Po1", "-", ["Gi0/1", "Gi0/2"]))
    links, _, _ = attach_port_channels(g["links"], collect_channels(hd))
    assert links[0]["bundle"]["protocol"] == "static"


def test_protocol_mismatch_between_both_ends_is_explicit():
    g, hd, _ = _setup(ec_text(1, "Po1", "LACP", ["Gi1/0/1", "Gi1/0/2"]), ec_text(1, "Po1", "PAgP", ["Gi0/1", "Gi0/2"]))
    links, _, _ = attach_port_channels(g["links"], collect_channels(hd))
    assert links[0]["bundle"]["protocol"] == "conflict"


def test_dual_uplinks_without_etherchannel_are_not_bundled():
    g, hd, _ = _setup("", "")
    assert len(g["links"]) == 2
    links, pcs, _ = attach_port_channels(g["links"], collect_channels(hd))
    assert pcs == [] and all("bundle" not in l for l in links) and all(l["kind"] == "l2" for l in links)


def test_member_without_neighbour_stays_a_member_but_has_no_link():
    g, hd, _ = _setup(ec_text(1, "Po1", "LACP", ["Gi1/0/1", "Gi1/0/2", "Gi1/0/3"]), "")
    _, pcs, _ = attach_port_channels(g["links"], collect_channels(hd))
    core = next(p for p in pcs if p["device"] == "CORE")
    assert [m["port"] for m in core["members"]] == ["Gi1/0/1", "Gi1/0/2", "Gi1/0/3"]
    assert len(core["link_ids"]) == 2                                       # Gi1/0/3 : aucune preuve d'extrémité distante
    assert core["remote_channel"] is None                                   # DS n'a rien annoncé : pas de Po distant supposé


def test_members_seen_towards_two_chassis_are_flagged_multi_chassis():
    g, hd, _ = _setup(ec_text(1, "Po1", "LACP", ["Gi1/0/1", "Gi1/0/2", "Gi1/0/5"]), "",
                      extra_core_cdp=cdp("DS2", "10.0.0.9", "Gi1/0/5", "Gi0/1"))
    links, pcs, _ = attach_port_channels(g["links"], collect_channels(hd))
    core = next(p for p in pcs if p["device"] == "CORE")
    assert core["multi_chassis"] is True and set(core["remote_devices"]) == {"DS", "DS2"}


def test_running_config_only_bundle_is_declared_with_unknown_state():
    g, hd, _ = _setup("", "")
    from naica.parsers import parse_channel_groups
    cg = {"CORE": parse_channel_groups("interface Gi1/0/1\n channel-group 1 mode active\ninterface Gi1/0/2\n channel-group 1 mode active\n")}
    links, pcs, _ = attach_port_channels(g["links"], collect_channels(hd, cg))
    core = next(p for p in pcs if p["device"] == "CORE")
    assert core["evidence"]["state"] == "declared" and core["state"] == "unknown" and core["protocol"] == "lacp"
    assert links[0]["bundle"]["evidence"]["state"] == "declared"


def test_trunk_on_port_channel_is_resolved_for_member_links():
    g, hd, configs = _setup(ec_text(1, "Po1", "LACP", ["Gi1/0/1", "Gi1/0/2"]), ec_text(1, "Po1", "LACP", ["Gi0/1", "Gi0/2"]))
    links, _, idx = attach_port_channels(g["links"], collect_channels(hd))
    annotate_trunks(links, {h: d["parsed"]["trunks"] for h, d in hd.items()}, idx)
    assert all(l["trunk"] and l["trunk"]["via"] == "Po1" and l["trunk"]["vlans"] == "1,9,30" for l in links)
    assert links[0]["trunk"]["evidence"]["state"] == "confirmed"


def test_vlan_in_spec():
    assert vlan_in_spec("30", "1,9,30") and vlan_in_spec("30", "all") and vlan_in_spec("30", "20-40")
    assert not vlan_in_spec("31", "1,9,30") and not vlan_in_spec("30", None) and not vlan_in_spec("30", "none")
