"""IPAM: subnets come from OBSERVED prefixes (Cisco L3 interfaces, FortiGate interfaces), never from an assumed /24."""
import json
import pytest

from naica.analyze import ipam as new
from naica.database import db
from tests import legacy_ipam as old


def arp(rows):
    return "Protocol  Address     Age (min)  Hardware Addr   Type   Interface\n" + "\n".join(
        "Internet  %s  5  %s  ARPA  Vlan%s" % (ip, mac, vlan) for ip, mac, vlan in rows)


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "ipam.db")
    db.init_db()
    from naica import topology
    topology._PARSE_CACHE.clear()          # keyed by (config_id, observed_at) WITHOUT the database path: two temp DBs would share entries

    def device(host, role, ip, running, arp_rows=(), site="S1"):
        did = db.upsert_device({"hostname": host, "ip": ip, "site": site, "role": role})
        db.insert_config(did, running, extra_shows={"show_ip_arp": arp(arp_rows)} if arp_rows else None)
        return did

    def forti(host, ifaces, site="S1"):
        did = db.upsert_device({"hostname": host, "ip": "10.99.99.254", "site": site, "role": "firewall", "protocol": "none"})
        with db.get_conn() as c:
            c.execute("INSERT INTO fortigate_snapshots (hostname,site,host_ip,collected_at,ok,errors,data) VALUES (?,?,?,?,1,'[]',?)",
                      (host, site, "10.99.99.254", "2026-11-01 00:00:00", json.dumps({"interfaces": ifaces, "version": "v7.4.9"})))
        return did
    return device, forti


def svi(vlan, ip, mask):
    return "interface Vlan%s\n ip address %s %s\n!\n" % (vlan, ip, mask)


def subnet(res, cidr):
    return next((s for s in res["subnets_detail"] if s["cidr"] == cidr), None)


def test_a_slash_23_is_one_subnet_with_its_real_capacity(world):
    device, _ = world
    device("CORE", "core", "10.1.0.1", svi(10, "10.1.0.1", "255.255.254.0"),
           [("10.1.0.20", "aaaa.0000.0001", 10), ("10.1.1.30", "aaaa.0000.0002", 10)])      # one host in each /24 half
    res = new.build_ipam()
    s = subnet(res, "10.1.0.0/23")
    assert s and s["prefix"] == 23 and s["capacity"] == 510 and s["assumed"] is False and s["prefix_source"] == "cisco:CORE"
    assert s["used"] >= 2 and subnet(res, "10.1.0.0/24") is None and subnet(res, "10.1.1.0/24") is None   # the legacy code split it in two /24
    assert old.build_ipam()["subnets"].get("10.1.0.0/24") and old.build_ipam()["subnets"].get("10.1.1.0/24")    # ...and the oracle still does


def test_a_slash_25_has_126_usable_addresses_and_free_ips_stay_inside_it(world):
    device, _ = world
    device("DIST", "distribution", "10.2.0.1", svi(20, "10.2.0.1", "255.255.255.128"), [("10.2.0.50", "bbbb.0000.0001", 20)])
    s = subnet(new.build_ipam(), "10.2.0.0/25")
    assert s["capacity"] == 126 and s["prefix"] == 25
    assert all(ip.startswith("10.2.0.") and int(ip.split(".")[-1]) <= 126 for ip in s["free_sample"])
    assert "10.2.0.127" not in s["free_sample"] and "10.2.0.200" not in s["free_sample"]


def test_most_specific_observed_prefix_wins(world):
    device, _ = world
    device("CORE", "core", "10.3.0.1", svi(1, "10.3.0.1", "255.255.0.0") + svi(30, "10.3.5.1", "255.255.255.0"),
           [("10.3.5.9", "cccc.0000.0001", 30), ("10.3.9.9", "cccc.0000.0002", 1)])
    res = new.build_ipam()
    assert subnet(res, "10.3.5.0/24")["used"] >= 1 and subnet(res, "10.3.0.0/16")["used"] >= 1
    assert "10.3.5.9" not in str(subnet(res, "10.3.0.0/16")["free_sample"])


def test_an_address_outside_every_observed_prefix_is_a_data_gap_not_an_invented_subnet(world):
    device, _ = world
    device("CORE", "core", "10.4.0.1", svi(1, "10.4.0.1", "255.255.255.0"),
           [("10.4.0.7", "dddd.0000.0001", 1), ("172.16.7.7", "dddd.0000.0002", 1)])
    res = new.build_ipam()
    assert subnet(res, "172.16.7.0/24") is None                                              # never invented
    assert "172.16.7.7" in res["subnets_unknown_prefix"]["sample"] and res["subnets_unknown_prefix"]["count"] >= 1
    assert "aucun /24 n'est supposé" in res["subnets_unknown_prefix"]["note"]
    assert any(h["ip"] == "172.16.7.7" for h in res["hosts"])                                 # the host is still listed


def test_fortigate_interfaces_define_prefixes_including_a_point_to_point_slash_30(world):
    device, forti = world
    forti("FGT-1", [{"name": "port2", "cidr": "10.68.23.252/30"}, {"name": "wqtn.1", "cidr": None}, {"name": "bad", "cidr": "not-a-cidr"}])
    device("SW", "distribution", "10.68.23.253", "hostname SW\n")
    res = new.build_ipam()
    s = subnet(res, "10.68.23.252/30")
    assert s and s["capacity"] == 2 and s["prefix_source"] == "fortigate:FGT-1" and subnet(res, "10.68.23.0/24") is None


def test_loopbacks_and_garbage_never_become_subnets(world):
    device, _ = world
    device("R", "router", "10.6.0.1", "interface Loopback0\n ip address 10.6.255.1 255.255.255.255\n!\n" + svi(1, "10.6.0.1", "255.255.255.0"),
           [("10.6.0.8", "eeee.0000.0001", 1)])
    cidrs = {s["cidr"] for s in new.build_ipam()["subnets_detail"]}
    assert "10.6.255.1/32" not in cidrs and "10.6.0.0/24" in cidrs


def test_a_huge_network_is_not_enumerated(world):
    device, _ = world
    device("CORE", "core", "10.8.0.1", svi(1, "10.8.0.1", "255.255.0.0"), [("10.8.1.1", "ffff.0000.0001", 1)])
    import time
    t = time.perf_counter()
    s = subnet(new.build_ipam(), "10.8.0.0/16")
    assert s["capacity"] == 65534 and len(s["free_sample"]) == 24 and time.perf_counter() - t < 5


def test_with_only_slash_24_networks_the_result_equals_the_frozen_legacy_module(world):
    device, _ = world
    device("CORE", "core", "10.9.0.1", svi(1, "10.9.0.1", "255.255.255.0") + svi(2, "10.9.1.1", "255.255.255.0"),
           [("10.9.0.20", "1111.0000.0001", 1), ("10.9.0.21", "1111.0000.0002", 1), ("10.9.1.20", "1111.0000.0003", 2)])
    device("ACC", "access", "10.9.0.5", "hostname ACC\n")
    a, b = old.build_ipam(), new.build_ipam()
    # Les champs de fiabilité (attachment_confidence, type_basis) sont AJOUTÉS : tout le reste doit rester identique.
    strip = lambda hs: [{k: v for k, v in h.items() if k not in ("attachment_confidence", "type_basis")} for h in hs]
    assert json.dumps(strip(a["hosts"]), sort_keys=True, default=str) == json.dumps(strip(b["hosts"]), sort_keys=True, default=str)
    assert all("type_basis" in h for h in b["hosts"])
    keys = ("cidr", "used", "capacity", "free", "occupancy", "free_sample", "vlans", "gateway", "sites")
    assert [{k: s[k] for k in keys} for s in a["subnets_detail"]] == [{k: s[k] for k in keys} for s in b["subnets_detail"]]
    assert a["anomalies"] == b["anomalies"] and a["subnets"] == b["subnets"]
    assert b["subnets_unknown_prefix"]["count"] == 0


def test_gateway_prefers_a_core_or_firewall_inside_the_real_network(world):
    device, _ = world
    device("ACC", "access", "10.7.0.9", "hostname ACC\n")
    device("CORE", "core", "10.7.0.1", svi(1, "10.7.0.1", "255.255.254.0"), [("10.7.1.40", "7777.0000.0001", 1)])
    s = subnet(new.build_ipam(), "10.7.0.0/23")
    assert s["gateway"] == "10.7.0.1"


def test_attachment_confidence_levels():
    from naica.analyze.ipam import attachment_confidence as ac, _type_basis as tb
    assert ac(1) == "HIGH" and ac(3) == "MEDIUM" and ac(4) == "MEDIUM"
    assert ac(5) == "LOW" and ac(None) == "LOW" and ac(1, infra_neighbor=True) == "LOW"
    assert tb("Réseau", None, None, None) == "lldp" and tb(None, None, None, "Poste") == "oui" and tb(None, None, None, None) == "none"
