"""Site synthétique réaliste (IOS 12.2 / 15.x / IOS-XE + FortiGate) pour les tests de reconstruction.

Topologie encodée UNIQUEMENT par des sorties show / JSON FortiOS (comme en production) :
  FW01 (FortiGate)   port3 10.68.9.254/24 (même sous-réseau que Vlan9) ; sous-interface VLAN50 10.68.50.1/24
  CORE1 (12.2)  ⇄ CORE2 (15.x) : Gi1/0/1-2 en Po1 LACP (liens parallèles), HSRP 9 et 30 (CORE1 actif)
  DS01 (XE)     : double uplink Gi0/1→CORE1, Gi0/2→CORE2 (sans EtherChannel), VRRPv3 sur Vlan70
  AC01/AC02     : accès derrière DS01 ; AC03 : rôle inconnu, aucun voisin CDP
VLAN : 9 MGMT · 30 nom en conflit · 40 sous-réseau inconnu · 50 routé sur FortiGate · 60 noms en conflit · 70 VRRP
"""
import copy
import itertools
import json
from pathlib import Path

from naica.netmodel.firewall import normalize_fortigate

_ids = itertools.count(30_000_000)
NOW = "2026-10-13 10:00:00"
SITE = "NT_SITE"
FX = Path(__file__).parent / "fixtures" / "network"
FW_MAC = "0009.0f09.0003"
HOST_MAC_V50 = "aabb.cc00.0050"


def cdp(dev, ip, local, remote, platform="C9300"):
    return (f"Device ID: {dev}.cfao.local\nIP address: {ip}\nPlatform: cisco {platform},  Capabilities: Switch\n"
            f"Interface: {local},  Port ID (outgoing port): {remote}\n-------------------------\n")


ETHERCHANNEL = ("Group  Port-channel  Protocol    Ports\n------+-------------+-----------+------\n"
                "1      Po1(SU)         LACP      Gi1/0/1(P)  Gi1/0/2(P)\n")
TRUNK_PO1 = ("Port        Mode             Encapsulation  Status        Native vlan\nPo1         on               802.1q         trunking      1\n\n"
             "Port        Vlans allowed on trunk\nPo1         1-4094\n\nPort        Vlans allowed and active in management domain\nPo1         1,9,30,40,50,60,70\n")

RC_CORE1 = """hostname NT-CORE1
interface Port-channel1
 switchport mode trunk
interface GigabitEthernet1/0/1
 channel-group 1 mode active
interface GigabitEthernet1/0/2
 channel-group 1 mode active
interface Vlan9
 description MGMT
 ip address 10.68.9.2 255.255.255.0
 standby 9 ip 10.68.9.1
 standby 9 priority 120
 standby 9 preempt
interface Vlan30
 description AFTER-SALES
 ip address 10.68.30.251 255.255.255.0
 standby 30 ip 10.68.30.253
 standby 30 priority 120
 standby 30 preempt
ip route 0.0.0.0 0.0.0.0 10.68.9.254
"""
RC_CORE2 = RC_CORE1.replace("NT-CORE1", "NT-CORE2").replace("10.68.9.2 ", "10.68.9.3 ").replace("10.68.30.251", "10.68.30.252") \
    .replace("priority 120", "priority 100").replace(" standby 9 preempt\n", "").replace(" standby 30 preempt\n", "")
RC_DS01 = """hostname NT-DS01
interface Vlan70
 ip address 10.68.70.2 255.255.255.0
 vrrp 70 address-family ipv4
  address 10.68.70.1 primary
  priority 110
"""

STANDBY_CORE1 = ("Interface   Grp  Pri P State   Active          Standby         Virtual IP\n"
                 "Vl9         9    120 P Active  local           10.68.9.3       10.68.9.1\n"
                 "Vl30        30   120 P Active  local           10.68.30.252    10.68.30.253\n")
STANDBY_CORE2 = ("Interface   Grp  Pri P State   Active          Standby         Virtual IP\n"
                 "Vl9         9    100   Standby 10.68.9.2       local           10.68.9.1\n"
                 "Vl30        30   100   Standby 10.68.30.251    local           10.68.30.253\n")
VRRP_DS01 = "Interface          Grp Pri Time  Own Pre State   Master addr     Group addr\nVl70                 70 110 3570       Y  Master  10.68.70.2      10.68.70.1\n"

ROUTE_CORE = ("Gateway of last resort is 10.68.9.254 to network 0.0.0.0\n\nS*   0.0.0.0/0 [1/0] via 10.68.9.254\n"
              "C    10.68.9.0/24 is directly connected, Vlan9\nC    10.68.30.0/24 is directly connected, Vlan30\n")

VLAN_CORE1 = ("9    MGMT        active    Gi1/0/48\n30   AFTER-SALES active    Gi1/0/20\n50   VOIP        active    \n"
              "60   USERS       active    Gi1/0/30\n70   SERVERS     active    \n")
VLAN_CORE2 = VLAN_CORE1.replace("AFTER-SALES", "APRES-VENTE")
VLAN_AC01 = ("9    MGMT        active    Gi0/1\n40   CAMERAS     active    Gi0/2, Gi0/3\n50   VOIP        active    Gi0/5\n"
             "60   UTILISATEURS active   Gi0/6\n")
VLAN_AC02 = "9    MGMT        active    Gi0/1\n40   CAMERAS     active    Gi0/2\n"
VLAN_AC03 = "40   CAMERAS     active    Gi0/9\n"

MAC_CORE1 = (f"   9    {FW_MAC}   DYNAMIC     Gi1/0/48\n   9    0011.2233.4402   DYNAMIC     Po1\n")
MAC_AC01 = (f"  50    {HOST_MAC_V50}   DYNAMIC     Gi0/5\n  40    aabb.cc00.0040   DYNAMIC     Gi0/2\n  40    aabb.cc00.0041   DYNAMIC     Gi0/3\n")
MAC_AC03 = "  40    aabb.cc00.0042   DYNAMIC     Gi0/9\n"
ARP_CORE1 = (f"Internet  10.68.9.254    5   {FW_MAC}  ARPA   Vlan9\nInternet  10.68.9.2       -   0011.2233.4401  ARPA   Vlan9\n"
             "Internet  10.68.30.40     3   aabb.cc00.0030  ARPA   Vlan30\n")


def fw_raw():
    raw = json.loads((FX / "fortigate_raw_fw01.json").read_text())
    raw = copy.deepcopy(raw)
    for i in raw["interfaces_config"]:
        if i["name"] == "port3":
            i["ip"] = "10.68.9.254 255.255.255.0"
    for i in raw["interfaces_state"]:
        if i["name"] == "port3":
            i["ip"], i["mask"] = "10.68.9.254", 24
    for r in raw["routes"]:
        if r.get("interface") == "port3" and r["type"] == "connect":
            r["ip_mask"] = "10.68.9.0/24"
        if r.get("gateway") == "10.68.0.1":
            r["gateway"] = "10.68.9.2"
    raw["arp"] = [{"ip": "10.68.9.2", "mac": "00:11:22:33:44:01", "interface": "port3"},
                  {"ip": "10.68.50.20", "mac": "aa:bb:cc:00:00:50", "interface": "VLAN50"}]
    return raw


def _dev(i, host, role, ip, protocol="ssh"):
    return {"id": i, "hostname": host, "role": role, "site": SITE, "ip": ip, "protocol": protocol, "is_online": 1, "is_reachable": 1}


DEVICES = [
    _dev(1, "NT-FW01", "firewall", "10.68.9.254", "none"), _dev(2, "NT-CORE1", "core", "10.68.9.2"),
    _dev(3, "NT-CORE2", "core", "10.68.9.3"), _dev(4, "NT-DS01", "distribution", "10.68.9.4"),
    _dev(5, "NT-AC01", "access", "10.68.9.11"), _dev(6, "NT-AC02", "access", "10.68.9.12"), _dev(7, "NT-AC03", None, "10.68.9.13"),
]


def _cfg(did, host, ec="", cdp_text="", trunk="", vlan="", mac="", arp="", route="", standby="", vrrp="", ts=NOW, shows_extra=None):
    ex = {"show_cdp_neighbors": cdp_text, "show_etherchannel": ec, "show_mac_table": mac, "show_ip_arp": arp,
          "show_ip_route": route, "show_standby": standby, "show_vrrp": vrrp, "show_int_status": "Gi0/1  uplink  connected 1 a-full a-1000 10/100/1000BaseTX\n"}
    ex.update(shows_extra or {})
    return {"config_id": next(_ids), "device_id": did, "hostname": host, "collected_at": ts, "observed_at": ts, "site": SITE,
            "show_trunk": trunk, "show_vlan": vlan, "extra_shows": json.dumps(ex)}


def configs(with_standby=True, ts=NOW):
    return [
        _cfg(2, "NT-CORE1", ETHERCHANNEL, cdp("NT-CORE2", "10.68.9.3", "GigabitEthernet1/0/1", "GigabitEthernet1/0/1") +
             cdp("NT-CORE2", "10.68.9.3", "GigabitEthernet1/0/2", "GigabitEthernet1/0/2") +
             cdp("NT-DS01", "10.68.9.4", "GigabitEthernet1/0/10", "GigabitEthernet0/1"), TRUNK_PO1, VLAN_CORE1, MAC_CORE1, ARP_CORE1,
             ROUTE_CORE, STANDBY_CORE1 if with_standby else "", ts=ts),
        _cfg(3, "NT-CORE2", ETHERCHANNEL, cdp("NT-CORE1", "10.68.9.2", "GigabitEthernet1/0/1", "GigabitEthernet1/0/1") +
             cdp("NT-CORE1", "10.68.9.2", "GigabitEthernet1/0/2", "GigabitEthernet1/0/2") +
             cdp("NT-DS01", "10.68.9.4", "GigabitEthernet1/0/10", "GigabitEthernet0/2"), TRUNK_PO1, VLAN_CORE2, "", "",
             ROUTE_CORE, STANDBY_CORE2 if with_standby else "", ts=ts),
        _cfg(4, "NT-DS01", "", cdp("NT-CORE1", "10.68.9.2", "GigabitEthernet0/1", "GigabitEthernet1/0/10") +
             cdp("NT-CORE2", "10.68.9.3", "GigabitEthernet0/2", "GigabitEthernet1/0/10") +
             cdp("NT-AC01", "10.68.9.11", "GigabitEthernet0/11", "GigabitEthernet0/24", "WS-C2960") +
             cdp("NT-AC02", "10.68.9.12", "GigabitEthernet0/12", "GigabitEthernet0/24", "WS-C2960"), "", VLAN_CORE1, "", "",
             "Gateway of last resort is 10.68.9.254 to network 0.0.0.0\n", "", VRRP_DS01 if with_standby else "", ts=ts),
        _cfg(5, "NT-AC01", "", cdp("NT-DS01", "10.68.9.4", "GigabitEthernet0/24", "GigabitEthernet0/11", "WS-C3850"), "", VLAN_AC01, MAC_AC01, ts=ts),
        _cfg(6, "NT-AC02", "", cdp("NT-DS01", "10.68.9.4", "GigabitEthernet0/24", "GigabitEthernet0/12", "WS-C3850"), "", VLAN_AC02, "", ts=ts),
        _cfg(7, "NT-AC03", "", "", "", VLAN_AC03, MAC_AC03, ts=ts),
    ]


def fw_snapshot(collected_at=NOW, raw=None, ok=True):
    facts = normalize_fortigate(raw or fw_raw(), "NT-FW01", SITE, collected_at)
    return {"hostname": "NT-FW01", "site": SITE, "host_ip": "10.68.9.254", "collected_at": collected_at, "ok": ok,
            "errors": [], "data": facts}


def inputs(**over):
    from datetime import datetime
    running = {2: {"config_id": 9001, "running_config": RC_CORE1, "observed_at": NOW},
               3: {"config_id": 9002, "running_config": RC_CORE2, "observed_at": NOW},
               4: {"config_id": 9003, "running_config": RC_DS01, "observed_at": NOW}}
    base = {
        "site": SITE, "devices": copy.deepcopy(DEVICES), "all_devices": copy.deepcopy(DEVICES), "configs": configs(),
        "load_running": lambda ids: {i: running[i] for i in ids if i in running},
        "scores": {2: 90, 3: 85}, "fw_snapshots": [fw_snapshot()],
        "wan_state": {"state": "ok", "links": [], "observed_at": NOW},
        "wan_facts": {"declared": [{"operator": "Orange", "target": "198.51.100.145", "source_ip": None, "updated_at": "2026-10-01 00:00:00"}],
                      "observed": [{"site": SITE, "operator": "Orange", "iface": "port1", "target": "198.51.100.145", "status": "ok",
                                    "latency_ms": 31.0, "jitter_ms": 2.0, "loss_pct": 0.0, "probed_at": NOW},
                                   {"site": SITE, "operator": "MTN", "iface": "port2", "target": "203.0.113.101", "status": "down",
                                    "latency_ms": None, "jitter_ms": None, "loss_pct": 100.0, "probed_at": NOW}]},
        "role": {"value": None, "evidence": {"state": "unknown", "source": "none", "observed_at": None, "confidence": None, "detail": None}},
        "posture": None, "declared_links": [], "now": datetime(2026, 10, 13, 11, 0, 0),
    }
    base.update(over)
    return base
