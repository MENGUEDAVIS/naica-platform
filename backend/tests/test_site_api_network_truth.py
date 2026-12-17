"""Chaîne complète base -> API : /sites/{site}/topology et /sites/{site}/vlans/{vlan}."""
import json

import pytest
from fastapi.testclient import TestClient

from api.rest import require_viewer
from api.server import app
from naica.database import db
from naica.netmodel.firewall import normalize_fortigate
from tests import netscenario as N

SITE = "TSI_NTAPI"


@pytest.fixture(scope="module")
def client():
    app.dependency_overrides[require_viewer] = lambda: {"username": "t", "role": "admin"}
    yield TestClient(app)
    app.dependency_overrides.pop(require_viewer, None)


@pytest.fixture(scope="module", autouse=True)
def seeded():
    ids = {}
    for host, role, ip, proto in [("TSI-NT-FW", "firewall", "10.68.9.254", "none"), ("TSI-NT-C1", "core", "10.68.9.2", "ssh"),
                                  ("TSI-NT-C2", "core", "10.68.9.3", "ssh"), ("TSI-NT-AC", "access", "10.68.9.11", "ssh")]:
        ids[host] = db.upsert_device({"hostname": host, "ip": ip, "site": SITE, "role": role, "protocol": proto,
                                      "is_online": 1, "is_reachable": 1})
    cdp = N.cdp("TSI-NT-C2", "10.68.9.3", "GigabitEthernet1/0/1", "GigabitEthernet1/0/1")
    db.insert_config(ids["TSI-NT-C1"], N.RC_CORE1.replace("NT-CORE1", "TSI-NT-C1"), "Cisco IOS 12.2", "", N.VLAN_CORE1, "",
                     extra_shows={"show_cdp_neighbors": cdp, "show_standby": N.STANDBY_CORE1, "show_ip_route": N.ROUTE_CORE,
                                  "show_etherchannel": N.ETHERCHANNEL, "show_ip_arp": N.ARP_CORE1, "show_mac_table": N.MAC_CORE1})
    db.insert_config(ids["TSI-NT-C2"], N.RC_CORE2.replace("NT-CORE2", "TSI-NT-C2"), "Cisco IOS 15", "", N.VLAN_CORE2, "",
                     extra_shows={"show_standby": N.STANDBY_CORE2, "show_ip_route": N.ROUTE_CORE})
    db.insert_config(ids["TSI-NT-AC"], "hostname TSI-NT-AC\n", "", "", N.VLAN_AC01, "",
                     extra_shows={"show_mac_table": N.MAC_AC01})
    facts = normalize_fortigate(N.fw_raw(), "TSI-NT-FW", SITE, "2026-10-13 10:00:00")
    db.save_fortigate_snapshot("TSI-NT-FW", SITE, "10.68.9.254", "2026-10-13 10:00:00", facts)
    return ids


def test_site_endpoint_returns_the_network_truth_sections(client):
    r = client.get(f"/api/v1/sites/{SITE}/topology")
    assert r.status_code == 200
    d = r.json()
    for k in ("posture", "summary", "coverage", "nodes", "links", "port_channels", "l3_adjacencies", "firewalls", "wan",
              "vlans", "subnets", "fhrp", "routing", "knowledge_gaps", "evidence_gaps", "default_routes", "trunks"):
        assert k in d, k
    assert "_vlan_detail" not in d and "_ctx" not in d                      # états internes jamais publiés
    v = {x["id"]: x for x in d["vlans"]}
    assert v["30"]["gateway"]["type"] == "hsrp" and v["30"]["gateway"]["operational"]["active"]["device"] == "TSI-NT-C1"
    assert v["50"]["gateway"]["type"] == "firewall"
    assert d["firewalls"][0]["state"] in ("ok", "stale") and d["firewalls"][0]["interfaces"]
    assert d["wan"]["technology"] is None
    blob = r.text
    assert "enable password" not in blob and "interface Vlan9" not in blob   # pas de config brute dans la charge utile


def test_vlan_detail_endpoint(client):
    r = client.get(f"/api/v1/sites/{SITE}/vlans/50")
    assert r.status_code == 200
    d = r.json()
    assert d["vlan"]["id"] == "50" and d["firewall_interfaces"][0]["interface"] == "VLAN50"
    assert "access_ports" in d and "trunk_ports" in d and "endpoints" in d
    assert client.get(f"/api/v1/sites/{SITE}/vlans/4000").status_code == 404
    assert client.get("/api/v1/sites/N_EXISTE_PAS/vlans/9").status_code == 404


def test_knowledge_gaps_never_create_alerts(client):
    """Les lacunes sont des knowledge_gap : aucune alerte opérationnelle n'est créée en lisant la vue."""
    before = len(db.list_all_alerts(status="active"))
    d = client.get(f"/api/v1/sites/{SITE}/topology").json()
    assert d["knowledge_gaps"], "le site de test doit avoir au moins une lacune"
    assert len(db.list_all_alerts(status="active")) == before
    from naica.site_intel import build_site_topology
    build_site_topology(SITE)
    assert len(db.list_all_alerts(status="active")) == before


def test_old_contract_keys_are_preserved(client):
    d = client.get(f"/api/v1/sites/{SITE}/topology").json()
    v = {x["id"]: x for x in d["vlans"]}["30"]
    for k in ("id", "name", "name_consistent", "names", "defined_on", "subnets", "gateway", "hosts_observed", "evidence", "subnet_evidence"):
        assert k in v, k
    assert {"state", "links", "observed_at", "technology", "evidence"} <= set(d["wan"])
    assert {"device", "next_hop", "observed_at", "evidence"} <= set(d["default_routes"][0])


def test_unknown_site_is_404(client):
    assert client.get("/api/v1/sites/N_EXISTE_PAS/topology").status_code == 404
