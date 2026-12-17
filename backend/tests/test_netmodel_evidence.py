"""Garde-fous du modèle de preuve : rien n'est « confirmed » sans observation."""
import pytest

from naica.netmodel.evidence import (
    evidence, OBSERVED_SOURCES, SOURCES, UNKNOWN_EVIDENCE, weakest, is_certain, age_hours,
)
from naica.netmodel import types as T


def test_confirmed_requires_an_observation_source():
    assert evidence("confirmed", "cdp")["state"] == "confirmed"
    assert evidence("confirmed", "manual")["state"] == "declared"       # saisie humaine ≠ observation
    assert evidence("confirmed", "inventory")["state"] == "declared"    # rôle d'inventaire ≠ observation
    assert evidence("confirmed", "mac_arp")["state"] == "inferred"      # source composite = déduction
    assert evidence("confirmed", "none")["state"] == "unknown"
    assert evidence("confirmed", "source-farfelue")["state"] == "inferred"
    assert evidence("n'importe quoi")["state"] == "unknown"


@pytest.mark.parametrize("src", sorted(OBSERVED_SOURCES))
def test_every_observation_source_can_confirm(src):
    assert evidence("confirmed", src)["state"] == "confirmed"


def test_unknown_is_explicit_and_not_certain():
    assert UNKNOWN_EVIDENCE["state"] == "unknown" and not is_certain(UNKNOWN_EVIDENCE)
    assert not is_certain(None)


def test_weakest_link_wins():
    c, i, d = evidence("confirmed", "cdp"), evidence("inferred", "mac_arp"), evidence("declared", "manual")
    assert weakest(c, c) == "confirmed" and weakest(c, i) == "inferred" and weakest(c, i, d) == "declared"
    assert weakest(c, UNKNOWN_EVIDENCE) == "unknown" and weakest() == "unknown"


def test_every_domain_object_defaults_to_unknown_evidence():
    """Un objet du modèle créé sans preuve est « unknown », jamais « confirmed »."""
    objs = [T.Site("S"), T.Device("D", "S", "core"), T.Interface("D", "Gi0/1", "physical"),
            T.PortChannel("D", "Po1", "1", None, None, "unknown"), T.L2Link("x", "A", "p", "B", "q"),
            T.L3Adjacency("x", "A", "Vl1", "10.0.0.1", "B", "Vl1", "10.0.0.2", "10.0.0.0/24"),
            T.VLAN("10"), T.Subnet("10.0.0.0/24"), T.FHRPState("D", "hsrp", "1", "Vl1", None, "unknown"),
            T.Gateway("10.0.0.1", "svi"), T.Route("D", None, "static", "static"),
            T.FirewallInterface("F", "port1", "physical"), T.WANLink("S"), T.Endpoint("aaaa.bbbb.cccc")]
    for o in objs:
        assert o.to_dict()["evidence"]["state"] == "unknown", type(o).__name__
    assert T.WANLink("S").technology is None          # technologie jamais devinée


def test_age_hours():
    from datetime import datetime
    assert age_hours("2026-10-13 06:00:00", datetime(2026, 10, 13, 8, 0, 0)) == 2.0
    assert age_hours(None) is None and age_hours("n/a") is None


def test_sources_listed():
    assert {"cdp", "lldp", "running-config", "show_etherchannel", "fortigate_api", "inventory", "manual"} <= SOURCES
