"""Régression : /incidents levait NameError (variables n / cores_down) dès qu'un équipement était hors ligne."""
import pytest

from naica.database import db
from naica.analyze.incident_correlation import correlate_incidents

_HOSTS = ("TINC-CORE", "TINC-AC1", "TINC2-AC1")


def _dev(host, site, role, online=1, reachable=1):
    db.upsert_device({"hostname": host, "ip": "10.250.0.1", "site": site, "role": role,
                      "is_online": online, "is_reachable": reachable,
                      # mesures horodatées : sans preuve, l'état serait « inconnu » (GAP-001)
                      "last_ping": "2026-10-18 10:00:00", "last_seen": "2026-10-18 10:00:00"})


@pytest.fixture
def tinc_fleet(monkeypatch):
    """Équipements dédiés, retirés en fin de test : la base de session est partagée, un test ne doit
    ni dépendre des équipements d'un autre ni laisser les siens."""
    monkeypatch.setattr("naica.analyze.incident_correlation._opennms_down", lambda: {})
    monkeypatch.setenv("NAICA_NOW", "2026-10-18 10:01:00")  # mesures fraîches (règle des 10 min)
    for h in _HOSTS:  # état de départ déterministe, même après un test précédent interrompu
        db.delete_device(h)
    yield
    for h in _HOSTS:
        db.delete_device(h)


def test_incidents_do_not_crash_and_classify_core_down(tinc_fleet):
    base = correlate_incidents()["summary"]  # le parc partagé peut déjà contenir d'autres équipements
    _dev("TINC-CORE", "TINC", "core", online=0, reachable=0)
    _dev("TINC-AC1", "TINC", "access")
    _dev("TINC2-AC1", "TINC2", "access", online=1, reachable=0)
    res = correlate_incidents()
    by_site = {i["site"]: i for i in res["incidents"]}
    assert by_site["TINC"]["kind"] == "core_down"
    assert by_site["TINC"]["cores_down"] == ["TINC-CORE"]
    assert by_site["TINC"]["unreachable"] == 1
    assert by_site["TINC2"]["kind"] == "mgt_unreachable"
    # Contribution exacte de CES équipements (et non « >= 2 » grâce aux restes d'autres tests)
    assert res["summary"]["devices_down"] == base["devices_down"] + 1
    assert res["summary"]["devices_console_down"] == base["devices_console_down"] + 1
