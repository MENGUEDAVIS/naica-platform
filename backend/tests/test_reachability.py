"""Le même équipement a le même statut sur toutes les pages."""
from unittest.mock import patch

import pytest

from naica.database import db
from naica.status import classify_reachability


MEASURED = {"last_ping": "2026-10-18 10:00:00", "last_seen": "2026-10-18 10:00:00"}


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    monkeypatch.setenv("NAICA_NOW", "2026-10-18 10:01:00")   # mesures fraîches au regard de la règle des 10 min


def test_null_means_unknown_never_online():
    """GAP-001 : NULL n'est ni en ligne ni joignable — c'est inconnu."""
    online, reachable, status = classify_reachability({"is_online": None, "is_reachable": None})
    assert online is None
    assert reachable is None
    assert status == "unknown"


def test_ping_up_console_down_is_not_offline():
    online, reachable, status = classify_reachability({"is_online": 1, "is_reachable": 0, **MEASURED})
    assert online is True
    assert reachable is False
    assert status == "online_unreachable"
    online, reachable, status = classify_reachability({"is_online": 0, "is_reachable": 0, **MEASURED})
    assert status == "offline"


def test_pages_agree_on_ping_versus_console():
    # get_cached_weather est importé dans la fonction ; on coupe l'appel réseau.
    with patch("naica.analyze.line_weather.get_cached_weather", return_value={"links": []}):
        from naica.analyze.incident_correlation import correlate_incidents
        from api.rest import servers
        db.init_db()
        # La base de test est partagée par toute la session : d'autres tests y
        # laissent des équipements. On isole ce cas sur un site dédié.
        site = "RCH_PAGE"
        db.upsert_device({
            "hostname": "SRV_CONSOLE_KO", "ip": "10.66.0.1", "site": site,
            "role": "server", "is_online": 1, "is_reachable": 0, **MEASURED,
        })
        db.upsert_device({
            "hostname": "SRV_PING_KO", "ip": "10.66.0.2", "site": site,
            "role": "server", "is_online": 0, "is_reachable": 0, **MEASURED,
        })
        db.upsert_device({
            "hostname": "SRV_OK", "ip": "10.66.0.3", "site": site,
            "role": "server", "is_online": 1, "is_reachable": 1, **MEASURED,
        })
        try:
            report = correlate_incidents()
            inc = next(i for i in report["incidents"] if i["site"] == site)
            assert inc["offline"] == 1
            assert inc["console_down"] == 1
            assert inc["kind"] == "access_down"
            assert sum(i["offline"] for i in report["incidents"] if i["site"] == site) == 1
            assert sum(i["console_down"] for i in report["incidents"] if i["site"] == site) == 1

            by_name = {s["hostname"]: s for s in servers()["servers"]}
            assert by_name["SRV_CONSOLE_KO"]["status"] == "online_unreachable"
            assert by_name["SRV_CONSOLE_KO"]["is_online"] is True
            assert by_name["SRV_PING_KO"]["status"] == "offline"
            assert by_name["SRV_OK"]["status"] == "online_reachable"
        finally:
            for host in ("SRV_CONSOLE_KO", "SRV_PING_KO", "SRV_OK"):
                db.delete_device(host)
