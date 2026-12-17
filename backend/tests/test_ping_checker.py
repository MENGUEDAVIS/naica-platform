"""
Tests pour la vérification de disponibilité par ping ICMP
et la distinction entre "En ligne (injoignable)" et "Hors ligne".
"""

from unittest.mock import patch

from naica.collect.ping_checker import ping_ip, ping_device, ping_all_devices
from naica.database import db


def test_ping_ip_mocked_success():
    with patch("naica.collect.ping_checker._ping", return_value={"up": True, "latency_ms": 3.5, "loss_pct": 0.0}):
        res = ping_ip("10.68.0.252")
        assert res["up"] is True
        assert res["latency_ms"] == 3.5


def test_ping_ip_mocked_failure():
    with patch("naica.collect.ping_checker._ping", return_value={"up": False, "latency_ms": None, "loss_pct": 100.0}):
        res = ping_ip("10.255.255.255")
        assert res["up"] is False
        assert res["latency_ms"] is None


def test_ping_device_updates_db():
    hostname = "SW-TEST-PING"
    db.upsert_device({
        "hostname": hostname,
        "site": "Douala",
        "ip": "10.68.1.10",
        "role": "access",
    })
    # Marquer non joignable console
    db.mark_device_unreachable(hostname)

    # Simuler ping réussi (équipement en ligne mais console injoignable)
    with patch("naica.collect.ping_checker._ping", return_value={"up": True, "latency_ms": 4.2, "loss_pct": 0.0}):
        res = ping_device(hostname)
        assert res["ok"] is True
        assert res["is_online"] is True
        assert res["latency_ms"] == 4.2

    # Vérifier l'état en base
    row = db.get_device_by_hostname(hostname)
    assert row is not None
    assert row["is_online"] == 1
    assert row["is_reachable"] == 0
    assert row["ping_latency_ms"] == 4.2

    # Simuler ping échoué (équipement hors ligne)
    with patch("naica.collect.ping_checker._ping", return_value={"up": False, "latency_ms": None, "loss_pct": 100.0}):
        res = ping_device(hostname)
        assert res["ok"] is True
        assert res["is_online"] is False
        assert res["latency_ms"] is None

    row = db.get_device_by_hostname(hostname)
    assert row["is_online"] == 0
    assert row["ping_latency_ms"] is None


def test_ping_all_devices():
    db.upsert_device({"hostname": "SW-ALL-1", "site": "TestSite", "ip": "10.10.1.1", "role": "access"})
    db.upsert_device({"hostname": "SW-ALL-2", "site": "TestSite", "ip": "10.10.1.2", "role": "access"})

    def mock_ping(ip, count=2, timeout_ms=800):
        if ip == "10.10.1.1":
            return {"up": True, "latency_ms": 5.0, "loss_pct": 0.0}
        return {"up": False, "latency_ms": None, "loss_pct": 100.0}

    with patch("naica.collect.ping_checker._ping", side_effect=mock_ping):
        summary = ping_all_devices(site="TestSite")
        assert summary["total"] == 2
        assert summary["online"] == 1
        assert summary["offline"] == 1

    row1 = db.get_device_by_hostname("SW-ALL-1")
    row2 = db.get_device_by_hostname("SW-ALL-2")
    assert row1["is_online"] == 1
    assert row2["is_online"] == 0


def test_stats_distinction():
    # Créer un device en ligne & joignable
    db.upsert_device({"hostname": "DEV-UP-REACH", "site": "S1", "ip": "10.0.0.1"})
    db.mark_device_reachable("DEV-UP-REACH")

    # Créer un device en ligne & injoignable (ping OK, console KO)
    db.upsert_device({"hostname": "DEV-UP-UNREACH", "site": "S1", "ip": "10.0.0.2"})
    db.mark_device_unreachable("DEV-UP-UNREACH")
    db.set_device_ping_result("DEV-UP-UNREACH", is_online=True, latency_ms=6.0)

    # Créer un device hors ligne (ping KO, console KO)
    db.upsert_device({"hostname": "DEV-DOWN", "site": "S1", "ip": "10.0.0.3"})
    db.mark_device_unreachable("DEV-DOWN")
    db.set_device_ping_result("DEV-DOWN", is_online=False, latency_ms=None)

    stats = db.get_global_stats()
    assert stats["online"] >= 2
    assert stats["offline"] >= 1
    assert stats["online_unreachable"] >= 1
