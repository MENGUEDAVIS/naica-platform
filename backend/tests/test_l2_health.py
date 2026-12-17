"""Tests unitaires pour la détection L2/STP, erreurs CLI et pertes ICMP partielles."""
import json
from unittest.mock import patch

from naica.analyze.l2_health import analyze_device_l2_health, run_l2_health_analysis
from naica.collect.ping_checker import ping_all_devices
from naica.database import db


def test_detects_uplinkfast_and_blocked_portchannel_on_core():
    dev = {"id": 1, "hostname": "CMACADLANET2", "role": "core"}
    latest = {
        "running_config": "hostname CMACADLANET2\nspanning-tree mode pvst\nspanning-tree uplinkfast\n",
        "extra_shows": json.dumps({
            "show_stp_active": "Gi0/28           Root FWD 3004      128.28   P2p\nPo1              Altn BLK 3004      128.56   P2p\n",
            "show_stp_tcn": "  Number of topology changes 14843 last change occurred 01:54:36 ago\n",
        }),
    }
    alerts = analyze_device_l2_health(dev, latest)
    types = {a["alert_type"] for a in alerts}
    assert "stp_uplinkfast_core" in types
    assert "stp_port_blocked" in types
    assert "stp_tcn_storm" in types


def test_detects_non_core_root_bridge_and_outdiscards_and_fcs():
    dev = {"id": 2, "hostname": "CM0401PoE04", "role": "poe"}
    latest = {
        "running_config": "hostname CM0401PoE04\nspanning-tree mode rapid-pvst\n",
        "extra_shows": json.dumps({
            "show_stp_root": (
                "VLAN0001         32769 0008.32b7.6500         0    2   20  15\n"
                "VLAN0006         32774 0008.32b7.6500         0    2   20  15\n"
                "VLAN0007         32768 2cab.ebc4.bfd1      3054    2   20  15  Gi1/0/24\n"
            ),
            "show_int_errors": (
                "Port        Align-Err     FCS-Err    Xmit-Err     Rcv-Err  UnderSize  OutDiscards\n"
                "Gi1/0/24            0           0           0           0          0    513518875\n"
                "Fa0/20             39      112677           0      338534          0           94\n"
                "Port      Single-Col  Multi-Col   Late-Col  Excess-Col  Carri-Sen      Runts     Giants\n"
                "Gi1/0/24           0          0          0           0          0          0          0\n"
            ),
        }),
    }
    alerts = analyze_device_l2_health(dev, latest)
    by_type = {a["alert_type"]: a for a in alerts}
    assert "stp_root_mismatch" in by_type
    assert "2 VLAN(s)" in by_type["stp_root_mismatch"]["title"]
    assert "interface_errors_cli" in by_type
    assert by_type["interface_errors_cli"]["severity"] == "CRITIQUE"
    assert "Gi1/0/24" in by_type["interface_errors_cli"]["description"]
    assert "Fa0/20" in by_type["interface_errors_cli"]["description"]


def test_no_false_positives_when_shows_missing_or_healthy():
    dev = {"id": 3, "hostname": "HEALTHY-CORE", "role": "core"}
    latest = {
        "running_config": "hostname HEALTHY-CORE\nspanning-tree mode rapid-pvst\nspanning-tree vlan 1-4094 priority 4096\n",
        "extra_shows": json.dumps({
            "show_stp_root": "VLAN0001  4097 aabb.ccdd.eeff  0  2  20  15\n",
            "show_stp_active": "Po1  Desg FWD 4  128.56  P2p\n",
            "show_stp_tcn": "  Number of topology changes 12 last change occurred 5d02h ago\n",
            "show_int_errors": "Port Align-Err FCS-Err Xmit-Err Rcv-Err UnderSize OutDiscards\nGi0/1 0 0 0 0 0 0\n",
        }),
    }
    assert analyze_device_l2_health(dev, latest) == []


def _raw_alerts(device_id: int, alert_type: str):
    with db.get_conn() as c:
        return [
            dict(r) for r in c.execute(
                "SELECT * FROM alerts WHERE device_id=? AND alert_type=? AND is_acked=0",
                (device_id, alert_type),
            ).fetchall()
        ]


def test_run_l2_health_analysis_persists_alerts_in_db():
    did = db.upsert_device({"hostname": "L2-TEST-CORE", "ip": "10.99.0.1", "site": "L2_TEST", "role": "core"})
    db.insert_config(did, "hostname L2-TEST-CORE\nspanning-tree uplinkfast\n", "", "", "", "", extra_shows={})
    res = run_l2_health_analysis(device_id=did)
    assert res["devices_checked"] == 1
    assert res["alerts_raised"] == 1
    alerts = _raw_alerts(did, "stp_uplinkfast_core")
    assert len(alerts) == 1


def test_ping_all_devices_alerts_on_partial_loss():
    did = db.upsert_device({"hostname": "LOSS-SW", "ip": "10.99.0.2", "site": "L2_PING_TEST", "role": "access"})
    with patch("naica.collect.ping_checker.ping_ip", return_value={"up": True, "latency_ms": 25.0, "loss_pct": 40.0}):
        res = ping_all_devices(site="L2_PING_TEST")
    assert res["with_loss"] == 1
    assert res["results"][0]["loss_pct"] == 40.0
    alerts = _raw_alerts(did, "icmp_packet_loss")
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HAUTE"
