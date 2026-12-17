"""
Unit & API tests for Module 6: Collecte & Analytique NetFlow / IPFIX Ciblée
(FortiGates + Catalyst 9200L).
"""

from datetime import datetime
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica.database import db
from naica.analyze.netflow_fortigate import (
    build_deployment_bundle,
    build_netflow_analytics,
    build_netflow_readiness,
    classify_device_netflow_capability,
    generate_exporter_config,
    get_collector_status,
    get_exporter_config_for_device,
)
from api.netflow_intel_routes import router as netflow_router
from api.rest import require_viewer


@pytest.fixture()
def isolated_devices_and_flows():
    """Populate isolated test DB with representative fleet hardware and clean flows table."""
    with db.get_conn() as conn:
        conn.execute("DELETE FROM flows")
        conn.commit()

    fleet = [
        {"hostname": "FGT-BONABERI", "ip": "10.68.0.254", "site": "Bonaberi", "model": "FortiGate-100F", "role": "firewall"},
        {"hostname": "FGT-YAOUNDE", "ip": "10.68.10.254", "site": "Yaounde", "model": "FG-60F", "role": "firewall"},
        {"hostname": "SW-CORE-9200L", "ip": "10.68.0.2", "site": "Bonaberi", "model": "C9200L-48P-4G", "role": "core"},
        {"hostname": "SW-DIST-9300", "ip": "10.68.0.3", "site": "Bonaberi", "model": "C9300-24T", "role": "distribution"},
        {"hostname": "SW-ACC-2960X", "ip": "10.68.0.11", "site": "Bonaberi", "model": "WS-C2960X-48FPS-L", "role": "access"},
        {"hostname": "SW-ACC-2960XR", "ip": "10.68.0.12", "site": "Bonaberi", "model": "WS-C2960XR-24TS-I", "role": "access"},
        {"hostname": "SW-LEG-3560G", "ip": "10.68.0.13", "site": "Bonaberi", "model": "WS-C3560G-24TS", "role": "distribution"},
        {"hostname": "SW-LEG-3750G", "ip": "10.68.0.14", "site": "Bonaberi", "model": "WS-C3750G-48TS", "role": "distribution"},
        {"hostname": "SW-ACC-2960", "ip": "10.68.0.20", "site": "Bonaberi", "model": "WS-C2960-24TT-L", "role": "access"},
        {"hostname": "SW-ACC-2960PLUS", "ip": "10.68.0.21", "site": "Bonaberi", "model": "WS-C2960+48PST-L", "role": "access"},
        {"hostname": "SW-ACC-2960S", "ip": "10.68.0.22", "site": "Bonaberi", "model": "WS-C2960S-24PS-L", "role": "access"},
        {"hostname": "SW-ACC-2960L", "ip": "10.68.0.23", "site": "Bonaberi", "model": "WS-C2960L-24PS-LL", "role": "access"},
    ]
    for d in fleet:
        db.upsert_device(d)

    yield fleet

    with db.get_conn() as conn:
        conn.execute("DELETE FROM flows")
        conn.commit()


def test_hardware_classification_matrix():
    fgt = classify_device_netflow_capability({"hostname": "FGT-DOUALA", "model": "FortiGate-100F", "role": "firewall"})
    assert fgt["tier"] == "SUPPORTED_HARDWARE_ASIC"
    assert fgt["recommended"] is True
    assert fgt["platform"] == "fortigate"

    c9200 = classify_device_netflow_capability({"hostname": "SW-01", "model": "C9200L-48P-4G", "role": "access"})
    assert c9200["tier"] == "SUPPORTED_HARDWARE_ASIC"
    assert c9200["recommended"] is True
    assert c9200["platform"] == "cisco_ios_xe_fnf"

    c9300 = classify_device_netflow_capability({"hostname": "SW-02", "model": "C9300-48U", "role": "core"})
    assert c9300["tier"] == "SUPPORTED_HARDWARE_ASIC"
    assert c9300["recommended"] is True

    c2960x = classify_device_netflow_capability({"hostname": "SW-03", "model": "WS-C2960X-48TS-L", "role": "access"})
    assert c2960x["tier"] == "PARTIAL_NETFLOW_LITE"
    assert c2960x["recommended"] is False

    c3560 = classify_device_netflow_capability({"hostname": "SW-04", "model": "WS-C3560G-24TS", "role": "distribution"})
    assert c3560["tier"] == "RISKY_SOFTWARE_CPU"
    assert c3560["recommended"] is False

    c3750 = classify_device_netflow_capability({"hostname": "SW-05", "model": "WS-C3750G-24PS", "role": "distribution"})
    assert c3750["tier"] == "RISKY_SOFTWARE_CPU"
    assert c3750["recommended"] is False

    for model in ("WS-C2960-24TT-L", "WS-C2960+48TC-L", "WS-C2960S-48LPS-L", "WS-C2960L-24TS-LL"):
        c2960 = classify_device_netflow_capability({"hostname": "SW-L2", "model": model, "role": "access"})
        assert c2960["tier"] == "UNSUPPORTED_HARDWARE", f"Failed for {model}"
        assert c2960["recommended"] is False


def test_exporter_cli_config_generation():
    fgt_cfg = generate_exporter_config(
        {"hostname": "FGT-BONABERI", "ip": "10.68.0.254", "site": "Bonaberi", "model": "FortiGate-100F", "role": "firewall"},
        collector_ip="10.68.0.10",
        collector_port=2055,
    )
    assert fgt_cfg["supported"] is True
    assert fgt_cfg["syntax"] == "fortios"
    assert "config system netflow" in fgt_cfg["cli_config"]
    assert "set collector-ip 10.68.0.10" in fgt_cfg["cli_config"]
    assert "set collector-port 2055" in fgt_cfg["cli_config"]

    c9200_cfg = generate_exporter_config(
        {"hostname": "SW-CORE-9200L", "ip": "10.68.0.2", "site": "Bonaberi", "model": "C9200L-48P-4G", "role": "core"},
        collector_ip="10.68.0.10",
        collector_port=2055,
    )
    assert c9200_cfg["supported"] is True
    assert c9200_cfg["syntax"] == "ios-xe"
    assert "flow record NAICA-FLOW-RECORD" in c9200_cfg["cli_config"]
    assert "flow exporter NAICA-EXPORTER" in c9200_cfg["cli_config"]
    assert "flow monitor NAICA-FLOW-MONITOR" in c9200_cfg["cli_config"]
    assert "destination 10.68.0.10" in c9200_cfg["cli_config"]
    assert "transport udp 2055" in c9200_cfg["cli_config"]

    unsupported_cfg = generate_exporter_config(
        {"hostname": "SW-ACC-2960", "ip": "10.68.0.20", "site": "Bonaberi", "model": "WS-C2960-24TT-L", "role": "access"},
    )
    assert unsupported_cfg["supported"] is False
    assert unsupported_cfg["cli_config"] is None


def test_build_netflow_readiness(isolated_devices_and_flows):
    res = build_netflow_readiness(collector_ip="10.68.0.10", collector_port=2055)
    s = res["summary"]
    assert s["total_devices"] >= 12
    assert s["supported_asic_count"] >= 4
    assert s["fortigate_count"] >= 2
    assert s["catalyst_9k_count"] >= 2
    assert s["partial_count"] >= 2
    assert s["risky_cpu_count"] >= 2
    assert s["unsupported_count"] >= 4

    by_host = {d["hostname"]: d for d in res["devices"]}
    assert by_host["FGT-BONABERI"]["tier"] == "SUPPORTED_HARDWARE_ASIC"
    assert by_host["FGT-BONABERI"]["recommended"] is True
    assert "config system netflow" in by_host["FGT-BONABERI"]["cli_config"]

    assert by_host["SW-CORE-9200L"]["tier"] == "SUPPORTED_HARDWARE_ASIC"
    assert "flow monitor" in by_host["SW-CORE-9200L"]["cli_config"]

    assert by_host["SW-ACC-2960X"]["tier"] == "PARTIAL_NETFLOW_LITE"
    assert by_host["SW-LEG-3560G"]["tier"] == "RISKY_SOFTWARE_CPU"
    assert by_host["SW-ACC-2960"]["tier"] == "UNSUPPORTED_HARDWARE"


def test_strict_naica_truth_no_flows(isolated_devices_and_flows):
    """When flows table has 0 rows, must return NO_FLOWS_COLLECTED and never invent traffic."""
    res = build_netflow_analytics(hours=24, collector_ip="10.68.0.10", collector_port=2055)
    assert res["status"] == "NO_FLOWS_COLLECTED"
    assert res["has_data"] is False
    assert res["summary"]["total_flows"] == 0
    assert res["summary"]["total_bytes"] == 0
    assert res["top_talkers"] == []
    assert res["top_destinations"] == []
    assert res["app_breakdown"] == []
    assert res["anomalies"] == []


def test_netflow_analytics_with_real_flows_and_anomalies(isolated_devices_and_flows):
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sample_flows = [
        # Heavy external exfiltration from internal host 10.68.1.50 -> 185.220.101.4 (150 MB HTTPS)
        (now_str, "10.68.0.254", "10.68.1.50", "185.220.101.4", 54321, 443, 6, "HTTPS", 150 * 1024 * 1024, 120000),
        # Internal SMB traffic
        (now_str, "10.68.0.254", "10.68.1.51", "10.68.0.100", 51111, 445, 6, "SMB", 20 * 1024 * 1024, 18000),
        # Internal RDP traffic
        (now_str, "10.68.0.2", "10.68.1.52", "10.68.0.101", 52222, 3389, 6, "RDP", 5 * 1024 * 1024, 6000),
        # VoIP/SIP traffic
        (now_str, "10.68.0.2", "10.68.2.10", "10.68.2.1", 5060, 5060, 17, "SIP-VoIP", 2 * 1024 * 1024, 4000),
        # ERP / SQL traffic
        (now_str, "10.68.0.254", "10.68.1.51", "10.68.0.105", 53333, 1433, 6, "MS-SQL", 10 * 1024 * 1024, 9000),
        # Suspicious high-volume DNS (12 MB) -> triggers DNS_VOLUME_ANOMALY
        (now_str, "10.68.0.254", "10.68.1.60", "8.8.8.8", 60001, 53, 17, "DNS", 12 * 1024 * 1024, 25000),
    ]
    with db.get_conn() as conn:
        conn.executemany(
            """
            INSERT INTO flows (collected_at, exporter_ip, src_ip, dst_ip, src_port, dst_port, protocol, app, bytes, packets)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_flows,
        )
        conn.commit()

    res = build_netflow_analytics(hours=24, collector_ip="10.68.0.10", collector_port=2055)
    assert res["status"] == "OK"
    assert res["has_data"] is True
    assert res["summary"]["total_flows"] == 6
    assert res["summary"]["active_exporters"] == 2
    assert res["summary"]["unique_talkers"] == 5

    # Top talker must be 10.68.1.50
    assert res["top_talkers"][0]["src_ip"] == "10.68.1.50"
    assert res["top_talkers"][0]["top_app"] == "HTTP/HTTPS"

    # Top destination must be external 185.220.101.4
    assert res["top_destinations"][0]["dst_ip"] == "185.220.101.4"
    assert res["top_destinations"][0]["is_external"] is True

    # Application categories present
    cats = {a["category"] for a in res["app_breakdown"]}
    assert {"HTTP/HTTPS", "SMB", "RDP", "VoIP/SIP", "ERP", "DNS"}.issubset(cats)

    # Anomalies detected: external exfiltration + volume dominance + DNS volume
    anomaly_types = {a["type"] for a in res["anomalies"]}
    assert "EXTERNAL_EXFILTRATION_RISK" in anomaly_types
    assert "DNS_VOLUME_ANOMALY" in anomaly_types


def test_netflow_api_routes(isolated_devices_and_flows):
    test_app = FastAPI()
    test_app.include_router(netflow_router)
    test_app.dependency_overrides[require_viewer] = lambda: {"username": "tester", "role": "viewer"}

    client = TestClient(test_app)

    r_ready = client.get("/api/v1/netflow/readiness")
    assert r_ready.status_code == 200
    body_ready = r_ready.json()
    assert body_ready["summary"]["supported_asic_count"] >= 4

    r_analytics = client.get("/api/v1/netflow/analytics?hours=24")
    assert r_analytics.status_code == 200
    body_analytics = r_analytics.json()
    assert body_analytics["status"] == "NO_FLOWS_COLLECTED"
    assert body_analytics["has_data"] is False

    r_cfg = client.get("/api/v1/netflow/exporter-config/FGT-BONABERI")
    assert r_cfg.status_code == 200
    assert "config system netflow" in r_cfg.json()["cli_config"]

    r_404 = client.get("/api/v1/netflow/exporter-config/DOES-NOT-EXIST")
    assert r_404.status_code == 404

    r_status = client.get("/api/v1/netflow/collector-status?collector_ip=10.68.0.10&collector_port=2055")
    assert r_status.status_code == 200
    body_status = r_status.json()
    assert body_status["collector_ip"] == "10.68.0.10"
    assert body_status["collector_port"] == 2055
    assert body_status["flows_total"] == 0
    assert body_status["active_exporters"] == []
    assert body_status["latest_flow_at"] is None
    assert isinstance(body_status["listening_or_bound"], bool)
    assert body_status["status"] == "WAITING_FOR_EXPORTERS"

    r_bundle = client.get("/api/v1/netflow/bundle-script?collector_ip=10.68.0.55&collector_port=9995")
    assert r_bundle.status_code == 200
    body_bundle = r_bundle.json()
    assert body_bundle["collector_ip"] == "10.68.0.55"
    assert body_bundle["collector_port"] == 9995
    assert body_bundle["included_count"] >= 4
    assert body_bundle["excluded_count"] >= 8
    assert "set collector-ip 10.68.0.55" in body_bundle["bundle_text"]
    assert "set collector-port 9995" in body_bundle["bundle_text"]
    assert "destination 10.68.0.55" in body_bundle["bundle_text"]
    assert "transport udp 9995" in body_bundle["bundle_text"]


def test_get_collector_status_waiting_and_receiving(isolated_devices_and_flows):
    st_empty = get_collector_status(collector_ip="10.68.0.10", collector_port=2055)
    assert st_empty["status"] == "WAITING_FOR_EXPORTERS"
    assert st_empty["flows_total"] == 0
    assert st_empty["active_exporters"] == []
    assert st_empty["latest_flow_at"] is None
    assert isinstance(st_empty["listening_or_bound"], bool)

    ts1 = "2026-11-25 10:00:00"
    ts2 = "2026-11-25 10:15:30"
    with db.get_conn() as conn:
        conn.executemany(
            """
            INSERT INTO flows (collected_at, exporter_ip, src_ip, dst_ip, src_port, dst_port, protocol, app, bytes, packets)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (ts1, "10.68.0.254", "10.68.1.10", "8.8.8.8", 50000, 53, 17, "DNS", 1024, 4),
                (ts2, "10.68.0.2", "10.68.1.20", "10.68.0.100", 50001, 445, 6, "SMB", 20480, 30),
                (ts2, "10.68.0.254", "10.68.1.11", "1.1.1.1", 50002, 443, 6, "HTTPS", 4096, 10),
            ],
        )
        conn.commit()

    st_active = get_collector_status(collector_ip="10.68.0.10", collector_port=2055)
    assert st_active["status"] == "RECEIVING_FLOWS"
    assert st_active["flows_total"] == 3
    assert st_active["active_exporters"] == ["10.68.0.2", "10.68.0.254"]
    assert st_active["latest_flow_at"] == ts2
    assert isinstance(st_active["listening_or_bound"], bool)


def test_build_deployment_bundle_includes_asic_and_excludes_legacy(isolated_devices_and_flows):
    bundle = build_deployment_bundle(collector_ip="10.68.0.77", collector_port=2055)
    assert bundle["collector_ip"] == "10.68.0.77"
    assert bundle["collector_port"] == 2055
    assert bundle["included_count"] >= 4
    assert bundle["fortigate_count"] >= 2
    assert bundle["catalyst_9k_count"] >= 2
    assert bundle["excluded_count"] >= 8
    assert bundle["filename"].endswith(".txt")

    included_hosts = {d["hostname"] for d in bundle["included_devices"]}
    assert "FGT-BONABERI" in included_hosts
    assert "FGT-YAOUNDE" in included_hosts
    assert "SW-CORE-9200L" in included_hosts
    assert "SW-DIST-9300" in included_hosts
    assert "SW-ACC-2960" not in included_hosts
    assert "SW-LEG-3560G" not in included_hosts
    assert "SW-ACC-2960X" not in included_hosts

    txt = bundle["bundle_text"]
    assert "FGT-BONABERI" in txt
    assert "SW-CORE-9200L" in txt
    assert "set collector-ip 10.68.0.77" in txt
    assert "destination 10.68.0.77" in txt
    assert "2960" in txt
    assert "3560" in txt
    assert "2960" in bundle["exclusion_summary"]
    assert "3560" in bundle["exclusion_summary"]
