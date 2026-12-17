"""
Unit & API tests for Chantier B: Windows & Linux Server SNMP Poller (HOST-RESOURCES-MIB).
"""

from typing import Any, Dict, List, Tuple
from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from api.rest import require_operator, require_viewer
from api.server_snmp_routes import router as server_snmp_router
from naica.collect import snmp_poller
from naica.database import db


# ---------------- Pure parser tests ----------------


def test_compute_host_cpu_pct_averages_valid_cores():
    loads = {
        "1.3.6.1.2.1.25.3.3.1.2.1": "10",
        "1.3.6.1.2.1.25.3.3.1.2.2": "20",
        "1.3.6.1.2.1.25.3.3.1.2.3": 35,
        "1.3.6.1.2.1.25.3.3.1.2.4": "40",
    }
    assert snmp_poller.compute_host_cpu_pct(loads) == 26.2


def test_compute_host_cpu_pct_ignores_invalid_and_empty():
    assert snmp_poller.compute_host_cpu_pct({}) is None
    assert snmp_poller.compute_host_cpu_pct({"1": "N/A", "2": "-5", "3": "150", "4": None}) is None
    assert snmp_poller.compute_host_cpu_pct({"1": "12", "2": "bad", "3": "18"}) == 15.0


def test_compute_host_storage_windows_server():
    gib = 1024 ** 3
    types = {
        "1.3.6.1.2.1.25.2.3.1.2.1": "1.3.6.1.2.1.25.2.1.4",  # hrStorageFixedDisk
        "1.3.6.1.2.1.25.2.3.1.2.2": "1.3.6.1.2.1.25.2.1.1",  # hrStorageOther (fallback by D:\)
        "1.3.6.1.2.1.25.2.3.1.2.3": "1.3.6.1.2.1.25.2.1.3",  # hrStorageVirtualMemory
        "1.3.6.1.2.1.25.2.3.1.2.4": "1.3.6.1.2.1.25.2.1.2",  # hrStorageRam
    }
    descrs = {
        "1.3.6.1.2.1.25.2.3.1.3.1": r"C:\ Label:OS  Serial Number 1a2b3c4d",
        "1.3.6.1.2.1.25.2.3.1.3.2": r"D:\ Label:Data",
        "1.3.6.1.2.1.25.2.3.1.3.3": "Virtual Memory",
        "1.3.6.1.2.1.25.2.3.1.3.4": "Physical Memory",
    }
    units = {
        "1": "4096",
        "2": "4096",
        "3": "65536",
        "4": "65536",
    }
    sizes = {
        "1": str((100 * gib) // 4096),
        "2": str((200 * gib) // 4096),
        "3": str((32 * gib) // 65536),
        "4": str((16 * gib) // 65536),
    }
    useds = {
        "1": str((45 * gib) // 4096),
        "2": str((150 * gib) // 4096),
        "3": str((10 * gib) // 65536),
        "4": str((12 * gib) // 65536),
    }

    res = snmp_poller.compute_host_storage(types, descrs, units, sizes, useds)

    assert res["mem_total_gb"] == 16.0
    assert res["mem_used_gb"] == 12.0
    assert res["mem_pct"] == 75.0
    assert len(res["disks"]) == 2
    assert res["disks"][0] == {
        "mount": r"C:\ Label:OS  Serial Number 1a2b3c4d",
        "total_gb": 100.0,
        "used_gb": 45.0,
        "used_pct": 45.0,
    }
    assert res["disks"][1] == {
        "mount": r"D:\ Label:Data",
        "total_gb": 200.0,
        "used_gb": 150.0,
        "used_pct": 75.0,
    }


def test_compute_host_storage_linux_server():
    gib = 1024 ** 3
    types = {
        "1": "1.3.6.1.2.1.25.2.1.2",  # Real memory
        "2": "1.3.6.1.2.1.25.2.1.2",  # Memory buffers (should NOT beat Real memory)
        "3": "1.3.6.1.2.1.25.2.1.3",  # Swap space
        "31": "1.3.6.1.2.1.25.2.1.4",  # /
        "32": "1.3.6.1.2.1.25.2.1.4",  # /var
    }
    descrs = {
        "1": "Real memory",
        "2": "Memory buffers",
        "3": "Swap space",
        "31": "/",
        "32": "/var",
    }
    units = {"1": "1024", "2": "1024", "3": "1024", "31": "4096", "32": "4096"}
    sizes = {
        "1": str((8 * gib) // 1024),
        "2": str((1 * gib) // 1024),
        "3": str((4 * gib) // 1024),
        "31": str((50 * gib) // 4096),
        "32": str((100 * gib) // 4096),
    }
    useds = {
        "1": str((2 * gib) // 1024),
        "2": str((1 * gib) // 1024),
        "3": "0",
        "31": str((25 * gib) // 4096),
        "32": str((80 * gib) // 4096),
    }

    res = snmp_poller.compute_host_storage(types, descrs, units, sizes, useds)

    assert res["mem_total_gb"] == 8.0
    assert res["mem_used_gb"] == 2.0
    assert res["mem_pct"] == 25.0
    assert res["disks"] == [
        {"mount": "/", "total_gb": 50.0, "used_gb": 25.0, "used_pct": 50.0},
        {"mount": "/var", "total_gb": 100.0, "used_gb": 80.0, "used_pct": 80.0},
    ]


def test_compute_host_storage_empty():
    res = snmp_poller.compute_host_storage({}, {}, {}, {}, {})
    assert res == {
        "mem_pct": None,
        "mem_total_gb": None,
        "mem_used_gb": None,
        "disks": [],
    }


# ---------------- Mocked probe_server_snmp tests ----------------


def test_probe_server_snmp_success(monkeypatch):
    gib = 1024 ** 3

    async def fake_async_get(ip, community, oids, port=161, timeout=5, retries=2):
        assert ip == "10.68.0.15"
        assert community == "naica-ro"
        assert port == 161
        assert snmp_poller.OIDS["sysName"] in oids
        return {
            snmp_poller.OIDS["sysDescr"]: "Hardware: Intel64 Family 6 - Software: Windows Version 6.3 (Build 17763)",
            snmp_poller.OIDS["sysUpTime"]: "8640050",  # 86400.50 seconds -> 86400
            snmp_poller.OIDS["sysName"]: "SRV-AD-01.corp.local",
        }

    walk_data: Dict[str, List[Tuple[str, str]]] = {
        snmp_poller.OIDS["hrProcessorLoad"]: [
            ("1.3.6.1.2.1.25.3.3.1.2.1", "20"),
            ("1.3.6.1.2.1.25.3.3.1.2.2", "30"),
        ],
        snmp_poller.OIDS["hrStorageType"]: [
            ("1.3.6.1.2.1.25.2.3.1.2.1", "1.3.6.1.2.1.25.2.1.4"),
            ("1.3.6.1.2.1.25.2.3.1.2.2", "1.3.6.1.2.1.25.2.1.2"),
        ],
        snmp_poller.OIDS["hrStorageDescr"]: [
            ("1.3.6.1.2.1.25.2.3.1.3.1", r"C:\ Label:System"),
            ("1.3.6.1.2.1.25.2.3.1.3.2", "Physical Memory"),
        ],
        snmp_poller.OIDS["hrStorageAllocationUnits"]: [
            ("1.3.6.1.2.1.25.2.3.1.4.1", "4096"),
            ("1.3.6.1.2.1.25.2.3.1.4.2", "65536"),
        ],
        snmp_poller.OIDS["hrStorageSize"]: [
            ("1.3.6.1.2.1.25.2.3.1.5.1", str((100 * gib) // 4096)),
            ("1.3.6.1.2.1.25.2.3.1.5.2", str((16 * gib) // 65536)),
        ],
        snmp_poller.OIDS["hrStorageUsed"]: [
            ("1.3.6.1.2.1.25.2.3.1.6.1", str((60 * gib) // 4096)),
            ("1.3.6.1.2.1.25.2.3.1.6.2", str((8 * gib) // 65536)),
        ],
        snmp_poller.OIDS["ifDescr"]: [
            ("1.3.6.1.2.1.2.2.1.2.1", "Ethernet0"),
            ("1.3.6.1.2.1.2.2.1.2.2", "Ethernet1"),
        ],
        snmp_poller.OIDS["ifOperStatus"]: [
            ("1.3.6.1.2.1.2.2.1.8.1", "1"),
            ("1.3.6.1.2.1.2.2.1.8.2", "2"),
        ],
    }

    async def fake_async_walk(ip, community, base_oid, port=161, timeout=8, retries=2, max_rows=256):
        return walk_data.get(base_oid, [])

    monkeypatch.setattr(snmp_poller, "_async_get", fake_async_get)
    monkeypatch.setattr(snmp_poller, "_async_walk", fake_async_walk)

    res = snmp_poller.probe_server_snmp("10.68.0.15", community="naica-ro")
    assert res["ok"] is True
    assert res["ip"] == "10.68.0.15"
    assert "Windows" in res["sys_descr"]
    assert res["sys_name"] == "SRV-AD-01.corp.local"
    assert res["uptime_sec"] == 86400
    assert res["cpu_pct"] == 25.0
    assert res["mem_pct"] == 50.0
    assert res["mem_total_gb"] == 16.0
    assert res["mem_used_gb"] == 8.0
    assert len(res["disks"]) == 1
    assert res["disks"][0]["mount"] == r"C:\ Label:System"
    assert res["disks"][0]["used_pct"] == 60.0
    assert res["interfaces"] == [
        {"name": "Ethernet0", "oper_status": "up"},
        {"name": "Ethernet1", "oper_status": "down"},
    ]
    assert res["error"] is None


def test_probe_server_snmp_no_response(monkeypatch):
    async def empty_get(*args, **kwargs):
        return {}

    async def empty_walk(*args, **kwargs):
        return []

    monkeypatch.setattr(snmp_poller, "_async_get", empty_get)
    monkeypatch.setattr(snmp_poller, "_async_walk", empty_walk)

    res = snmp_poller.probe_server_snmp("10.68.0.99", community="public")
    assert res["ok"] is False
    assert res["error"] is not None
    assert res["sys_name"] is None
    assert res["cpu_pct"] is None
    assert res["mem_pct"] is None
    assert res["disks"] == []


# ---------------- poll_device integration tests ----------------


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "snmp_test.db")
    db.init_db()
    return db


def test_poll_device_server_role_uses_host_resources(isolated_db, monkeypatch):
    dev_id = isolated_db.upsert_device({
        "hostname": "SRV-WIN-01",
        "ip": "10.68.0.15",
        "site": "SIEGE",
        "role": "server",
    })

    monkeypatch.setattr(snmp_poller, "_get_interface_metrics", lambda ip, comm: [])

    async def fake_host_poll(ip, community, port=161):
        return {
            "ok": True,
            "ip": ip,
            "sys_descr": "Windows Server 2019",
            "uptime_sec": 3600,
            "cpu_pct": 33.5,
            "mem_pct": 64.2,
            "mem_total_gb": 16.0,
            "mem_used_gb": 10.27,
            "disks": [],
            "interfaces": [],
            "error": None,
        }

    monkeypatch.setattr(snmp_poller, "poll_server_host_resources", fake_host_poll)

    inserted = snmp_poller.poll_device({
        "hostname": "SRV-WIN-01",
        "ip": "10.68.0.15",
        "role": "server",
        "snmp_enabled": True,
        "snmp_community": "public",
    })

    assert inserted == 1
    rows = isolated_db.get_recent_snmp_metrics(dev_id, hours=1)
    assert len(rows) == 1
    assert rows[0]["interface_name"] == "System"
    assert rows[0]["cpu_pct"] == 33.5
    assert rows[0]["mem_pct"] == 64.2


def test_poll_device_fallback_when_cisco_oids_none_and_sysdescr_ok(isolated_db, monkeypatch):
    dev_id = isolated_db.upsert_device({
        "hostname": "SRV-LINUX-01",
        "ip": "10.68.0.20",
        "site": "SIEGE",
        "role": "appliance",
    })

    monkeypatch.setattr(snmp_poller, "_get_interface_metrics", lambda ip, comm: [])
    monkeypatch.setattr(snmp_poller, "_get_cpu_mem", lambda ip, comm: (None, None))
    monkeypatch.setattr(
        snmp_poller,
        "_snmp_get",
        lambda ip, comm, oids, port=161: {snmp_poller.OIDS["sysDescr"]: "Linux srv-linux-01 5.15"},
    )

    async def fake_host_poll(ip, community, port=161):
        return {
            "ok": True,
            "ip": ip,
            "sys_descr": "Linux srv-linux-01 5.15",
            "uptime_sec": 7200,
            "cpu_pct": 14.0,
            "mem_pct": 42.5,
            "mem_total_gb": 8.0,
            "mem_used_gb": 3.4,
            "disks": [],
            "interfaces": [],
            "error": None,
        }

    monkeypatch.setattr(snmp_poller, "poll_server_host_resources", fake_host_poll)

    inserted = snmp_poller.poll_device({
        "hostname": "SRV-LINUX-01",
        "ip": "10.68.0.20",
        "role": "appliance",
        "snmp_enabled": True,
        "snmp_community": "public",
    })

    assert inserted == 1
    rows = isolated_db.get_recent_snmp_metrics(dev_id, hours=1)
    assert rows[0]["cpu_pct"] == 14.0
    assert rows[0]["mem_pct"] == 42.5


def test_poll_device_cisco_switch_unchanged(isolated_db, monkeypatch):
    dev_id = isolated_db.upsert_device({
        "hostname": "SW-CORE-01",
        "ip": "10.68.0.1",
        "site": "SIEGE",
        "role": "core",
    })

    monkeypatch.setattr(snmp_poller, "_get_interface_metrics", lambda ip, comm: [])
    monkeypatch.setattr(snmp_poller, "_get_cpu_mem", lambda ip, comm: (19.0, 51.3))

    def should_not_be_called(*args, **kwargs):
        raise AssertionError("poll_server_host_resources should not be called for healthy Cisco switch")

    monkeypatch.setattr(snmp_poller, "poll_server_host_resources", should_not_be_called)

    inserted = snmp_poller.poll_device({
        "hostname": "SW-CORE-01",
        "ip": "10.68.0.1",
        "role": "core",
        "snmp_enabled": True,
        "snmp_community": "cisco-ro",
    })

    assert inserted == 1
    rows = isolated_db.get_recent_snmp_metrics(dev_id, hours=1)
    assert rows[0]["cpu_pct"] == 19.0
    assert rows[0]["mem_pct"] == 51.3


# ---------------- REST API endpoint tests ----------------


def _make_client(with_operator: bool = True, with_viewer: bool = True) -> TestClient:
    app = FastAPI()
    app.include_router(server_snmp_router)
    if with_operator:
        app.dependency_overrides[require_operator] = lambda: {"username": "ops", "role": "operator"}
    if with_viewer:
        app.dependency_overrides[require_viewer] = lambda: {"username": "viewer", "role": "viewer"}
    return TestClient(app)


def test_api_probe_requires_operator_auth():
    client = _make_client(with_operator=False)
    resp = client.post("/api/v1/servers/snmp/probe", json={"ip": "10.68.0.15"})
    assert resp.status_code == 401


def test_api_probe_endpoint_returns_live_metrics(monkeypatch):
    sample: Dict[str, Any] = {
        "ok": True,
        "ip": "10.68.0.15",
        "sys_descr": "Windows Server 2019 Standard",
        "uptime_sec": 123456,
        "cpu_pct": 18.5,
        "mem_pct": 61.0,
        "mem_total_gb": 16.0,
        "mem_used_gb": 9.76,
        "disks": [{"mount": r"C:\ Label:OS", "total_gb": 100.0, "used_gb": 40.0, "used_pct": 40.0}],
        "interfaces": [{"name": "Ethernet0", "oper_status": "up"}],
        "error": None,
    }
    monkeypatch.setattr("api.server_snmp_routes.probe_server_snmp", lambda ip, community=None, port=161: sample)

    client = _make_client(with_operator=True)
    resp = client.post(
        "/api/v1/servers/snmp/probe",
        json={"ip": "10.68.0.15", "community": "public", "port": 161},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["ip"] == "10.68.0.15"
    assert data["cpu_pct"] == 18.5
    assert data["mem_pct"] == 61.0
    assert data["disks"][0]["used_pct"] == 40.0


def test_api_poll_device_persists_metrics(isolated_db, monkeypatch):
    dev_id = isolated_db.upsert_device({
        "hostname": "SRV-AD-01",
        "ip": "10.68.0.15",
        "site": "SIEGE",
        "role": "server",
    })

    sample: Dict[str, Any] = {
        "ok": True,
        "ip": "10.68.0.15",
        "sys_descr": "Windows Server 2019",
        "uptime_sec": 50000,
        "cpu_pct": 27.5,
        "mem_pct": 58.0,
        "mem_total_gb": 32.0,
        "mem_used_gb": 18.56,
        "disks": [{"mount": r"C:\ Label:OS", "total_gb": 200.0, "used_gb": 100.0, "used_pct": 50.0}],
        "interfaces": [],
        "error": None,
    }
    monkeypatch.setattr("api.server_snmp_routes.probe_server_snmp", lambda ip, community=None, port=161: sample)
    monkeypatch.setattr("api.server_snmp_routes.get_all_devices", lambda: [])

    client = _make_client(with_operator=True)
    resp = client.post(f"/api/v1/servers/snmp/poll/{dev_id}")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["ok"] is True
    assert payload["device_id"] == dev_id
    assert payload["hostname"] == "SRV-AD-01"
    assert payload["persisted"] == 1
    assert payload["cpu_pct"] == 27.5
    assert payload["mem_pct"] == 58.0

    rows = isolated_db.get_recent_snmp_metrics(dev_id, hours=1)
    assert len(rows) == 1
    assert rows[0]["interface_name"] == "system"
    assert rows[0]["cpu_pct"] == 27.5
    assert rows[0]["mem_pct"] == 58.0


def test_api_poll_device_not_found(isolated_db):
    client = _make_client(with_operator=True)
    resp = client.post("/api/v1/servers/snmp/poll/99999")
    assert resp.status_code == 404


# ---------------- Server disk persistence & API tests ----------------


def test_save_and_get_all_server_disks(isolated_db):
    assert snmp_poller.get_all_server_disks() == {}

    saved = snmp_poller.save_server_disks(10, [
        {"mount": r"C:\ Label:OS", "total_gb": 100.0, "used_gb": 45.5, "used_pct": 45.5},
        {"mount": r"D:\ Label:DATA", "total_gb": 500.0, "used_gb": 250.0, "used_pct": 50.0},
    ])
    assert saved == 2

    # Upsert existing mount on device 10 and add another device 20
    snmp_poller.save_server_disks(10, [
        {"mount": r"C:\ Label:OS", "total_gb": 100.0, "used_gb": 60.0, "used_pct": 60.0},
    ])
    snmp_poller.save_server_disks(20, [
        {"mount": "/", "total_gb": 80.0, "used_gb": 20.0, "used_pct": 25.0},
    ])

    all_disks = snmp_poller.get_all_server_disks()
    assert set(all_disks.keys()) == {10, 20}
    assert len(all_disks[10]) == 2
    by_mount_10 = {d["mount"]: d for d in all_disks[10]}
    assert by_mount_10[r"C:\ Label:OS"]["used_gb"] == 60.0
    assert by_mount_10[r"C:\ Label:OS"]["used_pct"] == 60.0
    assert by_mount_10[r"C:\ Label:OS"]["collected_at"]
    assert by_mount_10[r"D:\ Label:DATA"]["total_gb"] == 500.0
    assert all_disks[20][0]["mount"] == "/"
    assert all_disks[20][0]["used_pct"] == 25.0


def test_api_disks_requires_viewer_auth(isolated_db):
    client = _make_client(with_operator=False, with_viewer=False)
    resp = client.get("/api/v1/servers/snmp/disks")
    assert resp.status_code == 401


def test_api_poll_persists_disks_and_get_disks_returns_them(isolated_db, monkeypatch):
    dev_id = isolated_db.upsert_device({
        "hostname": "SRV-APP-01",
        "ip": "10.68.0.25",
        "site": "SIEGE",
        "role": "server",
    })

    sample: Dict[str, Any] = {
        "ok": True,
        "ip": "10.68.0.25",
        "sys_descr": "Windows Server 2022",
        "sys_name": "SRV-APP-01",
        "uptime_sec": 90000,
        "cpu_pct": 22.0,
        "mem_pct": 54.0,
        "mem_total_gb": 32.0,
        "mem_used_gb": 17.28,
        "disks": [
            {"mount": r"C:\ Label:OS", "total_gb": 120.0, "used_gb": 60.0, "used_pct": 50.0},
            {"mount": r"E:\ Label:APPS", "total_gb": 500.0, "used_gb": 350.0, "used_pct": 70.0},
        ],
        "interfaces": [],
        "error": None,
    }
    monkeypatch.setattr("api.server_snmp_routes.probe_server_snmp", lambda ip, community=None, port=161: sample)
    monkeypatch.setattr("api.server_snmp_routes.get_all_devices", lambda: [])

    client = _make_client(with_operator=True, with_viewer=True)
    poll_resp = client.post(f"/api/v1/servers/snmp/poll/{dev_id}")
    assert poll_resp.status_code == 200
    assert poll_resp.json()["sys_name"] == "SRV-APP-01"

    disks_resp = client.get("/api/v1/servers/snmp/disks")
    assert disks_resp.status_code == 200
    payload = disks_resp.json()
    assert "disks_by_device" in payload
    dev_disks = payload["disks_by_device"][str(dev_id)]
    assert len(dev_disks) == 2
    assert dev_disks[0]["mount"] == r"C:\ Label:OS"
    assert dev_disks[0]["used_pct"] == 50.0
    assert dev_disks[1]["mount"] == r"E:\ Label:APPS"
    assert dev_disks[1]["total_gb"] == 500.0
    assert dev_disks[1]["used_gb"] == 350.0
