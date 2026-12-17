"""Tests for Real-Time Live Packet Path Probing (live_trace + API + RBAC)."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica import access
from naica.analyze import live_trace
from naica.database import db


# ---------------------------------------------------------------------------
# 1. Input validation & clamping (ZERO shell injection)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid",
    [
        "10.68.30.254",
        "192.168.1.1",
        "2001:db8::1",
        "::1",
        "core-beach.naica.local",
        "sw-bonaberi-01",
        "a",
    ],
)
def test_validate_target_accepts_valid_ips_and_hostnames(valid):
    assert live_trace.validate_target(valid) == valid


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "-h",
        "-d 10.0.0.1",
        "10.0.0.1 && whoami",
        "10.0.0.1; cat /etc/passwd",
        "10.0.0.1 | id",
        "$(whoami)",
        "`id`",
        "10.0.0.1\nwhoami",
        '10.0.0.1"test',
        "host..local",
        "host.local.",
    ],
)
def test_validate_target_rejects_injection_and_invalid_inputs(bad):
    with pytest.raises(ValueError):
        live_trace.validate_target(bad)


def test_clamping_limits():
    assert live_trace.clamp_max_hops(0) == 1
    assert live_trace.clamp_max_hops(99) == 30
    assert live_trace.clamp_max_hops(12) == 12
    assert live_trace.clamp_timeout_ms(50) == 200
    assert live_trace.clamp_timeout_ms(99999) == 3000
    assert live_trace.clamp_timeout_ms(1200) == 1200


# ---------------------------------------------------------------------------
# 2. Parsers (Windows FR/EN, Linux traceroute, Cisco IOS)
# ---------------------------------------------------------------------------


def test_parse_windows_french_tracert():
    raw = """
Détermination de l'itinéraire vers 10.68.30.254 avec un maximum de 15 sauts.

  1    <1 ms    <1 ms    <1 ms  10.68.0.1
  2    12 ms    15 ms    11 ms  10.68.10.254
  3     *        *        *     Délai d'attente de la demande dépassé.
  4    24 ms     *       28 ms  10.68.30.254

Itinéraire déterminé.
"""
    hops = live_trace.parse_traceroute_output(raw)
    assert len(hops) == 4

    assert hops[0]["hop_number"] == 1
    assert hops[0]["ip"] == "10.68.0.1"
    assert hops[0]["rtts_ms"] == [0.5, 0.5, 0.5]
    assert hops[0]["avg_rtt_ms"] == 0.5
    assert hops[0]["loss_pct"] == 0.0
    assert hops[0]["timed_out"] is False

    assert hops[2]["hop_number"] == 3
    assert hops[2]["ip"] is None
    assert hops[2]["timed_out"] is True
    assert hops[2]["loss_pct"] == 100.0
    assert hops[2]["avg_rtt_ms"] is None

    assert hops[3]["hop_number"] == 4
    assert hops[3]["ip"] == "10.68.30.254"
    assert hops[3]["rtts_ms"] == [24.0, 28.0]
    assert hops[3]["avg_rtt_ms"] == 26.0
    assert hops[3]["loss_pct"] == 33.3
    assert hops[3]["timed_out"] is False


def test_parse_windows_english_tracert():
    raw = """
Tracing route to 10.68.30.254 over a maximum of 15 hops

  1    <1 ms    1 ms    <1 ms  10.68.0.1
  2     *        *        *     Request timed out.
  3    18 ms    19 ms    20 ms  10.68.30.254

Trace complete.
"""
    hops = live_trace.parse_traceroute_output(raw)
    assert len(hops) == 3
    assert hops[1]["timed_out"] is True
    assert hops[2]["ip"] == "10.68.30.254"
    assert hops[2]["avg_rtt_ms"] == 19.0


def test_parse_linux_traceroute():
    raw = """
traceroute to 10.68.30.254 (10.68.30.254), 15 hops max, 60 byte packets
 1  10.68.0.1  1.123 ms  1.045 ms  0.987 ms
 2  * * *
 3  10.68.30.254  14.200 ms  13.800 ms  14.000 ms
"""
    hops = live_trace.parse_traceroute_output(raw)
    assert len(hops) == 3
    assert hops[0]["ip"] == "10.68.0.1"
    assert hops[0]["avg_rtt_ms"] == 1.05
    assert hops[1]["timed_out"] is True
    assert hops[1]["loss_pct"] == 100.0
    assert hops[2]["ip"] == "10.68.30.254"
    assert hops[2]["avg_rtt_ms"] == 14.0


def test_parse_cisco_ios_traceroute():
    raw = """
Type escape sequence to abort.
Tracing the route to 10.68.30.254
VRF info: (vrf in name/id, vrf out name/id)
  1 10.68.0.1 4 msec 2 msec 2 msec
  2 *  *  *
  3 10.68.30.254 10 msec 12 msec 14 msec
"""
    hops = live_trace.parse_traceroute_output(raw)
    assert len(hops) == 3
    assert hops[0]["ip"] == "10.68.0.1"
    assert hops[0]["rtts_ms"] == [4.0, 2.0, 2.0]
    assert hops[0]["avg_rtt_ms"] == 2.67
    assert hops[1]["timed_out"] is True
    assert hops[2]["ip"] == "10.68.30.254"
    assert hops[2]["avg_rtt_ms"] == 12.0


# ---------------------------------------------------------------------------
# 3. NAICA inventory enrichment & pytest network guard
# ---------------------------------------------------------------------------


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "live_trace_test.db")
    db.init_db()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model, protocol) VALUES (?, ?, ?, ?, ?, ?)",
            ("SW-BON-CORE", "10.68.0.1", "Bonaberi", "core", "WS-C3850-24S", "ssh"),
        )
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model, protocol) VALUES (?, ?, ?, ?, ?, ?)",
            ("FG-BEACH-01", "10.68.30.254", "Beach", "firewall", "FortiGate-200F", "ssh"),
        )
    return db.DB_PATH


def test_inventory_enrichment_and_proof_states(temp_db):
    raw = """
 1  10.68.0.1  1.0 ms  1.2 ms  1.1 ms
 2  172.16.99.1  5.0 ms  5.5 ms  5.2 ms
 3  * * *
 4  10.68.30.254  12.0 ms  12.5 ms  12.1 ms
"""
    res = live_trace.run_live_trace(
        "10.68.30.254",
        compare_with_model=False,
        runner=lambda _cmd: raw,
    )
    assert res["reached"] is True
    assert res["total_hops"] == 4
    assert res["responding_hops"] == 3
    assert res["silent_hops"] == 1

    h1, h2, h3, h4 = res["hops"]
    assert h1["known_in_naica"] is True
    assert h1["hostname"] == "SW-BON-CORE"
    assert h1["site"] == "Bonaberi"
    assert h1["device_id"] is not None
    assert h1["proof_state"] == "MEASURED"
    assert h1["note"] is None

    assert h2["known_in_naica"] is False
    assert h2["hostname"] is None
    assert h2["proof_state"] == "MEASURED"

    assert h3["timed_out"] is True
    assert h3["known_in_naica"] is False
    assert h3["proof_state"] == "UNKNOWN"
    assert "Saut silencieux" in (h3["note"] or "")

    assert h4["known_in_naica"] is True
    assert h4["hostname"] == "FG-BEACH-01"
    assert h4["vendor"] == "Fortinet"
    assert h4["proof_state"] == "MEASURED"


def test_pytest_network_guard_blocks_real_probes(temp_db, monkeypatch):
    monkeypatch.delenv("NAICA_ALLOW_TEST_NETWORK", raising=False)
    with pytest.raises(RuntimeError, match="pytest"):
        live_trace.run_live_trace("10.68.30.254", compare_with_model=False)


def test_device_origin_probe_builds_vendor_command(temp_db):
    with db.get_conn() as conn:
        sw_id = conn.execute("SELECT id FROM devices WHERE hostname = 'SW-BON-CORE'").fetchone()["id"]
        fg_id = conn.execute("SELECT id FROM devices WHERE hostname = 'FG-BEACH-01'").fetchone()["id"]

    seen_cmds = []

    def fake_runner(cmd):
        seen_cmds.append(cmd)
        return "  1 10.68.30.254 4 msec 3 msec 3 msec\n"

    r1 = live_trace.run_live_trace(
        "10.68.30.254",
        source_device_id=sw_id,
        compare_with_model=False,
        runner=fake_runner,
    )
    assert seen_cmds[-1] == ["traceroute", "10.68.30.254", "numeric"]
    assert r1["probe_origin"]["mode"] == "device"
    assert r1["probe_origin"]["hostname"] == "SW-BON-CORE"

    r2 = live_trace.run_live_trace(
        "10.68.0.1",
        source_device_id=fg_id,
        compare_with_model=False,
        runner=fake_runner,
    )
    assert seen_cmds[-1] == ["execute", "traceroute", "10.68.0.1"]
    assert r2["probe_origin"]["hostname"] == "FG-BEACH-01"


# ---------------------------------------------------------------------------
# 4. API route POST /api/v1/topology/live-trace + RBAC
# ---------------------------------------------------------------------------


def test_api_live_trace_route_200_and_400(temp_db, monkeypatch):
    from api.path_trace_routes import build_router

    app = FastAPI()
    app.include_router(build_router(), prefix="/api/v1")
    client = TestClient(app)

    # Injection / invalid target -> HTTP 400
    bad = client.post("/api/v1/topology/live-trace", json={"dst": "10.0.0.1 && whoami"})
    assert bad.status_code == 400

    # Valid target with mocked runner -> HTTP 200
    orig_run = live_trace.run_live_trace

    def patched_run(*args, **kwargs):
        kwargs["runner"] = lambda _cmd: " 1  10.68.0.1  1.0 ms  1.0 ms  1.0 ms\n 2  10.68.30.254  8.0 ms  8.0 ms  8.0 ms\n"
        return orig_run(*args, **kwargs)

    monkeypatch.setattr("api.path_trace_routes.run_live_trace", patched_run)

    ok = client.post(
        "/api/v1/topology/live-trace",
        json={"dst": "10.68.30.254", "max_hops": 15, "compare_with_model": False},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["dst"] == "10.68.30.254"
    assert body["reached"] is True
    assert body["total_hops"] == 2
    assert body["hops"][0]["hostname"] == "SW-BON-CORE"
    assert body["hops"][1]["hostname"] == "FG-BEACH-01"


def test_rbac_allows_read_only_live_trace_for_wan_or_cartographie_viewer():
    wan_viewer = access.effective_access(None, {"wan": "read"}, role="viewer")
    carto_viewer = access.effective_access(None, {"cartographie": "read"}, role="viewer")
    dsi = access.effective_access("dsi", {}, role="viewer")

    assert access.decide("POST", "/api/v1/topology/live-trace", wan_viewer)[0] is True
    assert access.decide("POST", "/api/v1/topology/live-trace", carto_viewer)[0] is True
    assert access.decide("POST", "/api/v1/topology/live-trace", dsi)[0] is False
