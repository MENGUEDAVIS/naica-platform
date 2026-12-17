"""
Tests unitaires et d'intégration pour Module 3 : Capacity Planning & Reporting SLA Opérateurs.
"""

from datetime import datetime, timedelta
from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from api.capacity_sla_routes import router as capacity_router
from api.rest import require_viewer
from naica.analyze.capacity_sla import (
    build_capacity_overview,
    build_operator_sla,
    generate_sla_claim_report,
    parse_power_inline,
)
from naica.database import db


def _reset_tables() -> None:
    """Nettoie les tables utilisées par les tests pour une isolation totale entre cas."""
    with db.get_conn() as conn:
        for tbl in ("snmp_metrics", "configs", "devices", "fortigate_snapshots", "wan_probes", "wan_links"):
            try:
                conn.execute(f"DELETE FROM {tbl}")
            except Exception:
                pass
        conn.commit()


def _make_int_status(total: int, connected: int, disabled: int = 0) -> str:
    lines = ["Port      Name               Status       Vlan       Duplex  Speed Type"]
    for i in range(1, total + 1):
        if i <= connected:
            st = "connected"
        elif i <= connected + disabled:
            st = "disabled"
        else:
            st = "notconnect"
        lines.append(f"Gi0/{i:<5} User-{i:<13} {st:<12} 10         a-full  a-1000 10/100/1000BaseTX")
    # Ajouter un Port-Channel logique pour vérifier qu'il est exclu des ports physiques
    lines.append("Po1       Uplink-Core        connected    trunk      a-full  a-1000 ")
    return "\n".join(lines)


SAMPLE_POWER_INLINE = """
Module   Available     Used     Remaining
          (Watts)     (Watts)    (Watts)
------   ---------   --------   ---------
1           370.0      296.0        74.0
Interface Admin  Oper       Power   Device              Class Max
                            (Watts)
--------- ------ ---------- ------- ------------------- ----- ----
Gi1/0/1   auto   on         15.4    AIR-AP2802I         4     30.0
"""


@pytest.fixture(autouse=True)
def _clean_db():
    _reset_tables()
    yield
    _reset_tables()


# ---------------------------------------------------------------------------
# 1. Tests parse_power_inline
# ---------------------------------------------------------------------------

def test_parse_power_inline_valid_and_empty():
    res = parse_power_inline(SAMPLE_POWER_INLINE)
    assert res is not None
    assert res["budget_watts"] == 370.0
    assert res["used_watts"] == 296.0
    assert res["remaining_watts"] == 74.0
    assert res["utilization_pct"] == 80.0
    assert res["evidence_state"] == "MEASURED"
    assert res["source"] == "show_power_inline"

    # Jamais de valeurs inventées si absent ou invalide
    assert parse_power_inline("") is None
    assert parse_power_inline("% Invalid input detected") is None


# ---------------------------------------------------------------------------
# 2. Tests Capacity Overview (Ports, PoE, DHCP, CPU/RAM SNMP)
# ---------------------------------------------------------------------------

def test_build_capacity_overview_full():
    # Switch 1 (Bonaberi) : 10/10 connectés -> 100% CRITICAL + PoE mesuré (80% WARNING)
    sw1 = db.upsert_device({
        "hostname": "SW-BNA-ACC01",
        "ip": "10.68.0.11",
        "site": "Bonaberi",
        "role": "access",
        "model": "WS-C2960X-24PS-L",
    })
    db.insert_config(
        device_id=sw1,
        running_config="hostname SW-BNA-ACC01\n!\n",
        extra_shows={
            "show_int_status": _make_int_status(total=10, connected=10),
            "show_power_inline": SAMPLE_POWER_INLINE,
            "show_ip_arp": (
                "Internet  10.68.0.101  0  0015.5d01.0001  ARPA  Vlan10\n"
                "Internet  10.68.0.102  0  0015.5d01.0002  ARPA  Vlan10\n"
                "Internet  10.68.0.103  0  0015.5d01.0003  ARPA  Vlan10\n"
                "Internet  10.68.0.104  0  0015.5d01.0004  ARPA  Vlan10\n"
            ),
            "show_mac_table": (
                "  10  0015.5d01.0001  DYNAMIC  Gi0/1\n"
                "  10  0015.5d01.0002  DYNAMIC  Gi0/2\n"
                "  10  0015.5d01.0003  DYNAMIC  Gi0/3\n"
                "  10  0015.5d01.0004  DYNAMIC  Gi0/4\n"
            ),
        },
    )

    # Switch 2 (Bonaberi) : 8/10 connectés -> 80% WARNING
    sw2 = db.upsert_device({
        "hostname": "SW-BNA-ACC02",
        "ip": "10.68.0.12",
        "site": "Bonaberi",
        "role": "access",
        "model": "WS-C2960X-24PS-L",
    })
    db.insert_config(
        device_id=sw2,
        running_config="hostname SW-BNA-ACC02\n!\n",
        extra_shows={"show_int_status": _make_int_status(total=10, connected=8, disabled=1)},
    )

    # Switch 3 (Yaounde) : pas de show_int_status -> UNKNOWN (jamais inventé)
    sw3 = db.upsert_device({
        "hostname": "SW-YDE-ACC01",
        "ip": "10.68.30.11",
        "site": "Yaounde",
        "role": "access",
        "model": "C9200L-24P-4G",
    })
    db.insert_config(device_id=sw3, running_config="hostname SW-YDE-ACC01\n!\n", extra_shows={})

    # FortiGate DHCP scope (Bonaberi : 5 IPs dynamiques, 4 actives -> 80% WARNING)
    db.save_fortigate_snapshot(
        hostname="FGT-BNA",
        site="Bonaberi",
        host_ip="10.68.0.254",
        collected_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        data={
            "dhcp": [
                {
                    "interface": "LAN",
                    "default_router": "10.68.0.254",
                    "netmask": "255.255.255.0",
                    "lease_range": ["10.68.0.101-10.68.0.105"],
                }
            ]
        },
    )

    # SNMP CPU/RAM metrics pour Bonaberi uniquement
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db.get_conn() as conn:
        conn.execute(
            """
            INSERT INTO snmp_metrics (device_id, collected_at, interface_name, cpu_pct, mem_pct)
            VALUES (?, ?, 'system', 40.0, 62.0), (?, ?, 'system', 60.0, 78.0)
            """,
            (sw1, now_str, sw2, now_str),
        )
        conn.commit()

    ov = build_capacity_overview()
    assert ov["summary"]["total_switches"] == 3
    assert ov["summary"]["measured_switches"] == 2
    assert ov["summary"]["total_ports"] == 20
    assert ov["summary"]["connected_ports"] == 18
    assert ov["summary"]["free_ports"] == 2
    assert ov["summary"]["global_port_occupancy_pct"] == 90.0
    assert ov["summary"]["critical_switches"] == 1
    assert ov["summary"]["warning_switches"] == 1

    # Vérifier le site Bonaberi
    bna = next(s for s in ov["sites"] if s["site"] == "Bonaberi")
    assert bna["ports"]["occupancy_pct"] == 90.0
    assert bna["ports"]["risk_level"] == "CRITICAL"
    assert bna["poe"]["utilization_pct"] == 80.0
    assert bna["poe"]["risk_level"] == "WARNING"
    assert bna["poe"]["evidence_state"] == "MEASURED"
    assert bna["dhcp"]["total_capacity"] == 5
    assert bna["dhcp"]["active_leases"] == 4
    assert bna["dhcp"]["utilization_pct"] == 80.0
    assert bna["dhcp"]["risk_level"] == "WARNING"
    assert bna["snmp"]["cpu_avg_pct"] == 50.0
    assert bna["snmp"]["cpu_max_pct"] == 60.0
    assert bna["snmp"]["mem_max_pct"] == 78.0
    assert bna["snmp"]["evidence_state"] == "MEASURED"
    assert bna["forecast"]["overall_risk"] == "CRITICAL"

    # Vérifier le site Yaounde (non mesuré -> UNKNOWN)
    yde = next(s for s in ov["sites"] if s["site"] == "Yaounde")
    assert yde["ports"]["occupancy_pct"] is None
    assert yde["ports"]["risk_level"] == "UNKNOWN"
    assert yde["poe"]["utilization_pct"] is None
    assert yde["poe"]["risk_level"] == "UNKNOWN"
    assert yde["snmp"]["cpu_avg_pct"] is None
    assert yde["snmp"]["evidence_state"] == "UNKNOWN"
    assert yde["forecast"]["overall_risk"] == "UNKNOWN"

    # Vérifier le filtre par site
    ov_yde = build_capacity_overview(site_filter="Yaounde")
    assert len(ov_yde["sites"]) == 1
    assert ov_yde["sites"][0]["site"] == "Yaounde"


# ---------------------------------------------------------------------------
# 3. Tests SLA Mensuel Opérateurs (MTN / Orange / Camtel) & Rapport Markdown
# ---------------------------------------------------------------------------

def _insert_probes(site: str, operator: str, statuses: list, latency: float = 25.0, loss: float = 0.0) -> None:
    now = datetime.now()
    with db.get_conn() as conn:
        for idx, st in enumerate(statuses):
            ts = (now - timedelta(minutes=idx * 10)).strftime("%Y-%m-%d %H:%M:%S")
            up = 0 if st == "down" else 1
            lat = None if st == "down" else latency
            ls = 100.0 if st == "down" else loss
            conn.execute(
                """
                INSERT INTO wan_probes (probed_at, site, operator, target, latency_ms, jitter_ms, loss_pct, status, up)
                VALUES (?, ?, ?, '1.2.3.4', ?, 2.0, ?, ?, ?)
                """,
                (ts, site, operator, lat, ls, st, up),
            )
        conn.commit()


def test_build_operator_sla_and_claim_report():
    # MTN Bonaberi : 20 sondes (18 ok, 1 degraded, 1 down) -> avail = 95.0% (< 99.5% BREACH), AUTHORITATIVE
    _insert_probes("Bonaberi", "MTN", ["ok"] * 18 + ["degraded"] * 1 + ["down"] * 1, latency=32.0, loss=1.0)

    # Orange Bonaberi : 20 sondes (20 ok) -> avail = 100.0% (CONFORME), AUTHORITATIVE
    _insert_probes("Bonaberi", "Orange", ["ok"] * 20, latency=18.5, loss=0.0)

    # Camtel Yaounde : 5 sondes (4 ok, 1 degraded) -> avail = 100.0%, strict = 80.0%, LIMITED (1-9)
    _insert_probes("Yaounde", "Camtel", ["ok"] * 4 + ["degraded"] * 1, latency=65.0, loss=2.0)

    # Lien configuré sans aucune sonde -> UNKNOWN
    with db.get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS wan_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site TEXT NOT NULL,
                operator TEXT NOT NULL,
                target TEXT NOT NULL,
                source_ip TEXT,
                enabled INTEGER DEFAULT 1,
                updated_at TEXT
            )
            """
        )
        conn.execute(
            "INSERT INTO wan_links (site, operator, target, enabled) VALUES ('Garoua', 'Camtel', '41.202.1.1', 1)"
        )
        conn.commit()

    sla = build_operator_sla(days=30, sla_target_pct=99.5)
    assert sla["sla_target_pct"] == 99.5
    assert sla["summary"]["total_links"] == 4
    assert sla["summary"]["measured_links"] == 3
    assert sla["summary"]["breached_links"] == 1
    assert sla["summary"]["compliant_links"] == 2
    assert sla["summary"]["unknown_links"] == 1

    by_key = {(l["site"], l["operator"]): l for l in sla["links"]}

    mtn = by_key[("Bonaberi", "MTN")]
    assert mtn["total_probes"] == 20
    assert mtn["ok_probes"] == 18
    assert mtn["degraded_probes"] == 1
    assert mtn["down_probes"] == 1
    assert mtn["availability_pct"] == 95.0
    assert mtn["strict_availability_pct"] == 90.0
    assert mtn["sla_met"] is False
    assert mtn["evidence_state"] == "AUTHORITATIVE"
    # 1/20 de 30 jours = 2160.0 minutes
    assert mtn["estimated_downtime_minutes"] == 2160.0

    orange = by_key[("Bonaberi", "Orange")]
    assert orange["availability_pct"] == 100.0
    assert orange["sla_met"] is True
    assert orange["evidence_state"] == "AUTHORITATIVE"

    camtel_yde = by_key[("Yaounde", "Camtel")]
    assert camtel_yde["availability_pct"] == 100.0
    assert camtel_yde["strict_availability_pct"] == 80.0
    assert camtel_yde["sla_met"] is True
    assert camtel_yde["evidence_state"] == "LIMITED"

    camtel_gou = by_key[("Garoua", "Camtel")]
    assert camtel_gou["total_probes"] == 0
    assert camtel_gou["availability_pct"] is None
    assert camtel_gou["evidence_state"] == "UNKNOWN"

    # Rapport Markdown global
    rep = generate_sla_claim_report(days=30, sla_target_pct=99.5)
    assert rep["breaches_count"] == 1
    assert "Bonaberi" in rep["markdown"]
    assert "MTN" in rep["markdown"]
    assert "95.00%" in rep["markdown"]
    assert "Réclamation" in rep["markdown"]

    # Rapport filtré sur Orange -> 0 breach
    rep_orange = generate_sla_claim_report(days=30, sla_target_pct=99.5, operator="Orange")
    assert rep_orange["breaches_count"] == 0
    assert "Aucune violation SLA" in rep_orange["markdown"]


# ---------------------------------------------------------------------------
# 4. Tests des routes FastAPI (/api/v1/capacity/*)
# ---------------------------------------------------------------------------

def test_capacity_api_routes_auth_and_payloads():
    app = FastAPI()
    app.include_router(capacity_router)

    # Sans auth -> 401
    unauth_client = TestClient(app)
    assert unauth_client.get("/api/v1/capacity/overview").status_code == 401
    assert unauth_client.get("/api/v1/capacity/sla/operators").status_code == 401
    assert unauth_client.get("/api/v1/capacity/sla/report").status_code == 401

    # Avec viewer authentifié -> 200
    app.dependency_overrides[require_viewer] = lambda: {"username": "viewer_test", "role": "viewer"}
    client = TestClient(app)

    _insert_probes("Beach", "MTN", ["ok"] * 9 + ["down"] * 1)

    r_ov = client.get("/api/v1/capacity/overview")
    assert r_ov.status_code == 200
    body_ov = r_ov.json()
    assert "summary" in body_ov
    assert "sites" in body_ov
    assert "switch_ports" in body_ov
    assert "dhcp_scopes" in body_ov

    r_sla = client.get("/api/v1/capacity/sla/operators?days=30&sla_target_pct=99.5")
    assert r_sla.status_code == 200
    body_sla = r_sla.json()
    assert body_sla["summary"]["breached_links"] == 1
    assert body_sla["links"][0]["site"] == "Beach"
    assert body_sla["links"][0]["availability_pct"] == 90.0

    r_rep = client.get("/api/v1/capacity/sla/report?operator=MTN&sla_target_pct=99.5")
    assert r_rep.status_code == 200
    body_rep = r_rep.json()
    assert body_rep["breaches_count"] == 1
    assert "MTN" in body_rep["markdown"]
    assert "Beach" in body_rep["markdown"]
