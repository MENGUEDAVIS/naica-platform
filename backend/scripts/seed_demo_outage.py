"""
Générateur de base de démonstration 100 % fictive et anonymisée pour NAICA (Scénario A).

Crée une base SQLite isolée (par défaut `backend/data/demo_outage.db`) sans jamais toucher
à `backend/data/naica.db`. Toutes les adresses IP utilisent la plage de documentation RFC 5737
(192.0.2.0/24) et des noms génériques (`Site-Nord`, `FW-NORD-01`, `SW-CORE-01`, `SW-DIST-02`,
`SW-ACC-01..06`).

Usage (PowerShell) :
    $env:PYTHONPATH="backend"
    .venv\\Scripts\\python.exe backend/scripts/seed_demo_outage.py

Puis pour lancer le backend sur cette base de démonstration :
    $env:NAICA_DB_PATH="backend/data/demo_outage.db"
    .venv\\Scripts\\python.exe backend/main.py
"""

import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

DEMO_DB = Path(os.environ.get("NAICA_DEMO_DB", Path(__file__).resolve().parent.parent / "data" / "demo_outage.db"))
os.environ["NAICA_DB_PATH"] = str(DEMO_DB)

# S'assurer que `backend/` est dans sys.path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from naica.database import db  # noqa: E402
from naica import auth  # noqa: E402
from naica.site_intel import build_site_topology  # noqa: E402
from naica.analyze.outage_rca import analyze as analyze_site_outage  # noqa: E402


def _cdp_block(neighbors):
    """Formate une sortie `show cdp neighbors detail` réaliste pour le parseur NAICA."""
    blocks = []
    for n in neighbors:
        blocks.append(
            "-------------------------\n"
            f"Device ID: {n['device']}\n"
            "Entry address(es):\n"
            f"  IP address: {n['ip']}\n"
            f"Platform: {n['platform']},  Capabilities: Switch IGMP\n"
            f"Interface: {n['local_port']},  Port ID (outgoing port): {n['remote_port']}\n"
            "Holdtime : 150 sec\n"
        )
    return "\n".join(blocks)


def seed_demo() -> None:
    if DEMO_DB.exists():
        DEMO_DB.unlink()
    for suffix in ("-wal", "-shm"):
        p = Path(str(DEMO_DB) + suffix)
        if p.exists():
            p.unlink()

    db.DB_PATH = DEMO_DB
    db.init_db()

    # Compte de démo (admin / demo-naica-2026)
    with db.get_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO users (username, password_hash, role, active, created_at) VALUES (?, ?, 'admin', 1, datetime('now','localtime'))",
            ("demo", auth.hash_password("demo-naica-2026")),
        )
        conn.commit()

    now = datetime.now()
    fresh_ts = (now - timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S")
    stale_ts = (now - timedelta(minutes=25)).strftime("%Y-%m-%d %H:%M:%S")

    site = "Site-Nord"

    devices_spec = [
        # Pare-feu + Cœur UP
        {"hostname": "FW-NORD-01", "ip": "192.0.2.254", "role": "firewall", "model": "Firewall-100F", "is_online": 1, "is_reachable": 1, "latency": 1.2, "last_ping": fresh_ts},
        {"hostname": "SW-CORE-01", "ip": "192.0.2.1", "role": "core", "model": "Catalyst-9300", "is_online": 1, "is_reachable": 1, "latency": 1.8, "last_ping": fresh_ts},
        # Distribution principale en panne (CAUSE PROBABLE UNIQUE)
        {"hostname": "SW-DIST-02", "ip": "192.0.2.2", "role": "distribution", "model": "Catalyst-3650", "is_online": 0, "is_reachable": 0, "latency": None, "last_ping": fresh_ts},
        # 4 switchs d'accès isolés en aval de SW-DIST-02
        {"hostname": "SW-ACC-01", "ip": "192.0.2.11", "role": "access", "model": "Catalyst-2960X", "is_online": 0, "is_reachable": 0, "latency": None, "last_ping": fresh_ts},
        {"hostname": "SW-ACC-02", "ip": "192.0.2.12", "role": "access", "model": "Catalyst-2960X", "is_online": 0, "is_reachable": 0, "latency": None, "last_ping": fresh_ts},
        {"hostname": "SW-ACC-03", "ip": "192.0.2.13", "role": "access", "model": "Catalyst-2960X", "is_online": 0, "is_reachable": 0, "latency": None, "last_ping": fresh_ts},
        {"hostname": "SW-ACC-04", "ip": "192.0.2.14", "role": "access", "model": "Catalyst-2960X", "is_online": 0, "is_reachable": 0, "latency": None, "last_ping": fresh_ts},
        # Switch d'accès UP au ping mais SSH fermé (PAS une panne réseau)
        {"hostname": "SW-ACC-05", "ip": "192.0.2.15", "role": "access", "model": "Catalyst-2960X", "is_online": 1, "is_reachable": 0, "latency": 2.4, "last_ping": fresh_ts},
        # Switch avec mesure périmée (> 10 min) -> statut INCONNU (jamais vert)
        {"hostname": "SW-ACC-06", "ip": "192.0.2.16", "role": "access", "model": "Catalyst-2960X", "is_online": 1, "is_reachable": 1, "latency": 2.1, "last_ping": stale_ts},
    ]

    ids = {}
    for spec in devices_spec:
        dev_id = db.upsert_device({
            "hostname": spec["hostname"],
            "ip": spec["ip"],
            "site": site,
            "role": spec["role"],
            "model": spec["model"],
            "is_reachable": spec["is_reachable"],
        })
        ids[spec["hostname"]] = dev_id
        with db.get_conn() as conn:
            conn.execute(
                "UPDATE devices SET is_online = ?, is_reachable = ?, ping_latency_ms = ?, last_ping = ?, last_seen = ? WHERE id = ?",
                (spec["is_online"], spec["is_reachable"], spec["latency"], spec["last_ping"], spec["last_ping"], dev_id),
            )
            conn.commit()

    # Topologie L2 observée (CDP) : FW-NORD-01 <-> SW-CORE-01 <-> SW-DIST-02 <-> SW-ACC-01..04 ; SW-CORE-01 <-> SW-ACC-05, SW-ACC-06
    core_cdp = _cdp_block([
        {"device": "FW-NORD-01", "ip": "192.0.2.254", "platform": "FortiGate-100F", "local_port": "GigabitEthernet1/0/24", "remote_port": "lan"},
        {"device": "SW-DIST-02", "ip": "192.0.2.2", "platform": "cisco WS-C3650", "local_port": "GigabitEthernet1/0/1", "remote_port": "GigabitEthernet1/0/24"},
        {"device": "SW-ACC-05", "ip": "192.0.2.15", "platform": "cisco WS-C2960X", "local_port": "GigabitEthernet1/0/5", "remote_port": "GigabitEthernet0/24"},
        {"device": "SW-ACC-06", "ip": "192.0.2.16", "platform": "cisco WS-C2960X", "local_port": "GigabitEthernet1/0/6", "remote_port": "GigabitEthernet0/24"},
    ])
    dist_cdp = _cdp_block([
        {"device": "SW-CORE-01", "ip": "192.0.2.1", "platform": "cisco C9300", "local_port": "GigabitEthernet1/0/24", "remote_port": "GigabitEthernet1/0/1"},
        {"device": "SW-ACC-01", "ip": "192.0.2.11", "platform": "cisco WS-C2960X", "local_port": "GigabitEthernet1/0/1", "remote_port": "GigabitEthernet0/24"},
        {"device": "SW-ACC-02", "ip": "192.0.2.12", "platform": "cisco WS-C2960X", "local_port": "GigabitEthernet1/0/2", "remote_port": "GigabitEthernet0/24"},
        {"device": "SW-ACC-03", "ip": "192.0.2.13", "platform": "cisco WS-C2960X", "local_port": "GigabitEthernet1/0/3", "remote_port": "GigabitEthernet0/24"},
        {"device": "SW-ACC-04", "ip": "192.0.2.14", "platform": "cisco WS-C2960X", "local_port": "GigabitEthernet1/0/4", "remote_port": "GigabitEthernet0/24"},
    ])

    db.insert_config(ids["SW-CORE-01"], "hostname SW-CORE-01\ninterface Vlan10\n ip address 192.0.2.1 255.255.255.0\n", extra_shows={"show_cdp_neighbors": core_cdp})
    db.insert_config(ids["SW-DIST-02"], "hostname SW-DIST-02\ninterface Vlan10\n ip address 192.0.2.2 255.255.255.0\n", extra_shows={"show_cdp_neighbors": dist_cdp})

    for idx in range(1, 5):
        h = f"SW-ACC-0{idx}"
        acc_cdp = _cdp_block([
            {"device": "SW-DIST-02", "ip": "192.0.2.2", "platform": "cisco WS-C3650", "local_port": "GigabitEthernet0/24", "remote_port": f"GigabitEthernet1/0/{idx}"},
        ])
        db.insert_config(ids[h], f"hostname {h}\n", extra_shows={"show_cdp_neighbors": acc_cdp})

    for h, core_port in (("SW-ACC-05", "GigabitEthernet1/0/5"), ("SW-ACC-06", "GigabitEthernet1/0/6")):
        acc_cdp = _cdp_block([
            {"device": "SW-CORE-01", "ip": "192.0.2.1", "platform": "cisco C9300", "local_port": "GigabitEthernet0/24", "remote_port": core_port},
        ])
        db.insert_config(ids[h], f"hostname {h}\n", extra_shows={"show_cdp_neighbors": acc_cdp})

    # Snapshot pare-feu fictif pour FW-NORD-01
    db.save_fortigate_snapshot(
        hostname="FW-NORD-01",
        site=site,
        host_ip="192.0.2.254",
        collected_at=fresh_ts,
        data={
            "device": "FW-NORD-01",
            "site": site,
            "interfaces": [
                {"name": "lan", "type": "physical", "ip": "192.0.2.254", "cidr": "192.0.2.254/24", "admin_status": "up", "vdom": "root"},
                {"name": "wan1", "type": "physical", "ip": "198.51.100.2", "cidr": "198.51.100.2/30", "admin_status": "up", "vdom": "root"},
            ],
            "routes": [
                {"device": "FW-NORD-01", "prefix": "0.0.0.0/0", "kind": "default", "protocol": "static", "distance": 1, "metric": 0, "next_hops": [{"ip": "198.51.100.1", "interface": "wan1"}], "evidence": {"state": "confirmed", "source": "fortigate_api", "observed_at": fresh_ts, "confidence": 0.95}, "via_sdwan": False},
            ],
            "sdwan": {"enabled": True, "members": [], "zones": [], "health_checks": []},
        },
    )

    # Vérification immédiate du diagnostic RCA sur le jeu de démonstration
    topo = build_site_topology(site)
    rca = analyze_site_outage(topo, now=now)
    print(f"Base de démonstration créée : {DEMO_DB}")
    print(f"Compte de connexion démo    : demo / demo-naica-2026")
    print(f"RCA state                   : {rca.get('state')} — {rca.get('headline')}")
    print(f"Counts                      : {rca.get('counts')}")
    for d in rca.get("domains", []):
        print(f"  -> Cause probable : {d.get('root')} (confiance={d.get('confidence')}, conséquences={d.get('consequences')})")
    print(f"  -> Statut Inconnu (mesure périmée > 10 min) : {rca.get('unverified')}")


if __name__ == "__main__":
    seed_demo()
