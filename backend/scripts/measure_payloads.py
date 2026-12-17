"""Mesure payload / durée / nombre de requêtes SQL / connexions des endpoints lourds sur le site synthétique des tests.
Usage : cd backend && python scripts/measure_payloads.py [--json]   (base SQLite TEMPORAIRE, aucun accès réseau, aucune donnée réelle)."""
import gzip
import json
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from naica.database import db  # noqa: E402

db.DB_PATH = Path(tempfile.mkdtemp()) / "measure.db"
db.init_db()

from fastapi.testclient import TestClient  # noqa: E402
from api.rest import require_viewer  # noqa: E402
from api.server import app  # noqa: E402
from naica.netmodel.firewall import normalize_fortigate  # noqa: E402
from tests import netscenario as N  # noqa: E402

SITE = "MEASURE"
stats = {"sql": 0, "conn": 0}
_orig = sqlite3.connect


def _connect(*a, **k):
    c = _orig(*a, **k)
    stats["conn"] += 1
    c.set_trace_callback(lambda s: stats.__setitem__("sql", stats["sql"] + 1))
    return c


sqlite3.connect = _connect


def seed():
    ids = {}
    for host, role, ip, proto in [("M-FW", "firewall", "10.68.9.254", "none"), ("M-C1", "core", "10.68.9.2", "ssh"), ("M-C2", "core", "10.68.9.3", "ssh"), ("M-AC", "access", "10.68.9.11", "ssh")]:
        ids[host] = db.upsert_device({"hostname": host, "ip": ip, "site": SITE, "role": role, "protocol": proto, "is_online": 1, "is_reachable": 1})
    db.insert_config(ids["M-C1"], N.RC_CORE1.replace("NT-CORE1", "M-C1"), "Cisco IOS 12.2", "", N.VLAN_CORE1, "",
                     extra_shows={"show_cdp_neighbors": N.cdp("M-C2", "10.68.9.3", "GigabitEthernet1/0/1", "GigabitEthernet1/0/1"), "show_standby": N.STANDBY_CORE1,
                                  "show_ip_route": N.ROUTE_CORE, "show_etherchannel": N.ETHERCHANNEL, "show_ip_arp": N.ARP_CORE1, "show_mac_table": N.MAC_CORE1})
    db.insert_config(ids["M-C2"], N.RC_CORE2.replace("NT-CORE2", "M-C2"), "Cisco IOS 15", "", N.VLAN_CORE2, "", extra_shows={"show_standby": N.STANDBY_CORE2, "show_ip_route": N.ROUTE_CORE})
    db.insert_config(ids["M-AC"], "hostname M-AC\n", "", "", N.VLAN_AC01, "", extra_shows={"show_mac_table": N.MAC_AC01})
    db.save_fortigate_snapshot("M-FW", SITE, "10.68.9.254", "2026-10-13 10:00:00", normalize_fortigate(N.fw_raw(), "M-FW", SITE, "2026-10-13 10:00:00"))


def main():
    seed()
    app.dependency_overrides[require_viewer] = lambda: {"username": "t", "role": "admin"}
    c = TestClient(app)
    paths = [f"/api/v1/sites/{SITE}/topology", f"/api/v1/sites/{SITE}/vlans/30", "/api/v1/lifecycle", "/api/v1/cves", "/api/v1/sites",
             "/api/v1/renewal-plan", "/api/v1/renewal-plan?view=summary", "/api/v1/sources", f"/api/v1/discovery/coverage?site={SITE}", "/api/v1/assets/M-C1/identity"]
    rows = []
    for p in paths:
        for warm in (0, 1):                      # 2e passage = caches chauds
            stats["sql"] = stats["conn"] = 0
            t = time.perf_counter()
            r = c.get(p)
            dt = (time.perf_counter() - t) * 1000
            if warm == 1 or r.status_code == 404:
                raw = len(r.content)
                rows.append({"path": p, "status": r.status_code, "ms": round(dt, 1), "bytes": raw, "gzip_bytes": len(gzip.compress(r.content)),
                             "sql": stats["sql"], "connections": stats["conn"]})
                break
    if "--json" in sys.argv:
        print(json.dumps(rows, indent=1))
    else:
        print(f"{'endpoint':52} {'st':>3} {'ms':>8} {'bytes':>9} {'gzip':>8} {'sql':>5} {'conn':>5}")
        for r in rows:
            print(f"{r['path'][:52]:52} {r['status']:>3} {r['ms']:>8} {r['bytes']:>9} {r['gzip_bytes']:>8} {r['sql']:>5} {r['connections']:>5}")


main()
