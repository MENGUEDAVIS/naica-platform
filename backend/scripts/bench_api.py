"""
Banc de mesure des endpoints de lecture (aucune écriture sur la base de production).

Génère une flotte SYNTHÉTIQUE dans une base SQLite temporaire (jamais data/naica.db),
puis chronomètre les endpoints via TestClient, en comptant les requêtes SQL émises.

    python scripts/bench_api.py [--sites 12] [--per-site 22] [--snmp-rows 1000000] [--runs 5]

Les ordres de grandeur (≈1 M lignes snmp_metrics, plusieurs configs par équipement)
reproduisent la production ; les valeurs absolues dépendent de la machine.
"""
import argparse
import json
import random
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from naica.database import db  # noqa: E402


def cdp_block(dev, ip, platform, local, remote):
    return (f"Device ID: {dev}.cfao.local\nIP address: {ip}\nPlatform: cisco {platform},  Capabilities: Switch IGMP\n"
            f"Interface: {local},  Port ID (outgoing port): {remote}\n-------------------------\n")


def seed(sites, per_site, snmp_rows, seed_n=7):
    rnd = random.Random(seed_n)
    ids = {}
    layout = {}
    for s in range(sites):
        site = f"Site{s:02d}"
        names = {"fw": f"{site}-FW01", "core": f"{site}-CORE01"}
        devs = [(names["fw"], "firewall"), (names["core"], "core"), (f"{site}-DS01", "distribution")]
        acc = [f"{site}-AC{i:02d}" for i in range(per_site - 3)]
        devs += [(a, "access") for a in acc]
        layout[site] = (names, acc)
        for i, (h, role) in enumerate(devs):
            ids[h] = db.upsert_device({
                "hostname": h, "ip": f"10.{s}.{i // 250}.{i % 250 + 1}", "site": site, "role": role,
                "protocol": "ssh", "is_online": 1 if rnd.random() > 0.03 else 0,
                "is_reachable": 1 if rnd.random() > 0.05 else 0,
            })
    for site, (names, acc) in layout.items():
        core, ds = names["core"], f"{site}-DS01"
        for h, did in [(h, i) for h, i in ids.items() if h.startswith(site)]:
            cdp = ""
            if h in acc:
                cdp = cdp_block(ds, "10.0.0.2", "WS-C3850", "Gi1/0/48", f"Gi1/0/{acc.index(h) + 1}")
            elif h == ds:
                cdp = cdp_block(core, "10.0.0.1", "C9300", "Gi1/0/1", "Gi1/0/24") + "".join(
                    cdp_block(a, "10.0.0.9", "WS-C2960", f"Gi1/0/{i + 2}", "Gi0/1") for i, a in enumerate(acc[:20]))
            mac = "".join(f"  10  aabb.cc{(i // 256):02x}.{(i % 256):02x}00  DYNAMIC  Gi0/{i % 24 + 1}\n" for i in range(200))
            arp = "".join(f"Internet  10.9.{i // 250}.{i % 250 + 1}  5  aabb.cc{(i // 256):02x}.{(i % 256):02x}00  ARPA  Vlan10\n"
                          for i in range(150))
            is_l3 = h in (names["core"], f"{site}-DS01")
            # L3 : 20 SVI + HSRP (running-config volumineux, comme en production) + état opérationnel
            svis = "".join(f"interface Vlan{v}\n description V{v}\n ip address 10.{site[-2:].lstrip('0') or 0}.{v}.2 255.255.255.0\n"
                           f" standby {v} ip 10.{site[-2:].lstrip('0') or 0}.{v}.1\n standby {v} priority 110\n!\n" for v in range(10, 30)) if is_l3 else ""
            standby = "".join(f"Vl{v}  {v}  110 P Active local 10.0.{v}.3 10.0.{v}.1\n" for v in range(10, 30)) if is_l3 else ""
            ec = ("Group  Port-channel  Protocol    Ports\n------+-------------+-----------+-----\n"
                  "1      Po1(SU)         LACP      Gi1/0/1(P)  Gi1/0/2(P)\n") if is_l3 else ""
            route = "Gateway of last resort is 10.0.0.254 to network 0.0.0.0\n\nS*   0.0.0.0/0 [1/0] via 10.0.0.254\n" if is_l3 else ""
            for v in range(3):  # plusieurs versions de config (historique)
                cfg = f"hostname {h}\n" + svis + "interface Gi0/1\n description x\n!\n" * 400 + f"! rev {v}\n"
                db.insert_config(did, cfg, "Cisco IOS Software, Version 16.9.4\ncisco WS-C3850-24P (MIPS)",
                                 "Port Mode Encapsulation Status Native vlan\nGi1/0/48 on 802.1q trunking 1\n",
                                 "10 DATA active Gi0/1\n20 VOICE active Gi0/2\n",
                                 extra_shows={"show_cdp_neighbors": cdp, "show_mac_table": mac, "show_ip_arp": arp,
                                              "show_etherchannel": ec, "show_standby": standby, "show_ip_route": route})
            for k in range(5):  # historique de scores
                db.insert_compliance_score(did, site, rnd.randint(40, 100), rnd.randint(0, 3), rnd.randint(0, 5))
            for k in range(rnd.randint(0, 4)):
                db.insert_finding(did, None, f"CIS-{rnd.randint(1, 30)}", "regle", "desc",
                                  rnd.choice(["CRITIQUE", "HAUTE", "MOYENNE"]), "")
    if hasattr(db, "save_fortigate_snapshot"):     # Network Truth v2 : un instantané FortiGate par site
        from naica.netmodel.firewall import normalize_fortigate
        raw = json.loads((Path(__file__).resolve().parent.parent / "tests/fixtures/network/fortigate_raw_fw01.json").read_text())
        for site, (names, _acc) in layout.items():
            db.save_fortigate_snapshot(names["fw"], site, "10.0.0.254", "2026-10-13 10:00:00",
                                       normalize_fortigate(raw, names["fw"], site, "2026-10-13 10:00:00"))
    with db.get_conn() as conn:
        n = conn.execute("SELECT COUNT(*) c FROM devices").fetchone()["c"]
        dev_ids = [r[0] for r in conn.execute("SELECT id FROM devices")]
        batch, t0 = [], time.time()
        for i in range(snmp_rows):
            batch.append((rnd.choice(dev_ids), f"Gi0/{i % 24}", "2026-10-01 00:00:00", 1.0, 1.0, 0, 0, "up", 10.0, 20.0))
            if len(batch) == 50000:
                conn.executemany("INSERT INTO snmp_metrics(device_id,interface_name,collected_at,in_bps,out_bps,in_errors,out_errors,oper_status,cpu_pct,mem_pct) VALUES(?,?,?,?,?,?,?,?,?,?)", batch)
                batch = []
        if batch:
            conn.executemany("INSERT INTO snmp_metrics(device_id,interface_name,collected_at,in_bps,out_bps,in_errors,out_errors,oper_status,cpu_pct,mem_pct) VALUES(?,?,?,?,?,?,?,?,?,?)", batch)
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sites", type=int, default=12)
    ap.add_argument("--per-site", type=int, default=22)
    ap.add_argument("--snmp-rows", type=int, default=1_000_000)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="naica_bench_"))
    db.DB_PATH = tmp / "bench.db"
    db.init_db()
    try:
        n = seed(args.sites, args.per_site, args.snmp_rows)
        from fastapi.testclient import TestClient
        from api.server import app
        from api.rest import require_viewer
        app.dependency_overrides[require_viewer] = lambda: {"username": "bench", "role": "admin"}
        client = TestClient(app)

        counter = {"n": 0}
        real_connect = db.sqlite3.connect

        def counting_connect(*a, **k):
            conn = real_connect(*a, **k)
            counter["conns"] = counter.get("conns", 0) + 1
            conn.set_trace_callback(lambda s: counter.__setitem__("n", counter["n"] + 1))
            return conn
        db.sqlite3.connect = counting_connect

        results = {"devices": n, "snmp_rows": args.snmp_rows, "endpoints": {}}
        for path in ["/api/v1/overview", "/api/v1/devices", "/api/v1/topology", "/api/v1/sites", "/api/v1/ipam",
                     "/api/v1/sites/Site00/topology", "/api/v1/sites/Site00/vlans/10"]:
            ts, q, size, status = [], [], 0, None
            for _ in range(args.runs):
                counter["n"] = 0
                counter["conns"] = 0
                t = time.perf_counter()
                r = client.get(path)
                ts.append((time.perf_counter() - t) * 1000)
                q.append(counter["n"])
                status, size = r.status_code, len(r.content)
            results["endpoints"][path] = {
                "status": status, "median_ms": round(statistics.median(ts), 1), "max_ms": round(max(ts), 1),
                "sql_statements": q[-1], "db_connections": counter["conns"], "bytes": size,
            }
        db.sqlite3.connect = real_connect
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            print(f"fleet: {n} devices, {args.snmp_rows} snmp rows")
            print(f"{'endpoint':34}{'status':>7}{'median ms':>11}{'max ms':>9}{'SQL stmts':>11}{'conns':>7}{'KB':>8}")
            for p, v in results["endpoints"].items():
                print(f"{p:34}{v['status']:>7}{v['median_ms']:>11}{v['max_ms']:>9}{v['sql_statements']:>11}{v['db_connections']:>7}{v['bytes'] // 1024:>8}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
