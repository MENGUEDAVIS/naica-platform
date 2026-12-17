"""Offline R4 scale probe: only a newly created disposable SQLite database.

Run from repository root with PYTHONPATH=backend. No database path/URL argument
exists intentionally: this script cannot target the runtime database.
"""
import json
import platform
import statistics
import tempfile
import time
from pathlib import Path

from naica.database import db


def measured(fn, repetitions=5):
    samples = []
    for _ in range(repetitions):
        started = time.perf_counter()
        fn()
        samples.append(round((time.perf_counter() - started) * 1000, 3))
    return {"samples_ms": samples, "median_ms": statistics.median(samples), "max_ms": max(samples)}


def run():
    from naica.analyze import wan_monitor
    from naica.executive.facts import clear_cache, get_overview
    from naica.retention import load_policy, run_retention
    result = {"scope": "DISPOSABLE_SYNTHETIC_SQLITE", "python": platform.python_version(),
              "os": platform.system(), "devices": 100, "wan_rows": 500000, "snmp_rows": 0,
              "not_measured": ["PostgreSQL", "5M SNMP", "full findings/CVE workload", "HTTP transport", "production before/after"]}
    original_path = db.DB_PATH
    with tempfile.TemporaryDirectory(prefix="naica_r4_benchmark_") as directory:
        db.DB_PATH = Path(directory) / "synthetic.db"
        try:
            started = time.perf_counter()
            db.init_db()
            result["initial_schema_ms"] = round((time.perf_counter() - started) * 1000, 3)
            with db.get_conn() as conn:
                conn.executemany("INSERT INTO devices(hostname,ip,site,role) VALUES(?,?,?,?)",
                                 ((f"BENCH_{i}", f"192.0.2.{i+1}", f"SITE_{i//10}", "access") for i in range(100)))
                # 20 link partitions, monotonically increasing ids; all old enough
                # to exercise retention instead of manufacturing current health.
                conn.executemany("INSERT INTO wan_probes(probed_at,site,operator,target,status,up,probe_source) VALUES(?,?,?,?,?,?,?)",
                                 ((f"2020-01-{1+i%28:02d} 12:00:00", f"SITE_{(i//2)%10}",
                                   "OP_A" if i%2 else "OP_B", "192.0.2.250", "ok", 1, "ping")
                                  for i in range(result["wan_rows"])))
            result["latest_wan_state"] = measured(wan_monitor.latest_weather)
            clear_cache()
            result["executive_cold_ms"] = measured(lambda: get_overview(fresh=True), repetitions=3)
            result["executive_warm_ms"] = measured(get_overview)
            result["startup_existing_schema"] = measured(db.init_db, repetitions=3)
            started = time.perf_counter()
            with db.get_conn() as conn:
                cleanup = run_retention(conn, load_policy({}))
            result["retention"] = {"runtime_ms": round((time.perf_counter()-started)*1000, 3),
                                   "rows_deleted": cleanup["total_deleted"], "errors": cleanup["errors"]}
            result["db_file_bytes_before_disposal"] = db.DB_PATH.stat().st_size
        finally:
            clear_cache()
            db.DB_PATH = original_path
    return result


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
