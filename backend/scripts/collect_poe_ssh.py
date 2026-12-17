"""Corrige le protocole SSH des PoE durcis et relance leur collecte."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from naica.database import db, init_db
from naica.collect.config_collector import ConfigCollector

HOSTS = ["CM0401PoE01", "CM0401PoE02", "CM0401PoE04", "CM0401PoE05", "CM0401PoE06"]


def main() -> int:
    init_db()
    for h in HOSTS:
        db.set_device_protocol(h, "ssh")
        print(f"protocol ssh -> {h}", flush=True)

    coll = ConfigCollector(verbose=True, log_callback=lambda m: print(m, flush=True))
    ok = ko = 0
    for h in HOSTS:
        res = coll.collect_device(h)
        if res.get("success"):
            ok += 1
            print(f"OK {h} config_id={res.get('config_id')}", flush=True)
        else:
            ko += 1
            print(f"KO {h} {res.get('error') or res}", flush=True)
    print(f"DONE ok={ok} ko={ko}", flush=True)
    return 0 if ko == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
