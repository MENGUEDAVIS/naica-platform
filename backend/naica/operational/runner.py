"""
Cycle d'évaluation opérationnelle en tâche de fond (RC2 Phase 1).

Avant : les alertes/incidents canoniques n'existaient que si quelqu'un ouvrait /sites/{site}/operations.
Maintenant : `run_operational_cycle()` est le moteur PRIMAIRE. Les lectures HTTP ne sont jamais nécessaires
pour créer une alerte ou un incident.

Propriétés :
  - hors ligne : travaille sur les preuves PERSISTÉES ; ne déclenche aucune collecte réseau
    (ping, SSH, SNMP, FortiGate) — le couplage avec les sondes est volontairement absent ;
  - idempotent : N cycles successifs sur les mêmes preuves = même état (dédoublonnage par empreinte) ;
  - redémarrage sûr : un bail applicatif (`operational_locks`, expirable) évite deux évaluateurs
    simultanés ; après crash le bail expire seul ; rien n'est « à moitié » persisté (une transaction par site) ;
  - échecs visibles : chaque cycle écrit une ligne `operational_runs` (statut, sites en échec, erreurs).
"""

import json
import os
import socket
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from naica.database import db

LOCK_NAME = "operational-eval"
LOCK_TTL_SECONDS = 600
_OWNER = f"{socket.gethostname()}:{os.getpid()}"


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def acquire_lease(name: str = LOCK_NAME, ttl: int = LOCK_TTL_SECONDS, owner: Optional[str] = None) -> bool:
    owner = owner or _OWNER
    now = _now()
    expires = (datetime.now() + timedelta(seconds=ttl)).strftime("%Y-%m-%d %H:%M:%S")
    with db.get_conn() as c:
        c.execute("DELETE FROM operational_locks WHERE name = ? AND expires_at <= ?", (name, now))
        cur = c.execute(
            "INSERT INTO operational_locks (name, owner, expires_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
            (name, owner, expires),
        )
        c.commit()
        return cur.rowcount == 1


def release_lease(name: str = LOCK_NAME, owner: Optional[str] = None) -> None:
    with db.get_conn() as c:
        c.execute("DELETE FROM operational_locks WHERE name = ? AND owner = ?", (name, owner or _OWNER))
        c.commit()


def _sites() -> List[str]:
    with db.get_conn() as c:
        return [r[0] for r in c.execute(
            "SELECT DISTINCT site FROM devices WHERE site IS NOT NULL AND site != '' ORDER BY site").fetchall()]


def run_operational_cycle(trigger: str = "scheduler", sites: Optional[List[str]] = None,
                          fresh_topology: bool = False, include_legacy: bool = False) -> Dict[str, Any]:
    """Un cycle complet : évaluation de chaque site (+ ingestion des alertes historiques si demandée). Idempotent."""
    from naica.operational import service
    from naica.operational.legacy_adapter import ingest_legacy_alerts

    if not acquire_lease():
        return {"status": "skipped_locked", "trigger": trigger}

    t0 = time.perf_counter()
    with db.get_conn() as c:
        run_id = c.execute("INSERT INTO operational_runs (trigger, started_at, status) VALUES (?, ?, 'running')",
                           (trigger, _now())).lastrowid
        c.commit()

    errors: List[Dict[str, str]] = []
    ok = 0
    legacy_n = 0
    target_sites = sites if sites is not None else _sites()
    status = "failed"
    try:
        if include_legacy:
            try:
                r = ingest_legacy_alerts()
                legacy_n = r["created"] + r["reopened"]
            except Exception as e:  # noqa: BLE001 — visible, ne bloque pas l'évaluation des sites
                errors.append({"stage": "legacy_ingest", "error": f"{type(e).__name__}: {e}"})
        for s in target_sites:
            try:
                # on force le recalcul de l'évaluation ; la topologie reste celle du cache sauf demande explicite
                service.clear_operational_caches(s)
                service.evaluate_site_operations(s, fresh=fresh_topology)
                ok += 1
            except Exception as e:  # noqa: BLE001
                errors.append({"stage": f"site:{s}", "error": f"{type(e).__name__}: {e}"})
        status = "ok" if not errors else ("failed" if ok == 0 and target_sites else "partial")
    finally:
        duration_ms = (time.perf_counter() - t0) * 1000.0
        with db.get_conn() as c:
            c.execute(
                """UPDATE operational_runs SET finished_at=?, status=?, sites_total=?, sites_ok=?, sites_failed=?,
                          legacy_ingested=?, duration_ms=?, errors_json=? WHERE id=?""",
                (_now(), status, len(target_sites), ok,
                 len(target_sites) - ok, legacy_n, duration_ms, json.dumps(errors, ensure_ascii=False), run_id))
            c.commit()
        release_lease()
    return {"status": status, "run_id": run_id, "trigger": trigger, "sites_total": len(target_sites),
            "sites_ok": ok, "sites_failed": len(target_sites) - ok, "legacy_ingested": legacy_n,
            "duration_ms": duration_ms, "errors": errors}


def recent_runs(limit: int = 5) -> List[Dict[str, Any]]:
    import sqlite3
    with db.get_conn() as c:
        c.row_factory = sqlite3.Row
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM operational_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
    for r in rows:
        r["errors"] = json.loads(r.pop("errors_json") or "[]")
    return rows


def status() -> Dict[str, Any]:
    """État de l'évaluation de fond pour l'API (jamais exécutée / dernier cycle / échecs)."""
    runs = recent_runs(5)
    last = runs[0] if runs else None
    stale_after = int(os.environ.get("NAICA_OPERATIONAL_STALE_SECONDS", "900"))
    age = None
    if last and last.get("finished_at"):
        try:
            age = int((datetime.now() - datetime.strptime(last["finished_at"], "%Y-%m-%d %H:%M:%S")).total_seconds())
        except ValueError:
            age = None
    return {
        "ever_run": last is not None,
        "last_run": last,
        "last_run_age_seconds": age,
        "stale": last is None or age is None or age > stale_after,
        "recent_runs": runs,
    }
