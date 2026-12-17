"""Watch scheduler (R4): prepared, NOT enabled by default.

Two independent gates, both default OFF:
  watch.scheduler.enabled          -> jobs are not even registered with the scheduler
  watch_sources.enabled (per source) -> a registered job still does nothing for a disabled source
Every run holds a lease (naica.persistence.repositories.job_leases): a second start while the first is running is
SKIPPED_OVERLAP, a hung job is only taken over after its max runtime, and a late finisher cannot overwrite the new holder.
Per job: cadence, http timeout, retries with backoff, rate limit, max runtime, last success/failure, estimated next run.
"""
import time
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Optional

from naica.persistence.repositories.job_leases import JobLeaseRepository, guarded_run
from naica.watch import service

JOBS: Dict[str, Dict[str, Any]] = {
    "watch_cisa_kev":   {"source": "cisa_kev",     "cadence": "daily 05:10", "timeout_s": 30, "retries": 2, "backoff_s": 30, "max_runtime_s": 300, "rate_limit_s": 0},
    "watch_first_epss": {"source": "first_epss",   "cadence": "daily 05:20", "timeout_s": 30, "retries": 2, "backoff_s": 30, "max_runtime_s": 300, "rate_limit_s": 0},
    "watch_fortinet":   {"source": "fortinet_csaf", "cadence": "daily 05:30", "timeout_s": 30, "retries": 1, "backoff_s": 60, "max_runtime_s": 900, "rate_limit_s": 0.25},
    "watch_nvd":        {"source": "nvd",          "cadence": "daily 05:40", "timeout_s": 30, "retries": 2, "backoff_s": 30, "max_runtime_s": 900, "rate_limit_s": 6.0},
    "watch_evaluate":   {"source": None,           "cadence": "daily 05:50", "timeout_s": 0,  "retries": 0, "backoff_s": 0,  "max_runtime_s": 600, "rate_limit_s": 0},
}
# Not schedulable yet, stated rather than hidden:
# Cisco PSIRT/EoX need credentials and stay on the assurance providers (their caches are bridged by watch_evaluate).
NOT_SCHEDULABLE = {"cisco_psirt": "CONFIGURED_NOT_VALIDATED: needs credentials",
                   "cisco_eox": "CONFIGURED_NOT_VALIDATED: needs credentials"}


def scheduler_config(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    cfg = ((raw or {}).get("watch") or {}).get("scheduler") or {}
    return {"enabled": cfg.get("enabled") is True, "jobs": cfg.get("jobs") if isinstance(cfg.get("jobs"), dict) else {}}


def job_cadence(name: str, raw: Optional[Dict[str, Any]]) -> str:
    return str(scheduler_config(raw)["jobs"].get(name, {}).get("cadence") or JOBS[name]["cadence"]) if name in JOBS else ""


def next_run_estimate(cadence: str, last_started: Optional[str], now: Optional[datetime] = None) -> Optional[str]:
    now = now or datetime.now()
    parts = cadence.split()
    if len(parts) == 2 and parts[0] == "daily":
        try:
            h, m = map(int, parts[1].split(":"))
        except ValueError:
            return None
        nxt = now.replace(hour=h, minute=m, second=0, microsecond=0)
        return (nxt if nxt > now else nxt + timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    if len(parts) == 3 and parts[0] == "every" and parts[1].isdigit() and parts[2] in ("minutes", "hours"):
        step = timedelta(**{parts[2]: int(parts[1])})
        base = datetime.strptime(last_started, "%Y-%m-%d %H:%M:%S") if last_started else now
        return (base + step).strftime("%Y-%m-%d %H:%M:%S")
    return None


def run_job(name: str, *, http: Optional[Callable[..., Any]] = None, sleep: Callable[[float], None] = time.sleep,
            now: Optional[datetime] = None, repo: Optional[JobLeaseRepository] = None) -> Dict[str, Any]:
    """One guarded run. Safe to call from the scheduler thread, a CLI or a test."""
    from naica.database import db
    spec = JOBS[name]

    def body(still_held: Callable[[], bool]) -> Dict[str, Any]:
        with db.get_conn() as conn:
            if spec["source"] is None:
                return {"evaluated": service.evaluate(conn)}
            row = conn.execute("SELECT enabled FROM watch_sources WHERE id=?", (spec["source"],)).fetchone()
            if not row or not row[0]:
                return {"skipped": "SOURCE_DISABLED"}
            attempt, last_error = 0, None
            while attempt <= spec["retries"]:
                if not still_held():
                    return {"stopped": "LEASE_LOST"}
                try:
                    if spec["source"] == "fortinet_csaf":
                        return service.refresh_fortinet(conn, actor="scheduler", http=http, pause_s=spec["rate_limit_s"], still_held=still_held)
                    if spec["source"] == "nvd":
                        cves = [r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM cve_findings WHERE COALESCE(is_resolved,0)=0")]
                        payload = service.fetch_nvd_cves(cves=cves or None, http=http, sleep_fn=sleep)
                        if not still_held():
                            return {"stopped": "LEASE_LOST"}
                        return service.ingest(conn, "nvd", payload, mode="EXPLICIT_FETCH", actor="scheduler")
                    cves = [r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM cve_findings WHERE COALESCE(is_resolved,0)=0")] \
                        if spec["source"] == "first_epss" else None
                    payload = service.fetch_public(spec["source"], http=http, cves=cves)
                    if not still_held():
                        return {"stopped": "LEASE_LOST"}
                    return service.ingest(conn, spec["source"], payload, mode="EXPLICIT_FETCH", actor="scheduler")
                except service.WatchError as exc:
                    last_error, attempt = exc.code, attempt + 1
                    if attempt <= spec["retries"]:
                        sleep(spec["backoff_s"] * attempt)
            raise RuntimeError("fetch_failed:" + str(last_error))

    return guarded_run(name, body, spec["max_runtime_s"], repo=repo, now=now)


def status(raw: Optional[Dict[str, Any]], repo: Optional[JobLeaseRepository] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    repo = repo or JobLeaseRepository()
    cfg = scheduler_config(raw)
    leases = {r["job_name"]: r for r in repo.list()}
    jobs = []
    for name, spec in JOBS.items():
        lease = leases.get(name) or {}
        cadence = job_cadence(name, raw)
        jobs.append({"job": name, "source": spec["source"], "scheduled": cfg["enabled"], "cadence": cadence,
                     "timeout_s": spec["timeout_s"], "retries": spec["retries"], "rate_limit_s": spec["rate_limit_s"],
                     "max_runtime_s": spec["max_runtime_s"], "running": lease.get("status") == "RUNNING",
                     "last_success": lease.get("last_success_at"), "last_failure": lease.get("last_failure_at"),
                     "last_status": lease.get("last_status"), "last_error": lease.get("last_error"),
                     "overlaps_skipped": lease.get("overlaps_skipped", 0),
                     "next_run": next_run_estimate(cadence, lease.get("last_started_at"), now) if cfg["enabled"] else None})
    return {"scheduler_enabled": cfg["enabled"], "jobs": jobs, "not_schedulable": NOT_SCHEDULABLE}


def register(sched, raw: Dict[str, Any], add: Callable[..., Any]) -> int:
    """Called by main.register_jobs. Registers nothing unless watch.scheduler.enabled is explicitly true."""
    cfg = scheduler_config(raw)
    if not cfg["enabled"]:
        return 0
    n = 0
    for name in JOBS:
        if cfg["jobs"].get(name, {}).get("enabled") is False:
            continue
        cadence = job_cadence(name, raw)
        parts = cadence.split()
        job = lambda n=name: run_job(n)
        if parts[0] == "daily" and len(parts) == 2:
            sched.every().day.at(parts[1]).do(job)
        elif parts[0] == "every" and len(parts) == 3:
            getattr(sched.every(int(parts[1])), parts[2]).do(job)
        else:
            continue
        add(name, cadence, job)
        n += 1
    return n
