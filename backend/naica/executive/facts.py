"""
NAICA — Decision Intelligence : collecte des FAITS depuis les moteurs / projections existants (lecture seule).

Aucune nouvelle source de vérité : on lit `site_assurance_projection`, `incident_projection`, le plan de renouvellement
(`naica.assurance.service.renewal_plan`), les constats CVE + applicabilité, les lacunes de connaissance, la dernière mesure
WAN par lien, les évaluations de conformité et les tickets opérationnels.

Garde-fous :
  - lecture SQLite uniquement ; AUCUNE sonde WAN, collecte, ni appel réseau (on n'appelle PAS `latest_weather()`,
    qui déclenche `probe_async()` quand la base est vide) ;
  - une source indisponible n'abat pas la vue : elle est consignée dans `data_gaps` et l'état correspondant reste UNKNOWN.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from naica.database import db

STRUCTURAL = ("core", "firewall", "distribution")
_CACHE_TTL_S = 30.0
_cache: Dict[str, Any] = {"at": 0.0, "payload": None}


def _parse_ts(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S.%f"):
        try:
            return datetime.strptime(str(raw)[:26], fmt)
        except ValueError:
            continue
    return None


def gather_facts() -> Dict[str, Any]:
    gaps_log: List[Dict[str, str]] = []
    facts: Dict[str, Any] = {"generated_at": datetime.now().isoformat(timespec="seconds"), "sites": {}, "renewal_items": [], "incidents": [],
                             "cves": [], "gaps": [], "wan": {}, "compliance": {}, "compliance_history": [], "tickets": [],
                             "incidents_known": True, "data_gaps": gaps_log}

    def _guard(name: str, fn):
        try:
            return fn()
        except Exception as e:  # une source en panne ne doit pas abattre la synthèse
            gaps_log.append({"source": name, "reason": f"{type(e).__name__}: {e}"[:200]})
            return None

    # --- sites, projections (site_assurance_projection) ---
    def _sites() -> None:
        from naica.events.projections import get_site_assurance_projection
        with db.get_conn() as c:
            dev_rows = c.execute(
                "SELECT site, role, COUNT(*) n, "
                "SUM(CASE WHEN is_online = 1 THEN 1 ELSE 0 END) AS online_n, "
                "AVG(CASE WHEN ping_latency_ms IS NOT NULL AND ping_latency_ms > 0 THEN ping_latency_ms END) AS avg_lat "
                "FROM devices WHERE site IS NOT NULL AND site != '' AND COALESCE(role, '') != 'retired' "
                "GROUP BY site, role"
            ).fetchall()
            names = {r["site"] for r in dev_rows}
            proj_sites = {r[0] for r in c.execute("SELECT site FROM site_assurance_projection").fetchall() if r[0] and str(r[0]).lower() != "flotte"}
            struct: Dict[str, bool] = {}
            site_dev_total: Dict[str, int] = {}
            site_dev_online: Dict[str, int] = {}
            site_lat_vals: Dict[str, List[float]] = {}
            for r in dev_rows:
                sname = r["site"]
                site_dev_total[sname] = site_dev_total.get(sname, 0) + int(r["n"] or 0)
                site_dev_online[sname] = site_dev_online.get(sname, 0) + int(r["online_n"] or 0)
                if r["avg_lat"] is not None:
                    site_lat_vals.setdefault(sname, []).append(float(r["avg_lat"]))
                if str(r["role"] or "").lower() in STRUCTURAL:
                    struct[sname] = True
            scores_by_site = {}
            try:
                scores_by_site = db.get_latest_scores_by_site() or {}
            except Exception:
                scores_by_site = {}
            newest: Optional[datetime] = None
            for s in sorted(names | proj_sites):
                p = get_site_assurance_projection(s, conn=c)
                lats = site_lat_vals.get(s) or []
                avg_lat = round(sum(lats) / len(lats), 1) if lats else None
                sec_score = scores_by_site.get(s)
                facts["sites"][s] = {
                    "trust_state": (p or {}).get("trust_state") or "UNKNOWN",
                    "coverage": (p or {}).get("governing_coverage"),
                    "open_incidents": (p or {}).get("active_incidents_count", 0),
                    "has_projection": p is not None,
                    "has_structural_devices": struct.get(s, False),
                    "devices_total": site_dev_total.get(s, 0),
                    "devices_online": site_dev_online.get(s, 0),
                    "avg_latency_ms": avg_lat,
                    "security_score": round(float(sec_score), 1) if sec_score is not None else None,
                }
                ts = _parse_ts((p or {}).get("updated_at"))
                if ts and (newest is None or ts > newest):
                    newest = ts
            if newest is None:
                facts["freshness"] = "unknown"
            else:
                facts["freshness"] = "fresh" if datetime.now() - newest < timedelta(hours=24) else "stale"
    _guard("site_assurance_projection", _sites)

    # --- incidents ouverts (incident_projection) ---
    def _incidents() -> None:
        from naica.events.projections import get_incident_projection
        with db.get_conn() as c:
            ids = [r[0] for r in c.execute("SELECT incident_id FROM incident_projection WHERE status = 'OPEN'").fetchall()]
            for i in ids:
                p = get_incident_projection(i, conn=c)
                if p:
                    pj = p.get("projection") or {}
                    facts["incidents"].append({"id": p["incident_id"], "site": p["site"], "title": p["title"], "kind": p["kind"], "status": p["status"],
                                               "severity": p["severity"], "alert_count": p["alert_count"], "primary_device": p["primary_device"],
                                               "owner": pj.get("owner"), "created_at": pj.get("created_at")})
    if _guard("incident_projection", _incidents) is None and any(g["source"] == "incident_projection" for g in gaps_log):
        facts["incidents_known"] = False

    # --- plan de renouvellement (moteur existant, lecture des évaluations stockées ; aucun appel réseau) ---
    def _renewal() -> None:
        from naica.assurance import service, store
        # Identités lues en UNE connexion et passées au moteur (il en ouvrait une par équipement : N+1 mesuré à 68 ouvertures).
        devices = db.list_devices()
        ids = [d["id"] for d in devices if d.get("id") and (d.get("role") or "") != "server"]
        identities = store.get_identities_by_device_ids(ids)
        pids = [(((i.get("product") or {}).get("exact_pid") or {}).get("value")) for i in identities.values()]
        with store.cache_memo():                           # mémoïsation limitée à ce calcul : aucune valeur retenue après le bloc
            store.prefetch_cache("cisco_eox", pids)        # une connexion pour toutes les entrées du cache EoX (hits et absences)
            plan = service.renewal_plan(devices=devices, identities=identities, identities_complete=True)
        for i in plan.get("items", []):
            facts["renewal_items"].append({k: i.get(k) for k in ("hostname", "site", "role", "score", "horizon", "unknown_components",
                                                                 "priority_may_be_underestimated", "rationale")})
    _guard("renewal_plan", _renewal)

    # --- CVE + applicabilité ---
    def _cves() -> None:
        with db.get_conn() as c:
            rows = c.execute("""SELECT f.cve_id, f.cvss_score, f.applicability, f.is_resolved, d.hostname, d.role, d.site
                                FROM cve_findings f JOIN devices d ON d.id = f.device_id""").fetchall()
        for r in rows:
            facts["cves"].append({"cve_id": r["cve_id"], "cvss": r["cvss_score"], "applicability": r["applicability"], "resolved": bool(r["is_resolved"]),
                                  "hostname": r["hostname"], "role": r["role"], "site": r["site"]})
    _guard("cve_findings", _cves)

    # --- lacunes de connaissance ---
    def _gaps() -> None:
        from naica.assurance import store
        facts["gaps"] = [{"code": g.get("code"), "site": g.get("site"), "message": g.get("message"), "impact": g.get("impact")}
                         for g in store.list_gaps()]
    _guard("knowledge_gaps", _gaps)

    # --- WAN : dernière mesure par lien, lecture SQL seule ---
    def _wan() -> None:
        from naica.analyze.wan_monitor import _latest_probe_rows
        for r in _latest_probe_rows():
            d = dict(r)
            facts["wan"].setdefault(d["site"], []).append({"operator": d.get("operator"), "status": d.get("status"), "observed_at": d.get("probed_at")})
    _guard("wan_probes", _wan)

    # --- conformité (evaluations de politiques) + historique des scores ---
    def _compliance() -> None:
        with db.get_conn() as c:
            for r in c.execute("""SELECT d.site, pe.state, COUNT(*) n FROM policy_evaluations pe JOIN devices d ON d.id = pe.device_id
                                  WHERE pe.state IN ('PASS','FAIL') GROUP BY d.site, pe.state""").fetchall():
                b = facts["compliance"].setdefault(r["site"], {"pass": 0, "fail": 0})
                b["pass" if r["state"] == "PASS" else "fail"] += int(r["n"])
            facts["compliance_history"] = [{"day": r["day"], "avg": r["avg"]} for r in c.execute(
                """SELECT SUBSTR(CAST(scored_at AS TEXT), 1, 10) AS day, AVG(score) AS avg
                   FROM compliance_scores
                   WHERE scored_at >= ?
                   GROUP BY SUBSTR(CAST(scored_at AS TEXT), 1, 10)
                   ORDER BY day""",
                (db._since(days=90),),
            ).fetchall()]
            avg_row = c.execute(
                """SELECT AVG(cs.score) AS avg_score
                   FROM compliance_scores cs
                   JOIN (SELECT device_id, MAX(id) AS mid FROM compliance_scores WHERE device_id IS NOT NULL GROUP BY device_id) l
                     ON cs.id = l.mid"""
            ).fetchone()
            facts["compliance_avg_score"] = (
                round(float(avg_row["avg_score"]), 1)
                if avg_row and avg_row["avg_score"] is not None
                else None
            )
    _guard("compliance", _compliance)

    # --- veille externe : signaux déjà évalués (lecture seule, aucune acquisition) ---
    def _watch() -> None:
        from naica.executive.watch_signals import gather
        with db.get_conn() as c:
            facts["watch"] = gather(c)
    _guard("watch", _watch)

    # --- tickets opérationnels ---
    def _tickets() -> None:
        with db.get_conn() as c:
            facts["tickets"] = [dict(r) for r in c.execute(
                "SELECT id, title, site, status, created_by, incident_id FROM operational_tickets ORDER BY created_at DESC LIMIT 200").fetchall()]
    _guard("operational_tickets", _tickets)

    try:
        from config.loader import load_settings
        from naica.executive.governance import ExecutivePolicy
        configured = load_settings().raw().get("executive_governance") or {}
        policy = ExecutivePolicy.from_mapping(configured)
        facts["governance_policy"] = {"renewal_wave_threshold": policy.renewal_wave_threshold}
    except Exception as exc:
        # Invalid configuration is visible; the historical default remains in force.
        gaps_log.append({"source": "executive_governance", "reason": f"{type(exc).__name__}: invalid or unavailable policy"})
    return facts


def get_overview(fresh: bool = False) -> Dict[str, Any]:
    """Réponse agrégée unique. Cache court (30 s) ; `generated_at` et `freshness` restent visibles — la fraîcheur n'est pas masquée."""
    from naica.executive.engine import build_overview
    now = time.monotonic()
    if not fresh and _cache["payload"] is not None and now - _cache["at"] < _CACHE_TTL_S:
        return {**_cache["payload"], "cache": {"hit": True, "age_s": round(now - _cache["at"], 1), "ttl_s": _CACHE_TTL_S}}
    payload = build_overview(gather_facts())
    _cache.update(at=now, payload=payload)
    return {**payload, "cache": {"hit": False, "age_s": 0.0, "ttl_s": _CACHE_TTL_S}}


def clear_cache() -> None:
    _cache.update(at=0.0, payload=None)
