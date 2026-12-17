"""
Rapport de conformité structuré (aucune prose générée par LLM).

Par famille de contrôles : objectif, preuves, état courant, évolution depuis la dernière évaluation de référence,
impact systémique (équipements/sites), avancement des traitements, exceptions acceptées, prochaine action
recommandée — toutes déterministes."""

from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from naica.compliance import model as M, store
from naica.compliance.catalog import get_catalog
from naica.compliance.views import _annotated, _counts, SEV_RANK

_TS = "%Y-%m-%d %H:%M:%S"


def _next_action(policy: M.Policy, rows: List[Dict[str, Any]], treat: Dict[str, str]) -> Optional[str]:
    fails = [r for r in rows if r["state"] == M.FAIL]
    open_fails = [r for r in fails if r["governance_status"] != M.GOV_EXCEPTION]
    expired = [r for r in fails if r["governance_status"] == M.GOV_EXPIRED]
    unknown = [r for r in rows if r["state"] == M.UNKNOWN]
    if expired:
        return f"Renouveler ou lever l'exception expirée ({len(expired)} équipement(s)) — {policy.id}."
    if open_fails:
        planner = policy.remediation_strategy.get("planner")
        st = treat.get(policy.id)
        if st in ("in_progress", "planned"):
            return f"Poursuivre le traitement {st} de {policy.id} ({len(open_fails)} équipement(s) encore en écart)."
        return (f"Ouvrir le plan de traitement de {policy.id} ({len(open_fails)} équipement(s))"
                + (f" — planificateur « {planner} »." if planner else " — remédiation à définir (pas de planificateur)."))
    if unknown:
        kinds = ", ".join(sorted({e.kind for e in policy.evidence_requirements if e.required}))
        return f"Collecter la preuve manquante ({kinds}) pour {len(unknown)} équipement(s) : état inconnu ≠ conforme."
    return None


def build_report(days: int = 7, now: Optional[datetime] = None, sites: Optional[List[str]] = None) -> Dict[str, Any]:
    """`sites` restreint le rapport aux équipements de ces sites (None = flotte entière)."""
    now = now or datetime.now()
    cat = get_catalog()
    rows = _annotated(store.list_current(), now)
    if sites is not None:
        rows = [r for r in rows if r.get("site") in set(sites)]
    before = store.states_at((now - timedelta(days=days)).strftime(_TS))
    treat = {t["policy_id"]: t["status"] for t in store.list_treatments()}
    exc = store.list_exceptions(status="approved")
    fam_out, pol_out = [], []
    for fam in cat.families.values():
        pols = [p for p in cat.active_policies() if p.family == fam.id]
        frows = [r for r in rows if r["policy_id"] in {p.id for p in pols}]
        fails = [r for r in frows if r["state"] == M.FAIL]
        new_fail, resolved = [], []
        for r in frows:
            prev = before.get((r["device_id"], r["policy_id"]))
            if r["state"] == M.FAIL and prev != M.FAIL:
                new_fail.append({"hostname": r["hostname"], "policy_id": r["policy_id"], "previous": prev})
            if prev == M.FAIL and r["state"] != M.FAIL:
                resolved.append({"hostname": r["hostname"], "policy_id": r["policy_id"], "now": r["state"]})
        actions = []
        for p in pols:
            prow = [r for r in frows if r["policy_id"] == p.id]
            counts = _counts(prow)
            na = _next_action(p, prow, treat)
            top_reasons = Counter(r["reason"] for r in prow if r["state"] == M.FAIL).most_common(2)
            pol_out.append({
                "policy_id": p.id, "title": p.title, "family": fam.id, "severity": p.severity, "control_objective": p.security_objective,
                "counts": counts, "evidence": [{"hostname": r["hostname"], "reason": r["reason"],
                                                "excerpt": [x for e in r["evidence"] for x in e.get("excerpt", [])][:2]} for r in prow if r["state"] == M.FAIL][:5],
                "top_reasons": [{"reason": t, "count": n} for t, n in top_reasons],
                "treatment_status": treat.get(p.id), "next_action": na,
                "frameworks": sorted({m.framework for m in p.framework_mappings})})
            if na:
                actions.append(na)
        fam_out.append({
            "id": fam.id, "title": fam.title, "control_objective": fam.objective, "counts": _counts(frows),
            "systemic_impact": {"devices": len({r["device_id"] for r in fails}), "sites": sorted({r["site"] for r in fails if r["site"]}),
                                "highest_severity": min((cat.policy(r["policy_id"]).severity for r in fails), key=lambda s: SEV_RANK[s], default=None)},
            "change_since_previous": {"reference_date": (now - timedelta(days=days)).strftime(_TS), "new_failures": new_fail, "resolved": resolved,
                                      "net": len(new_fail) - len(resolved)},
            "treatment_progress": dict(Counter(t["status"] for t in store.list_treatments() if t["policy_id"] in {p.id for p in pols})),
            "accepted_exceptions": [{"policy_id": r["policy_id"], "hostname": r["hostname"], **{k: r["exception"][k] for k in ("owner", "expires_at", "days_left", "compensating_controls")}}
                                    for r in fails if r["governance_status"] == M.GOV_EXCEPTION],
            "expired_exceptions": [{"policy_id": r["policy_id"], "hostname": r["hostname"]} for r in fails if r["governance_status"] == M.GOV_EXPIRED],
            "recommended_next_actions": actions,
            "note": None if pols else "Aucune politique active : absence de constat ≠ conformité."})
    return {"generated_at": now.strftime(_TS), "period_days": days, "catalog_version": cat.version,
            "totals": _counts(rows), "families": fam_out, "policies": pol_out,
            "exceptions": {"approved": len(exc), "expiring_within_30_days": sum(1 for e in exc if 0 <= (datetime.strptime(e["expires_at"][:19], _TS) - now).days <= 30)}}


def render_markdown(rep: Dict[str, Any]) -> str:
    L = [f"# Rapport de conformité — {rep['generated_at']}", "",
         f"Période de comparaison : {rep['period_days']} j · catalogue v{rep['catalog_version']} · évaluations : "
         + ", ".join(f"{k} {v}" for k, v in rep["totals"].items()), ""]
    for f in rep["families"]:
        si = f["systemic_impact"]
        L += [f"## {f['title']}", f"*Objectif* : {f['control_objective']}", "",
              f"- État : " + ", ".join(f"{k} {v}" for k, v in f["counts"].items()),
              f"- Impact systémique : {si['devices']} équipement(s), sites {', '.join(si['sites']) or '—'}, sévérité max {si['highest_severity'] or '—'}",
              f"- Depuis {f['change_since_previous']['reference_date']} : {len(f['change_since_previous']['new_failures'])} nouvel(s) écart(s), "
              f"{len(f['change_since_previous']['resolved'])} résolu(s)",
              f"- Traitements : {f['treatment_progress'] or 'aucun suivi'}"]
        if f["accepted_exceptions"]:
            L.append("- Exceptions acceptées : " + "; ".join(f"{e['policy_id']}@{e['hostname']} (exp. {e['expires_at'][:10]})" for e in f["accepted_exceptions"]))
        if f["expired_exceptions"]:
            L.append("- ⚠ Exceptions expirées : " + "; ".join(f"{e['policy_id']}@{e['hostname']}" for e in f["expired_exceptions"]))
        if f["note"]:
            L.append(f"- {f['note']}")
        for a in f["recommended_next_actions"]:
            L.append(f"- → {a}")
        L.append("")
        for p in (x for x in rep["policies"] if x["family"] == f["id"]):
            L.append(f"### {p['policy_id']} — {p['title']} [{p['severity']}]")
            L.append(f"Résultats : " + ", ".join(f"{k} {v}" for k, v in p["counts"].items() if v))
            for e in p["evidence"]:
                L.append(f"- {e['hostname']} : {e['reason']}" + (f" (`{e['excerpt'][0]}`)" if e["excerpt"] else ""))
            L.append("")
    return "\n".join(L)
