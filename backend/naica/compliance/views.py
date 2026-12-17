"""Vues agrégées : familles de contrôles, détail de politique, vues par référentiel, évaluations d'un équipement.

Principe : un résultat technique est calculé UNE fois par (équipement, politique). Les vues par référentiel ne
font que REGROUPER ces résultats : une politique mappée à trois référentiels apparaît dans trois vues mais n'est
comptée qu'une fois dans tout total « global »."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from naica.compliance import model as M, store
from naica.compliance.catalog import get_catalog
from naica.compliance.governance import governance_for

SEV_RANK = {"CRITIQUE": 0, "HAUTE": 1, "MOYENNE": 2}
_TS = "%Y-%m-%d %H:%M:%S"


def _annotated(rows: List[Dict[str, Any]], now: datetime) -> List[Dict[str, Any]]:
    exc = store.list_exceptions()
    out = []
    for r in rows:
        g = governance_for({"hostname": r["hostname"], "site": r["site"], "role": r["role"]}, r["policy_id"], r["state"], exc, now)
        out.append({**r, "governance_status": g["governance_status"], "exception": g["exception"]})
    return out


def _counts(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    c = Counter(r["state"] for r in rows)
    return {s: c.get(s, 0) for s in M.STATES}


def _trend(policy_ids: List[str], rows: List[Dict[str, Any]], now: datetime, days: int = 7) -> Dict[str, Any]:
    before = store.states_at((now - timedelta(days=days)).strftime(_TS))
    ids = set(policy_ids)
    fail_before = sum(1 for (d, p), s in before.items() if p in ids and s == M.FAIL)
    fail_now = sum(1 for r in rows if r["policy_id"] in ids and r["state"] == M.FAIL)
    return {"days": days, "fail_before": fail_before, "fail_now": fail_now, "delta": fail_now - fail_before,
            "direction": "up" if fail_now > fail_before else "down" if fail_now < fail_before else "flat"}


def _mapping_summary(policies: List[M.Policy]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for p in policies:
        for m in p.framework_mappings:
            s = out.setdefault(m.framework, {"policies": set(), "controls": set(), "topics": set()})
            s["policies"].add(p.id)
            (s["controls"] if m.control_id else s["topics"]).add(m.control_id or m.topic)
    return {f: {"policies": len(v["policies"]), "controls": sorted(v["controls"]), "topics": sorted(v["topics"])} for f, v in out.items()}


def families_overview(now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now()
    cat = get_catalog()
    rows = _annotated(store.list_current(), now)
    treatments = store.list_treatments()
    out = []
    for fam in cat.families.values():
        pols = [p for p in cat.active_policies() if p.family == fam.id]
        ids = [p.id for p in pols]
        frows = [r for r in rows if r["policy_id"] in ids]
        fails = [r for r in frows if r["state"] == M.FAIL]
        sev = min((cat.policy(r["policy_id"]).severity for r in fails), key=lambda s: SEV_RANK[s], default=None)
        tstat = Counter(t["status"] for t in treatments if t["policy_id"] in ids)
        out.append({
            "id": fam.id, "title": fam.title, "objective": fam.objective,
            "policies": [{"id": p.id, "title": p.title, "severity": p.severity,
                          "counts": _counts([r for r in frows if r["policy_id"] == p.id])} for p in pols],
            "policy_count": len(pols), "counts": _counts(frows),
            "affected_devices": len({r["device_id"] for r in fails}), "affected_sites": sorted({r["site"] for r in fails if r["site"]}),
            "severity": sev, "trend": _trend(ids, rows, now), "framework_mappings": _mapping_summary(pols),
            "treatment_status": dict(tstat),
            "governance": {"accepted_exceptions": sum(1 for r in fails if r["governance_status"] == M.GOV_EXCEPTION),
                           "expired_exceptions": sum(1 for r in fails if r["governance_status"] == M.GOV_EXPIRED)},
            "coverage_note": None if pols else "Aucune politique active dans cette famille : absence de constat ≠ conformité.",
        })
    return {"generated_at": now.strftime(_TS), "families": out, "catalog_version": cat.version}


def policy_summary(p: M.Policy) -> Dict[str, Any]:
    return {"id": p.id, "title": p.title, "severity": p.severity, "family": p.family, "version": p.version, "status": p.status,
            "legacy_ids": p.legacy_ids, "frameworks": sorted({m.framework for m in p.framework_mappings}),
            "internal_only": not p.framework_mappings}


def policy_detail(policy_id: str, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    now = now or datetime.now()
    cat = get_catalog()
    p = cat.policy(policy_id)
    if p is None:
        return None
    rows = _annotated(store.list_current(policy_id=policy_id), now)
    fails = [r for r in rows if r["state"] == M.FAIL]
    d = p.to_dict()
    d["framework_mappings"] = [{**m.to_dict(), "framework_name": cat.frameworks[m.framework].name,
                                "control": (cat.frameworks[m.framework].controls[m.control_id].to_dict()
                                            if m.control_id else None),
                                "framework_url": cat.frameworks[m.framework].url} for m in p.framework_mappings]
    d["family_title"] = cat.families[p.family].title
    d["how_evaluated"] = {"evaluator": p.evaluator, "evaluator_version": p.evaluator_version,
                          "evidence_requirements": [e.to_dict() for e in p.evidence_requirements],
                          "unknown_rule": "Preuve requise absente ou ambiguë ⇒ UNKNOWN (jamais PASS).",
                          "applicability": p.applicability.to_dict()}
    d["results"] = {"counts": _counts(rows), "total": len(rows)}
    d["affected_assets"] = [{"hostname": r["hostname"], "site": r["site"], "state": r["state"], "reason": r["reason"],
                             "since": r["state_since"], "governance_status": r["governance_status"],
                             "exception": r["exception"], "evidence": r["evidence"]} for r in fails]
    d["exceptions"] = store.list_exceptions(policy_id=policy_id)
    d["treatments"] = store.list_treatments(policy_id)
    d["treatment_planner"] = p.remediation_strategy.get("planner")
    return d


def frameworks_overview() -> Dict[str, Any]:
    cat = get_catalog()
    return {"frameworks": [{"id": f.id, "name": f.name, "publisher": f.publisher, "url": f.url, "license_note": f.license_note,
                            "policies": len(cat.policies_for_framework(f.id)),
                            "controls_registered": len(f.controls)} for f in cat.frameworks.values()],
            "internal_only": [policy_summary(p) for p in cat.internal_only()],
            "total_policies": len(cat.policies)}


def framework_view(framework_id: str, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    now = now or datetime.now()
    cat = get_catalog()
    fw = cat.frameworks.get(framework_id)
    if fw is None:
        return None
    rows = store.list_current()
    by_pol: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_pol[r["policy_id"]].append(r)
    groups: Dict[str, Dict[str, Any]] = {}
    for p in cat.policies_for_framework(framework_id):
        for m in p.framework_mappings:
            if m.framework != framework_id:
                continue
            key = m.control_id or f"topic:{m.topic}"
            g = groups.setdefault(key, {"control_id": m.control_id, "topic": m.topic,
                                        "short_title": fw.controls[m.control_id].short_title if m.control_id else m.topic,
                                        "verified": fw.controls[m.control_id].verified if m.control_id else False, "policies": []})
            g["policies"].append({"id": p.id, "title": p.title, "relationship": m.relationship, "confidence": m.confidence,
                                  "review_status": m.review_status, "note": m.note,
                                  "counts": _counts(by_pol.get(p.id, []))})
    uniq = {p.id for p in cat.policies_for_framework(framework_id)}
    total = _counts([r for pid in uniq for r in by_pol.get(pid, [])])
    return {"framework": {"id": fw.id, "name": fw.name, "url": fw.url, "license_note": fw.license_note},
            "controls": sorted(groups.values(), key=lambda g: (g["control_id"] is None, g["control_id"] or g["topic"])),
            "unique_policies": len(uniq), "evaluation_counts": total,
            "note": "Chaque évaluation n'est comptée qu'une fois : une politique mappée à plusieurs contrôles est listée sous chacun, "
                    "mais ses résultats ne sont pas additionnés plusieurs fois dans `evaluation_counts`."}


def device_evaluations(hostname: str, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    from naica.database import db
    now = now or datetime.now()
    dev = db.get_device_by_hostname(hostname)
    if not dev:
        return []
    cat = get_catalog()
    rows = _annotated(store.list_current(device_id=dev["id"]), now)
    return [{"policy_id": r["policy_id"], "title": cat.policy(r["policy_id"]).title if cat.policy(r["policy_id"]) else r["policy_id"],
             "family": cat.policy(r["policy_id"]).family if cat.policy(r["policy_id"]) else None,
             "severity": cat.policy(r["policy_id"]).severity if cat.policy(r["policy_id"]) else None,
             "state": r["state"], "reason": r["reason"], "evidence": r["evidence"], "evaluator_version": r["evaluator_version"],
             "evaluated_at": r["evaluated_at"], "since": r["state_since"], "stale": r["stale"],
             "governance_status": r["governance_status"], "exception": r["exception"],
             "planner": cat.policy(r["policy_id"]).remediation_strategy.get("planner") if cat.policy(r["policy_id"]) else None}
            for r in rows]
