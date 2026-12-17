"""Planificateurs de traitement (un par famille de constat) + point d'entrée `build_treatment_plan`."""

from typing import Any, Dict, Optional

from naica.compliance.treatment import TreatmentPlan

PLANNERS = {"NAICA-MGMT-001": "telnet", "NAICA-MGMT-005": "vlan1", "NAICA-L2-001": "vlan1",
            "NAICA-LIFE-001": "lifecycle", "NAICA-LIFE-002": "lifecycle", "NAICA-LIFE-003": "lifecycle"}


def build_treatment_plan(hostname: str, policy_id: str, attestations: Optional[Dict[str, Any]] = None,
                         attested_by: Optional[str] = None, site_model: Optional[Dict[str, Any]] = None,
                         plan_input: Optional[Any] = None) -> Optional[TreatmentPlan]:
    """Construit le plan pour (équipement, politique). `site_model` injectable (tests) ; sinon Network Truth du site."""
    from naica.compliance import store
    from naica.compliance.catalog import get_catalog
    from naica.compliance.engine import context_for_device
    from naica.compliance.model import Evaluation
    from naica.compliance.planners import common, telnet, vlan1, lifecycle
    from naica.compliance.treatment import SiteView
    from naica.database import db

    if get_catalog().policy(policy_id) is None or PLANNERS.get(policy_id) is None:
        return None
    if plan_input is None:
        dev = db.get_device_by_hostname(hostname)
        if not dev:
            return None
        ctx = context_for_device(dev)
        cur = {r["policy_id"]: Evaluation(policy_id=r["policy_id"], policy_version=r["policy_version"] or 0,
                                          evaluator_version=r["evaluator_version"] or "", state=r["state"], reason=r["reason"] or "",
                                          evidence=[], evaluated_at=r["evaluated_at"]) for r in store.list_current(dev["id"])}
        # preuves citées : on rejoue l'évaluateur (déterministe, sans effet de bord) pour disposer des extraits
        from naica.compliance.engine import evaluate_all
        for e in evaluate_all(ctx):
            cur[e.policy_id] = e
        if site_model is None:
            from naica.site_intel import _assemble
            site_model = _assemble(dev["site"])
        pi = common.PlanInput(device=dev, ctx=ctx, evaluations=cur, site=SiteView(site_model),
                              attestations=attestations or {}, attested_by=attested_by, collector_ip=_collector_ip())
    else:
        pi = plan_input
        if attestations or attested_by:
            pi = common.PlanInput(device=pi.device, ctx=pi.ctx, evaluations=pi.evaluations, site=pi.site,
                                  attestations=attestations or pi.attestations,
                                  attested_by=attested_by or pi.attested_by,
                                  collector_ip=pi.collector_ip)
    kind = PLANNERS[policy_id]
    if kind == "lifecycle":
        return lifecycle.build_plan(pi, policy_id)
    return (telnet if kind == "telnet" else vlan1).build_plan(pi)


def _collector_ip() -> Optional[str]:
    try:
        from config.loader import load_settings
        raw = load_settings().raw()
        return (raw.get("collection") or {}).get("collector_ip") or (raw.get("naica") or {}).get("collector_ip")
    except Exception:
        return None
