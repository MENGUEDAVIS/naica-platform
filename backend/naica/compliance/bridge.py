"""
Passerelle de compatibilité : les politiques migrées sont évaluées par le nouveau moteur, et leurs FAIL sont
projetés dans la table historique `findings` (avec l'ancien rule_id) pour que /findings, les rapports, les
baselines et l'UI existants continuent de fonctionner. UNKNOWN / NOT_APPLICABLE / ERROR ne créent ni finding
ni pénalité de score (ils restent visibles dans policy_evaluations)."""

from typing import Any, Dict, List, Optional

from naica.compliance import model as M, store
from naica.compliance.catalog import get_catalog
from naica.compliance.engine import context_for_device, evaluate_all


def migrated_legacy_ids() -> Dict[str, str]:
    """{ancien rule_id: policy_id}."""
    cat = get_catalog()
    return {lid: p.id for p in cat.active_policies() for lid in p.legacy_ids}


def evaluate_and_store(device: Dict[str, Any], config_text: Optional[str] = None) -> List[M.Evaluation]:
    ctx = context_for_device(device, config_text=config_text)
    evs = evaluate_all(ctx)
    for e in evs:
        store.save_evaluation(device["id"], e, ctx.config_id)
    return evs


def legacy_view(evs: List[M.Evaluation]) -> List[Dict[str, Any]]:
    """Évaluations FAIL au format finding historique."""
    cat = get_catalog()
    out = []
    for e in evs:
        if e.state != M.FAIL:
            continue
        p = cat.policy(e.policy_id)
        out.append({"rule_id": p.legacy_ids[0] if p.legacy_ids else p.id, "policy_id": p.id, "name": p.title,
                    "severity": p.severity, "description": e.reason,
                    "remediation": p.remediation_strategy.get("legacy_hint", "")})
    return out
