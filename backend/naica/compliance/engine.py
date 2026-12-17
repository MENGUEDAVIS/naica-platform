"""
Moteur d'évaluation : applicabilité -> preuves requises -> évaluateur nommé -> Evaluation.

États : PASS · FAIL · UNKNOWN · NOT_APPLICABLE · ERROR.
Règles intangibles (testées) :
  - une preuve requise absente donne UNKNOWN, jamais PASS ;
  - un PASS fondé sur une preuve plus ancienne que `max_age_hours` redevient UNKNOWN ;
  - une exception de l'évaluateur donne ERROR (et non FAIL) ;
  - rien ici ne dépend d'un LLM.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from naica.compliance import model as M
from naica.compliance.catalog import get_catalog
from naica.compliance.evaluators import EVALUATORS, Outcome
from naica.netmodel.evidence import age_hours

SWITCH_ROLES = {"core", "distribution", "access", "poe"}
_TS = "%Y-%m-%d %H:%M:%S"


@dataclass
class EvalContext:
    device: Dict[str, Any]
    running_config: Optional[str] = None
    show_trunk: Optional[str] = None
    show_trunk_at: Optional[str] = None
    extra: Dict[str, str] = field(default_factory=dict)
    collected_at: Optional[str] = None          # dernière observation du running-config
    config_id: Optional[int] = None
    now: datetime = field(default_factory=datetime.now)
    assurance: Dict[str, Any] = field(default_factory=dict)     # identité / cycle de vie / applicabilité (Infrastructure Assurance v4)

    # --- preuves disponibles ---
    def has(self, kind: str) -> bool:
        if kind == "running_config":
            return bool(self.running_config and self.running_config.strip()) and "% Invalid" not in self.running_config[:200]
        if kind == "show_trunk":
            return bool(self.show_trunk and self.show_trunk.strip())
        if kind == "inventory_ip":
            return bool((self.device or {}).get("ip"))
        if kind == "asset_identity":
            return bool(self.assurance.get("identity"))
        if kind in self.extra:
            return bool((self.extra.get(kind) or "").strip())
        return False

    def evidence_at(self, kind: str) -> Optional[str]:
        return self.show_trunk_at if kind == "show_trunk" else (None if kind == "inventory_ip" else self.collected_at)

    # --- attributs dérivés (None = indéterminable) ---
    @property
    def vendor(self) -> Optional[str]:
        role = (self.device.get("role") or "").lower()
        if role == "firewall":
            return "fortinet"
        if role == "server":
            return "other"
        return "cisco"

    @property
    def platform(self) -> Optional[str]:
        if self.vendor != "cisco":
            return None
        v = (self.device.get("ios_version") or "").strip()
        if not v and self.extra.get("show_version"):
            m = re.search(r"Version\s+([\w.()A-Za-z-]+)", self.extra["show_version"])
            v = m.group(1) if m else ""
        if not v:
            return None
        return "ios" if "(" in v else "iosxe"

    def capability(self, cap: str) -> Optional[bool]:
        role = (self.device.get("role") or "").lower()
        cfg = self.running_config or ""
        if cap == "vty":
            return True if self.vendor == "cisco" else False
        if cap == "switching":
            if role in SWITCH_ROLES:
                return True
            if re.search(r"^\s*switchport\b", cfg, re.M | re.I):
                return True
            return False if role in ("router", "firewall", "server") else None
        return None


def _na(policy: M.Policy, reason: str) -> M.Evaluation:
    return M.Evaluation(policy.id, policy.version, policy.evaluator_version, M.NOT_APPLICABLE, reason)


def _unknown(policy: M.Policy, reason: str, ev: Optional[List[M.EvidenceItem]] = None) -> M.Evaluation:
    return M.Evaluation(policy.id, policy.version, policy.evaluator_version, M.UNKNOWN, reason, ev or [])


def check_applicability(policy: M.Policy, ctx: EvalContext) -> Optional[M.Evaluation]:
    """None si applicable ; sinon NOT_APPLICABLE (certain) ou UNKNOWN (applicabilité indéterminable)."""
    a = policy.applicability
    if a.vendors and ctx.vendor not in a.vendors:
        return _na(policy, f"Fournisseur « {ctx.vendor} » hors périmètre ({', '.join(a.vendors)}).")
    if a.platforms:
        if ctx.platform is None:
            if set(a.platforms) < {"ios", "iosxe"}:
                return _unknown(policy, "Plateforme (IOS / IOS-XE) indéterminée : applicabilité non établie.")
        elif ctx.platform not in a.platforms:
            return _na(policy, f"Plateforme « {ctx.platform} » hors périmètre.")
    if a.roles:
        role = (ctx.device.get("role") or "").lower()
        if not role:
            return _unknown(policy, "Rôle d'inventaire absent : applicabilité (rôles " + ", ".join(a.roles) + ") indéterminée.")
        if role not in a.roles:
            return _na(policy, f"Rôle « {role} » hors périmètre ({', '.join(a.roles)}).")
    for cap in a.capabilities:
        c = ctx.capability(cap)
        if c is False:
            return _na(policy, f"Capacité « {cap} » absente de cet équipement.")
        if c is None:
            return _unknown(policy, f"Capacité « {cap} » indéterminable.")
    return None


def evaluate_policy(policy: M.Policy, ctx: EvalContext) -> M.Evaluation:
    stamp = ctx.now.strftime(_TS)
    pre = check_applicability(policy, ctx)
    if pre is not None:
        pre.evaluated_at = stamp
        return pre

    # preuves requises
    missing = [r.kind for r in policy.evidence_requirements if r.required and not ctx.has(r.kind)]
    if missing:
        ev = _unknown(policy, "Preuve requise absente : " + ", ".join(missing) + ". Aucune conclusion tirée de l'absence.")
        ev.evaluated_at = stamp
        return ev

    fn = EVALUATORS[policy.evaluator]
    try:
        out: Outcome = fn(ctx)
        if out.state not in M.STATES:
            raise ValueError(f"état d'évaluateur invalide : {out.state!r}")
    except Exception as e:                      # erreur technique ≠ non-conformité
        return M.Evaluation(policy.id, policy.version, policy.evaluator_version, M.ERROR,
                            f"Erreur de l'évaluateur « {policy.evaluator} » : {type(e).__name__}: {str(e)[:160]}",
                            evaluated_at=stamp)

    stale = False
    for r in policy.evidence_requirements:
        age = age_hours(ctx.evidence_at(r.kind), ctx.now) if r.max_age_hours else None
        if age is not None and age > r.max_age_hours:
            stale = True
    state, reason = out.state, out.reason
    if stale and state == M.PASS:
        state, reason = M.UNKNOWN, f"Preuve trop ancienne (> {int(max(r.max_age_hours or 0 for r in policy.evidence_requirements))} h) : un PASS n'est pas reconduit. {out.reason}"
    for item in out.evidence:
        item.collected_at = item.collected_at or ctx.evidence_at(item.kind)
    return M.Evaluation(policy.id, policy.version, policy.evaluator_version, state, reason, out.evidence,
                        evaluated_at=stamp, stale=stale, details=out.details)


def evaluate_all(ctx: EvalContext, policy_ids: Optional[List[str]] = None) -> List[M.Evaluation]:
    cat = get_catalog()
    pols = [cat.policies[i] for i in policy_ids] if policy_ids else cat.active_policies()
    return [evaluate_policy(p, ctx) for p in pols]


# ---------------------------------------------------------------------------
# Contexte depuis la base (une seule lecture de la dernière config)
# ---------------------------------------------------------------------------

def context_for_device(device: Dict[str, Any], config_text: Optional[str] = None, now: Optional[datetime] = None,
                       config_row: Optional[Dict[str, Any]] = None,
                       assurance: Optional[Dict[str, Any]] = None) -> EvalContext:
    from naica.database import db
    from naica.status import _now as status_now
    import json
    now = status_now(now)
    row = config_row if config_row is not None else (db.get_latest_config(device["id"]) if device.get("id") is not None else None)
    try:
        extra = json.loads((row or {}).get("extra_shows") or "{}")
    except Exception:
        extra = {}
    extra = {k: v for k, v in extra.items() if isinstance(v, str)}
    if row and row.get("show_version"):
        extra.setdefault("show_version", row["show_version"])
    observed = (row or {}).get("observed_at") or (row or {}).get("collected_at")
    if assurance is None:
        assurance = {}
        try:       # faits d'actif réutilisables par les politiques de cycle de vie (aucun accès réseau)
            from naica.assurance import service
            if device.get("id") is not None and (device.get("role") or "") not in ("server",):
                ident = service.identity_for(device)
                if ident:
                    lc = service.lifecycle_view(ident)
                    assurance = {"identity": ident, "lifecycle": lc, "assessment": service.stored_assessment(device)}
        except Exception:
            assurance = {}
    if config_text is not None:       # texte fourni explicitement (analyse à la demande / tests)
        return EvalContext(device=device, running_config=config_text, show_trunk=(row or {}).get("show_trunk"),
                           show_trunk_at=observed, extra=extra, collected_at=now.strftime(_TS) if not row else observed,
                           config_id=(row or {}).get("id"), now=now, assurance=assurance)
    return EvalContext(device=device, running_config=(row or {}).get("running_config"), show_trunk=(row or {}).get("show_trunk"),
                       show_trunk_at=observed, extra=extra, collected_at=observed, config_id=(row or {}).get("id"), now=now, assurance=assurance)
