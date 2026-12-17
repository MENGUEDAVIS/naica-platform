"""
Modèle de remédiation architecture-aware :

    Finding (évaluation FAIL)  →  TreatmentOption[]  →  ChangePlan  →  Commands

Une option de traitement n'est jamais une simple commande : elle porte objectif, réduction de risque,
impact opérationnel, prérequis (chacun met / non met / inconnu, avec sa preuve), actifs touchés, dépendances,
validation, retour arrière et niveau d'automatisation.

Niveaux : advisory (conseil, rien d'exécutable) · assisted (commandes à compléter/valider par un humain via le
mode édition, dry-run d'abord) · approval_required (idem + approbation explicite). Aucune remédiation autonome.
Une option n'est `ready` que si TOUS ses prérequis sont « met » : un prérequis « unknown » bloque.
"""

import re
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

AUTOMATION_LEVELS = ("advisory", "assisted", "approval_required")
MET, UNMET, UNKNOWN_P = "met", "unmet", "unknown"

_PLACEHOLDER = re.compile(r"<[^>\n]{1,40}>")


class _M:
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Prerequisite(_M):
    id: str
    description: str
    status: str                                    # met | unmet | unknown
    evidence: List[str] = field(default_factory=list)
    source: str = "none"                           # running_config | network_truth | inventory | attestation | none
    how_to_establish: Optional[str] = None


@dataclass
class CommandBlock(_M):
    device: str
    commands: List[str]
    phase: str = "apply"                           # prepare | apply | cleanup
    parameters: List[str] = field(default_factory=list)   # <PLACEHOLDER> à renseigner avant tout envoi
    note: Optional[str] = None


@dataclass
class ChangeStep(_M):
    order: int
    device: str
    description: str
    commands: List[str]
    parameters: List[str]
    validation: List[str]
    rollback: str


@dataclass
class TreatmentOption(_M):
    id: str
    title: str
    objective: str
    risk_reduction: str                            # high | medium | low
    risk_reduction_note: str
    operational_impact: str
    prerequisites: List[Prerequisite]
    affected_assets: List[str]
    dependencies: List[str]
    validation_steps: List[str]
    rollback_strategy: str
    commands: List[CommandBlock]
    automation_level: str
    why: List[str] = field(default_factory=list)   # pourquoi recommandée / non recommandée
    recommended: bool = False
    ready: bool = False
    blockers: List[str] = field(default_factory=list)
    change_plan: List[ChangeStep] = field(default_factory=list)
    guardrails: Optional[Dict[str, Any]] = None

    def finalize(self, device_id: Optional[int] = None) -> "TreatmentOption":
        assert self.automation_level in AUTOMATION_LEVELS
        self.blockers = [f"{p.id}: {p.description}" + (" — inconnu" if p.status == UNKNOWN_P else "")
                         for p in self.prerequisites if p.status != MET]
        has_cmds = any(b.commands for b in self.commands)
        self.ready = (not self.blockers) and has_cmds and self.automation_level != "advisory"
        self.change_plan = [ChangeStep(i + 1, b.device, b.note or "Appliquer", b.commands, b.parameters,
                                       self.validation_steps if i == len(self.commands) - 1 else [], self.rollback_strategy)
                            for i, b in enumerate(self.commands) if b.commands]
        self.guardrails = guardrail_report(self.commands, device_id)
        return self


@dataclass
class TreatmentPlan(_M):
    policy_id: str
    hostname: str
    assessment: Dict[str, Any]                     # état technique + raison + version d'évaluateur
    options: List[TreatmentOption]
    recommended_option_id: Optional[str]
    recommendation: List[str]                      # explication déterministe de la recommandation
    evidence_used: List[Dict[str, Any]]
    unknowns: List[str]
    safety: Dict[str, Any] = field(default_factory=dict)


def guardrail_report(blocks: List[CommandBlock], device_id: Optional[int]) -> Dict[str, Any]:
    """Passe les commandes dans les garde-fous du mode édition (sans rien exécuter). Les placeholders non renseignés
    sont signalés : un plan avec paramètres ouverts n'est pas soumettable."""
    from naica.edit.guardrails import check_commands
    cmds = [c for b in blocks for c in b.commands]
    open_params = sorted({p for b in blocks for p in b.parameters} | {m for c in cmds for m in _PLACEHOLDER.findall(c)})
    try:
        violations = check_commands([c for c in cmds if not _PLACEHOLDER.search(c)], device_id=device_id)
    except Exception as e:
        violations = [f"vérification impossible : {e}"]
    return {"checked": len(cmds), "violations": violations, "open_parameters": open_params,
            "submittable": bool(cmds) and not violations and not open_params}


# ---------------------------------------------------------------------------
# Vue de lecture du modèle de site (Network Truth) — l'unique accès des planificateurs
# ---------------------------------------------------------------------------

import ipaddress


class SiteView:
    """Adaptateur minimal sur la sortie de naica.netmodel.site.assemble_site (ou None : site inconnu)."""

    def __init__(self, model: Optional[Dict[str, Any]]):
        self.m = model

    @property
    def known(self) -> bool:
        return self.m is not None

    def vlan(self, vid: str) -> Optional[Dict[str, Any]]:
        return next((v for v in (self.m or {}).get("vlans", []) if v["id"] == str(vid)), None)

    def subnet(self, cidr: str) -> Optional[Dict[str, Any]]:
        return next((s for s in (self.m or {}).get("subnets", []) if s["cidr"] == cidr), None)

    def subnet_of_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        for s in (self.m or {}).get("subnets", []):
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(s["cidr"], strict=False):
                    return s
            except ValueError:
                continue
        return None

    def node(self, host: str) -> Optional[Dict[str, Any]]:
        return next((n for n in (self.m or {}).get("nodes", []) if n["id"] == host), None)

    def links_of(self, host: str) -> List[Dict[str, Any]]:
        return [l for l in (self.m or {}).get("links", []) if host in (l["from"], l["to"])]

    def peer(self, link: Dict[str, Any], host: str) -> str:
        return link["to"] if link["from"] == host else link["from"]

    def mgmt_candidates(self, exclude: str = "1") -> List[Dict[str, Any]]:
        """VLAN du site ressemblant à un VLAN de gestion ET dotés d'un sous-réseau et d'une passerelle (preuves)."""
        rx = re.compile(r"mgmt|manage|admin|gestion|infra|oob", re.I)
        return [v for v in (self.m or {}).get("vlans", [])
                if v["id"] != exclude and v.get("name") and rx.search(v["name"]) and v.get("subnets") and v.get("gateway")]
