from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from naica.compliance import model as M
from naica.compliance.engine import EvalContext
from naica.compliance.treatment import Prerequisite, MET, UNMET, UNKNOWN_P, SiteView
from naica.netmodel.evidence import age_hours

FRESH_HOURS = 48.0


@dataclass
class PlanInput:
    device: Dict[str, Any]
    ctx: EvalContext
    evaluations: Dict[str, M.Evaluation]            # policy_id -> évaluation courante
    site: SiteView
    attestations: Dict[str, Any] = field(default_factory=dict)   # faits déclarés par un humain (jamais supposés)
    collector_ip: Optional[str] = None               # IP source de NAICA si configurée
    now: datetime = field(default_factory=datetime.now)
    attested_by: Optional[str] = None


def prereq(pid: str, desc: str, status: str, evidence: List[str], source: str, how: Optional[str] = None) -> Prerequisite:
    return Prerequisite(pid, desc, status, evidence, source, how)


def attested(pi: PlanInput, key: str, pid: str, desc: str, how: str) -> Prerequisite:
    """Prérequis qu'aucune collecte ne peut établir : « inconnu » tant qu'une personne ne l'atteste pas."""
    v = pi.attestations.get(key)
    if v:
        return prereq(pid, desc, MET, [f"attesté par {pi.attested_by or 'un opérateur'} : {v if v is not True else 'oui'}"], "attestation")
    return prereq(pid, desc, UNKNOWN_P, [], "none", how)


def fresh(pi: PlanInput) -> Optional[bool]:
    age = age_hours(pi.ctx.collected_at, pi.now)
    return None if age is None else age <= FRESH_HOURS
