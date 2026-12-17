"""
Modèle de connaissance de conformité NAICA.

Quatre notions distinctes, jamais interchangeables :
  1. contrôle de référentiel faisant autorité  -> FrameworkMapping (cible : contrôle ISO/CIS/ANSSI)
  2. guide de mise en œuvre                    -> Reference(kind="implementation_guidance")
  3. recommandation constructeur               -> Reference(kind="vendor_recommendation")
  4. politique NAICA exécutable                -> Policy (évaluateur nommé, preuves requises)

Une politique peut correspondre à 0, 1 ou plusieurs contrôles ; un résultat technique (Evaluation)
est calculé UNE fois par (équipement, politique) et reste unique quel que soit le nombre de mappings.
Aucun texte normatif sous licence n'est stocké : identifiant, titre court, interprétation NAICA, URL.
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

# États d'évaluation
PASS, FAIL, UNKNOWN, NOT_APPLICABLE, ERROR = "PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE", "ERROR"
STATES = (PASS, FAIL, UNKNOWN, NOT_APPLICABLE, ERROR)

# Gouvernance (indépendante du résultat technique)
GOV_NONE, GOV_EXCEPTION, GOV_EXPIRED = "NONE", "ACCEPTED_EXCEPTION", "EXCEPTION_EXPIRED"

REFERENCE_KINDS = ("framework_control", "implementation_guidance", "vendor_recommendation")
RELATIONSHIPS = ("supports", "equivalent_topic", "related")
CONFIDENCES = ("high", "medium", "low")
REVIEW_STATUSES = ("proposed", "verified", "unverified", "needs_review")
SEVERITIES = ("CRITIQUE", "HAUTE", "MOYENNE")
POLICY_STATUSES = ("active", "draft", "deprecated")


class _Model:
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Control(_Model):
    """Contrôle de référentiel (métadonnées légalement sûres uniquement)."""
    framework: str
    identifier: str
    short_title: str
    interpretation: str                 # rédigée par NAICA
    verified: bool = False
    licensed_content_ref: Optional[str] = None   # pointeur futur vers un contenu sous licence (non requis)


@dataclass
class Framework(_Model):
    id: str
    name: str
    publisher: str
    source_type: str
    url: str
    license_note: str = ""
    retrieved_at: Optional[str] = None
    controls: Dict[str, Control] = field(default_factory=dict)


@dataclass
class FrameworkMapping(_Model):
    framework: str
    control_id: Optional[str]           # None = rattachement par thème, non vérifié
    relationship: str
    confidence: str
    review_status: str
    topic: Optional[str] = None
    note: Optional[str] = None


@dataclass
class Reference(_Model):
    kind: str
    label: str
    url: str
    source_type: str = "vendor"
    retrieved_at: Optional[str] = None


@dataclass
class Applicability(_Model):
    vendors: List[str] = field(default_factory=list)
    platforms: List[str] = field(default_factory=list)
    roles: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)


@dataclass
class EvidenceRequirement(_Model):
    kind: str
    required: bool = True
    max_age_hours: Optional[float] = None


@dataclass
class Policy(_Model):
    id: str
    title: str
    description: str
    security_objective: str
    rationale: str
    severity: str
    family: str
    framework_mappings: List[FrameworkMapping]
    applicability: Applicability
    evidence_requirements: List[EvidenceRequirement]
    evaluator: str
    evaluator_version: str
    remediation_strategy: Dict[str, Any]
    references: List[Reference]
    version: int
    status: str = "active"
    legacy_ids: List[str] = field(default_factory=list)


@dataclass
class Family(_Model):
    id: str
    title: str
    objective: str


@dataclass
class EvidenceItem(_Model):
    """Preuve effectivement examinée par un évaluateur."""
    kind: str                           # running_config | show_trunk | inventory_ip | …
    collected_at: Optional[str]
    summary: str                        # ce qui a été lu (court, jamais la configuration entière)
    excerpt: List[str] = field(default_factory=list)   # lignes pertinentes (≤ 6, ≤ 160 car.)


@dataclass
class Evaluation(_Model):
    policy_id: str
    policy_version: int
    evaluator_version: str
    state: str
    reason: str
    evidence: List[EvidenceItem] = field(default_factory=list)
    evaluated_at: Optional[str] = None
    stale: bool = False
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ComplianceException(_Model):
    policy_id: str
    scope_type: str                     # device | site | role | fleet
    scope_value: str
    justification: str
    compensating_controls: List[str]
    owner: str
    status: str = "pending"             # pending | approved | revoked | rejected
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    expires_at: Optional[str] = None
    id: Optional[int] = None
    created_at: Optional[str] = None
