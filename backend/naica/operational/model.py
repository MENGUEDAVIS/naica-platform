"""
NAICA CFAO — Operational Assurance & Incident Intelligence Domain Models.

Définit formellement et sépare les 8 objets distincts du modèle opérationnel :
Observation -> Event -> Finding -> Alert -> Incident -> Treatment -> Verification -> Closure

Invariants absolus :
- finding != alert
- alert != incident
- LLM ne décide jamais de l'appartenance d'un incident ni de l'éligibilité d'une alerte.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


@dataclass
class Observation:
    """Preuve brute ou normalisée collectée du réseau (fait brut).

    Exemples : état d'interface, fait de running-config, route RIB, voisin CDP/LLDP,
    métrique SNMP/ping, preuve de vulnérabilité, fait de cycle de vie.
    """
    entity_key: str
    source: str
    timestamp: datetime
    evidence_state: str  # confirmed | inferred | declared | unknown
    raw_data: Any
    confidence: float = 1.0
    stale: bool = False


@dataclass
class Event:
    """Transition d'état significative et datée (pas un instantané statique).

    Exemples :
    - link up -> down
    - PASS -> FAIL
    - fresh -> stale
    - CVE possible -> confirmed
    - supported -> end_of_support
    - device reachable -> unreachable
    """
    event_key: str
    site: str
    hostname: Optional[str]
    event_type: str
    previous_state: Optional[str]
    current_state: str
    transition_time: datetime
    evidence: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0
    id: Optional[int] = None


@dataclass
class Finding:
    """Résultat analytique déterministe issu des moteurs (conformité, vulnérabilité, etc.).

    Exemples :
    - échec de conformité technique (CIS / politique DSI)
    - exposition à une vulnérabilité (advisory CVE)
    - risque d'obsolescence / cycle de vie
    - incohérence topologique
    - lacune de connaissance (KnowledgeGap)

    Un constat (finding) N'EST PAS une alerte. Il peut être visible sans déclencher d'alerte.
    """
    finding_id: str
    finding_type: str  # compliance | vulnerability | lifecycle | topology | reachability
    site: str
    hostname: str
    rule_or_cve: str
    target: str
    source_severity: str
    details: Dict[str, Any] = field(default_factory=dict)
    evidence_state: str = "confirmed"
    stale: bool = False
    is_knowledge_gap: bool = False
    is_unsupported: bool = False
    has_accepted_exception: bool = False


@dataclass
class OperationalPriority:
    """Priorité opérationnelle calculée à composantes visibles et transparentes."""
    level: str  # CRITICAL | HAUTE | MOYENNE | BASSE
    score: float  # 0.0 .. 100.0
    components: Dict[str, Any]  # source_severity, evidence_confidence, site_trust, role_criticality, etc.
    rationale: str


@dataclass
class BlastRadius:
    """Étendue d'impact calculée avec Network Truth, séparant observé, inféré et possible."""
    observed_impact: Dict[str, Any]  # Nœuds/interfaces directement constatés KO
    inferred_impact: Dict[str, Any]  # Équipements/sous-réseaux dépendants selon la topologie
    possible_impact: Dict[str, Any]  # Services/utilisateurs potentiellement affectés
    topology_completeness: str  # AUTHORITATIVE | PARTIAL | LIMITED
    confidence: float  # Dégradé si topologie partielle ou évidences de cœur obsolètes


@dataclass
class Alert:
    """Constat ou événement qualifié requérant l'attention immédiate d'un opérateur."""
    id: str
    fingerprint: str
    site: str
    device_hostname: str
    device_role: str
    finding_type: str
    target: str
    title: str
    description: str
    source_severity: str
    operational_priority: str
    priority_score: float
    priority_components: Dict[str, Any]
    status: str  # OPEN | ACKNOWLEDGED | SUPPRESSED | RESOLVED | REOPENED
    evidence_state: str
    evidence_timestamp: Optional[str]
    evidence_freshness: str  # fresh | stale
    site_trust: str
    eligibility_reason: str
    first_seen: str
    last_seen: str
    occurrence_count: int
    blast_radius: Dict[str, Any]
    change_correlation: Dict[str, Any]
    evidence_payload: Dict[str, Any]
    suppression_reason: Optional[str] = None
    suppression_note: Optional[str] = None
    acknowledged_at: Optional[str] = None
    acknowledged_by: Optional[str] = None
    resolved_at: Optional[str] = None
    resolved_by: Optional[str] = None
    resolution_reason: Optional[str] = None
    incident_id: Optional[str] = None


@dataclass
class IncidentTimelineEntry:
    """Ligne chronologique de preuve dans la timeline d'un incident."""
    timestamp: str
    source: str
    event: str
    state_transition: str
    evidence: str
    confidence: float = 1.0


@dataclass
class Incident:
    """Problème opérationnel corrélé regroupant des alertes sous une cause commune."""
    id: str
    incident_number: int
    site: str
    title: str
    kind: str  # site_isolation | core_down | access_down | security_exposure | topology_degradation
    status: str  # OPEN | ACKNOWLEDGED | INVESTIGATING | RESOLVED
    severity: str  # CRITICAL | HAUTE | MOYENNE | BASSE
    priority_score: float
    scope: Dict[str, Any]
    timeline: List[Dict[str, Any]]
    alerts: List[str]
    created_at: str
    updated_at: str
    primary_device: Optional[str] = None
    owner: Optional[str] = None
    resolved_at: Optional[str] = None
    resolution_reason: Optional[str] = None
    llm_summary: Optional[str] = None


@dataclass
class Treatment:
    """Plan ou proposition de remédiation opérationnelle (gating strict)."""
    treatment_id: str
    incident_or_alert_id: str
    action_type: str
    target_device: str
    commands: List[str]
    safety_gating: Dict[str, Any]  # blocked_if: stale_evidence, unknown_precondition, open_param
    status: str  # proposed | approved | blocked | executed


@dataclass
class Verification:
    """Vérification technique post-traitement basée sur une observation fraîche."""
    verification_id: str
    target_id: str
    observation_type: str
    expected_state: str
    observed_state: str
    is_verified: bool
    verified_at: datetime


@dataclass
class Closure:
    """Clôture formelle et traçable d'un incident ou d'une alerte avec motif audité."""
    entity_type: str  # alert | incident
    entity_id: str
    closed_by: str
    closed_at: datetime
    resolution_reason: str  # fixed | no_longer_observed | evidence_missing | accepted_exception
    note: str
