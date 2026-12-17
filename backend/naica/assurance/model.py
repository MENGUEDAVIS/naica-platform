"""
Infrastructure Assurance v4 — objets de domaine (identité d'actif, cycle de vie, vulnérabilités, mise à niveau,
renouvellement, preuves de source).

Règles structurantes (testées) :
  - `state` (confirmed | inferred | declared | unknown) décrit la NATURE de la preuve ; `confidence` (0..1)
    en mesure la force. Les deux sont indépendants : une forte confiance ne promeut jamais `inferred`.
  - Un jalon de cycle de vie est un fait séparé (date, état, source, retrieved_at, confiance). Il n'existe
    aucun fait « EOL » global stocké : le statut de présentation est calculé (lifecycle_model.presentation).
  - Aucune date constructeur n'est déduite de l'âge ou d'un numéro de version.
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

STATES = ("confirmed", "inferred", "declared", "unknown")
APPLICABILITY = ("confirmed", "possible", "not_applicable", "unknown")
MILESTONES = ("end_of_sale", "end_of_software_maintenance", "end_of_security_support", "last_date_of_support")
HORIZONS = ("immediate", "0-6 months", "6-12 months", "12-24 months", "monitor")
SOURCE_TYPES = ("official_api", "customer_export", "curated_table", "heuristic", "fallback", "device_observation")


class _M:
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def fact(value: Any = None, state: str = "unknown", source: str = "none", observed_at: Optional[str] = None,
         confidence: Optional[float] = None, detail: Optional[str] = None) -> Dict[str, Any]:
    """Valeur + preuve. `state='unknown'` impose value=None (jamais de valeur sans preuve)."""
    if state not in STATES:
        state = "unknown"
    if state == "unknown":
        value, confidence = None, None
    return {"value": value, "state": state, "source": source, "observed_at": observed_at,
            "confidence": confidence, "detail": detail}


# ---------------------------------------------------------------------------------------------
# Source
# ---------------------------------------------------------------------------------------------

@dataclass
class SourceEvidence(_M):
    """Trace auditable d'une récupération (API, fichier, table, saisie)."""
    source_id: str
    provider: str
    kind: str                           # api | feed | file | manual | fallback | device
    status: str = "ok"                  # ok | stale | error | disabled | never
    uri: Optional[str] = None
    retrieved_at: Optional[str] = None
    version: Optional[str] = None       # etag / version de table
    checksum: Optional[str] = None
    error: Optional[str] = None
    license_note: Optional[str] = None


# ---------------------------------------------------------------------------------------------
# Identité
# ---------------------------------------------------------------------------------------------

@dataclass
class ProductIdentity(_M):
    vendor: str = "cisco"
    exact_pid: Dict[str, Any] = field(default_factory=fact)         # fact(value=PID exact)
    product_family: Dict[str, Any] = field(default_factory=fact)    # fact(value="Catalyst 2960X")
    model_label: Dict[str, Any] = field(default_factory=fact)       # libellé issu de `show version` (jamais PID)
    hardware_revision: Dict[str, Any] = field(default_factory=fact)
    form_factor: Optional[str] = None                               # fixed | stack | modular | virtual | unknown


@dataclass
class HardwareComponent(_M):
    name: str
    kind: str                           # chassis | stack | module | power_supply | fan | transceiver | other
    pid: Optional[str] = None
    serial: Optional[str] = None
    vid: Optional[str] = None
    description: Optional[str] = None
    member: Optional[int] = None        # n° de membre de pile / slot
    state: str = "confirmed"            # nature de la preuve (show inventory / show module)
    source: str = "show_inventory"


@dataclass
class SoftwareRelease(_M):
    os_family: Dict[str, Any] = field(default_factory=fact)         # ios | iosxe | nxos | asa | fortios | unknown
    version_raw: Optional[str] = None
    version: Dict[str, Any] = field(default_factory=dict)           # normalisé : {major, minor, maint, rebuild, train, canonical}
    image: Optional[str] = None
    image_family: Optional[str] = None                              # ex. CAT3K_CAA-UNIVERSALK9-M
    train: Optional[str] = None                                     # ex. 15.2E, 17.9
    license: Dict[str, Any] = field(default_factory=dict)           # {level, smart, boot_level, ...}
    rommon: Optional[str] = None                                    # bootloader / ROMMON
    uptime: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AssetIdentity(_M):
    hostname: str
    vendor: str
    product: ProductIdentity
    chassis_serial: Dict[str, Any]
    member_serials: List[Dict[str, Any]]
    stack_members: List[Dict[str, Any]]
    components: List[HardwareComponent]
    software: SoftwareRelease
    observed_at: Optional[str]
    commands: Dict[str, str]            # commande -> ok | unsupported | empty | missing
    conflicts: List[Dict[str, Any]] = field(default_factory=list)
    gaps: List[str] = field(default_factory=list)                   # codes de lacune (PRODUCT_PID_UNKNOWN…)
    identity_state: str = "unknown"     # pire état utile : confirmed seulement si PID exact observé
    identity_confidence: float = 0.0
    declared: Dict[str, Any] = field(default_factory=dict)          # ce que l'inventaire affirme (jamais fusionné en silence)


# ---------------------------------------------------------------------------------------------
# Cycle de vie
# ---------------------------------------------------------------------------------------------

@dataclass
class Milestone(_M):
    name: str
    date: Optional[str] = None          # YYYY-MM-DD
    state: str = "unknown"
    source: str = "none"
    retrieved_at: Optional[str] = None
    confidence: Optional[float] = None
    source_url: Optional[str] = None
    note: Optional[str] = None
    alternatives: List[Dict[str, Any]] = field(default_factory=list)   # autres sources en désaccord (conflit conservé)


@dataclass
class LifecycleRecord(_M):
    subject_kind: str                   # product | release
    subject: str                        # PID, ou "iosxe 17.9"
    scope: str                          # exact | family | train
    provider: str
    milestones: Dict[str, Milestone]
    stale: bool = False
    error: Optional[str] = None
    hints: List[Dict[str, Any]] = field(default_factory=list)   # heuristiques inferred ≤ 0.3, jamais des dates

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d


def empty_milestones() -> Dict[str, Milestone]:
    return {m: Milestone(name=m) for m in MILESTONES}


# ---------------------------------------------------------------------------------------------
# Vulnérabilités
# ---------------------------------------------------------------------------------------------

@dataclass
class AdvisoryRecord(_M):
    """Un AVIS constructeur (plusieurs CVE possibles) — pas une CVE isolée."""
    advisory_id: str
    title: str = ""
    cve_ids: List[str] = field(default_factory=list)
    cvss: Optional[float] = None
    vendor_severity: Optional[str] = None      # Critical | High | Medium | Low (SIR constructeur)
    published_at: Optional[str] = None
    updated_at: Optional[str] = None
    url: Optional[str] = None
    os_family: Optional[str] = None            # ios | iosxe (catalogue interrogé)
    affected_releases: List[str] = field(default_factory=list)
    first_fixed: List[str] = field(default_factory=list)
    fixed_releases: List[str] = field(default_factory=list)
    affected_platforms: List[str] = field(default_factory=list)
    required_features: List[Dict[str, Any]] = field(default_factory=list)   # {feature, source, state}
    workarounds: Optional[str] = None
    summary: str = ""
    source: Dict[str, Any] = field(default_factory=dict)       # SourceEvidence minimal
    feature_independent: bool = False          # curé : l'avis touche la config par défaut


@dataclass
class Applicability(_M):
    advisory_id: str
    state: str                          # confirmed | possible | not_applicable | unknown
    confidence: float
    reasons: List[Dict[str, Any]]       # {code, text}
    conditions: List[Dict[str, Any]]    # {name, status: met|unmet|unknown, evidence}
    vendor_says_release_affected: Optional[bool] = None
    installed_version: Optional[str] = None
    assessed_at: Optional[str] = None
