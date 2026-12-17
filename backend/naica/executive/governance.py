"""Internal governance parameters; no claim of universal best practice."""
from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class ExecutivePolicy:
    renewal_wave_threshold: int = 10

    def __post_init__(self):
        if type(self.renewal_wave_threshold) is not int or self.renewal_wave_threshold < 1:
            raise ValueError("renewal_wave_threshold must be a positive integer")

    @classmethod
    def from_mapping(cls, values):
        values = values or {}
        return cls(renewal_wave_threshold=values.get("renewal_wave_threshold", 10))


RULES = {
    "renewal-core": ("R4-EXEC-RENEWAL-CORE", "Renouvellement des actifs techniquement structurants"),
    "renewal-wave": ("R4-EXEC-RENEWAL-WAVE", "Arbitrage d'une vague de renouvellement"),
    "security-critical-confirmed": ("R4-EXEC-CYBER-CONFIRMED", "Applicabilité critique confirmée"),
    "security-critical-access": ("R4-EXEC-CYBER-ACCESS", "Exposition critique du parc d'accès"),
    "incident": ("R4-EXEC-INCIDENT", "Escalade d'incident majeur"),
    "knowledge": ("R4-EXEC-KNOWLEDGE", "Investigation d'une lacune de connaissance"),
    "wan-isolated": ("R4-EXEC-WAN-ISOLATED", "Isolement WAN observé"),
    "wan-degraded": ("R4-EXEC-WAN-DEGRADED", "Dégradation WAN observée"),
}


def rule_contract(decision: Dict[str, Any], policy: ExecutivePolicy) -> Dict[str, Any]:
    prefix = str(decision["id"]).split(":", 1)[0]
    rule_id, description = RULES[prefix]
    return {"rule_id": rule_id, "description": description,
            "source": "internal_governance_policy",
            "configurable_parameters": ({"renewal_wave_threshold": policy.renewal_wave_threshold}
                                         if prefix == "renewal-wave" else {}),
            "rationale": decision.get("why", {}).get("rule"),
            "evidence": decision.get("source_refs") or [],
            "business_criticality": "UNKNOWN"}
