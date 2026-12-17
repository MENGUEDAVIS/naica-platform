"""Score de conformité proportionnel (R4) — remplace « 100 − somme des pénalités, bornée à 0 ».

Pourquoi : l'ancienne formule saturait. Les pénalités cumulées pouvaient atteindre 130 : un équipement qui échoue sur la plupart des
règles valait 0, comme un équipement catastrophique, et le score ne distinguait plus rien (26 équipements sur 59 à 0).

Formule : score = 100 × (1 − poids des règles en échec / poids des règles APPLICABLES).
- les poids restent ceux de la gravité (15 / 8 / 3) ;
- une règle UNKNOWN, NOT_APPLICABLE ou ERROR sort du dénominateur (on ne note pas ce qu'on n'a pas pu mesurer) et abaisse la COUVERTURE ;
- deux axes lisibles séparément : ARCHITECTURE (segmentation, trunks, STP, VLAN de gestion) et SYSTEM (accès, authentification,
  services, secrets) ; le score global est le ratio sur l'ensemble des poids applicables ;
- trois valeurs : `technical` (tout FAIL compte, même s'il est accepté), `governed` (les FAIL couverts par une exception APPROUVÉE,
  non expirée, sortent du dénominateur : contrainte d'architecture connue et assumée), `accepted` (poids exclus, toujours affiché).
L'exception ne maquille jamais le score technique : les deux restent visibles.
"""
from typing import Any, Dict, Iterable, Optional, Tuple

ARCHITECTURE, SYSTEM = "ARCHITECTURE", "SYSTEM"
PASS, FAIL, ACCEPTED = "PASS", "FAIL", "ACCEPTED"
COUNTED = (PASS, FAIL, ACCEPTED)

DOMAINS = {
    "CIS-2.1.1": ARCHITECTURE,            # VLAN 1 hors des trunks
    "ANSSI-R12": ARCHITECTURE,            # VLAN autorisés explicites sur les trunks
    "ANSSI-VLAN-PRUNE": ARCHITECTURE,     # pas de VLAN inutile sur les trunks
    "CIS-PORTFAST-TRUNK": ARCHITECTURE,
    "CIS-BPDUGUARD": ARCHITECTURE,
    "ISO-A.8.14": ARCHITECTURE,           # STP rapide
    "ANSSI-R15": ARCHITECTURE,            # gestion hors du VLAN 1
    "CIS-3.2.1": SYSTEM, "CIS-1.5.2": SYSTEM, "CIS-1.5.3": SYSTEM, "CIS-1.1.2": SYSTEM, "CIS-1.3.1": SYSTEM,
    "CIS-1.5.1": SYSTEM, "CIS-PWD-ENC": SYSTEM, "CIS-CDP-ACCESS": SYSTEM,
}
# Règles qui n'ont de sens que si l'équipement porte au moins un trunk (sinon : NOT_APPLICABLE, pas un échec ni un succès).
NEEDS_TRUNK = {"CIS-2.1.1", "ANSSI-R12", "ANSSI-VLAN-PRUNE", "CIS-PORTFAST-TRUNK"}


def _ratio(failed: float, applicable: float) -> Optional[int]:
    if applicable <= 0:
        return None
    return int(round(100 * (1 - failed / applicable)))


def compute(outcomes: Dict[str, str], weights: Dict[str, float], total_rules: Optional[int] = None) -> Dict[str, Any]:
    """`outcomes` : {rule_id: PASS | FAIL | ACCEPTED | UNKNOWN | NOT_APPLICABLE | ERROR}. Fonction pure."""
    tech_fail = gov_fail = applicable_tech = applicable_gov = accepted_w = 0.0
    per: Dict[str, Dict[str, float]] = {ARCHITECTURE: {"tf": 0, "tn": 0, "gf": 0, "gn": 0},
                                        SYSTEM: {"tf": 0, "tn": 0, "gf": 0, "gn": 0}}
    measured = 0
    for rid, state in outcomes.items():
        if state not in COUNTED:
            continue
        w = float(weights.get(rid, 0))
        if w <= 0:
            continue
        measured += 1
        d = per[DOMAINS.get(rid, SYSTEM)]
        d["tn"] += w
        applicable_tech += w
        if state in (FAIL, ACCEPTED):
            d["tf"] += w
            tech_fail += w
        if state == ACCEPTED:
            accepted_w += w
        else:
            d["gn"] += w
            applicable_gov += w
            if state == FAIL:
                d["gf"] += w
                gov_fail += w
    total = total_rules if total_rules is not None else len(outcomes)
    return {
        "score": _ratio(gov_fail, applicable_gov),                 # note affichée : tient compte des exceptions approuvées
        "technical": _ratio(tech_fail, applicable_tech),
        "architecture": _ratio(per[ARCHITECTURE]["gf"], per[ARCHITECTURE]["gn"]),
        "system": _ratio(per[SYSTEM]["gf"], per[SYSTEM]["gn"]),
        "accepted_weight": accepted_w,
        "coverage_pct": int(round(100 * measured / total)) if total else 0,
    }


def classify_rule_outcome(rule_id: str, state: str, has_trunk: bool, accepted: bool = False) -> str:
    """État d'une règle → état de scoring (applicabilité structurelle + exception gouvernée)."""
    if rule_id in NEEDS_TRUNK and not has_trunk:
        return "NOT_APPLICABLE"
    if state == FAIL and accepted:
        return ACCEPTED
    return state


def fleet_summary(rows: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Moyennes de parc, SANS compter les équipements non mesurables (score None)."""
    rows = list(rows)

    def avg(key: str) -> Optional[float]:
        vals = [r[key] for r in rows if r.get(key) is not None]
        return round(sum(vals) / len(vals), 1) if vals else None
    return {"devices": len(rows), "score": avg("score"), "technical": avg("technical"), "architecture": avg("architecture"),
            "system": avg("system"), "unmeasured": sum(1 for r in rows if r.get("score") is None)}
