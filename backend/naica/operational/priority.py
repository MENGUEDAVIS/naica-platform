"""
NAICA CFAO — Transparent Operational Priority Model.

Garantit la conformité à la règle d'invariance :
"Severity must not be copied blindly from source CVSS or policy severity.
Compute operational priority from visible components:
- source severity
- evidence confidence
- site trust
- role criticality
- redundancy
- blast radius
- persistence
- exploitability/applicability

Keep source severity separately.
Do not invent one opaque global AI score."
"""

from typing import Any, Dict, Optional, Tuple


def compute_operational_priority(
    source_severity: str,
    device_role: Optional[str] = None,
    site_trust: str = "AUTHORITATIVE",
    evidence_confidence: float = 1.0,
    is_redundant: bool = False,
    blast_radius_scope: str = "local",  # site_wide | subnet | multi_device | local
    persistence: str = "persistent",     # persistent | recurring | transient
    exploitability: str = "confirmed",   # confirmed | active | potential | none
) -> Dict[str, Any]:
    """Calcule la priorité opérationnelle à partir de 8 composantes transparentes et vérifiables."""

    src_upper = (source_severity or "MOYENNE").upper()

    # 1. Sévérité source (0 à 25 pts)
    if src_upper in ("CRITICAL", "CRITIQUE"):
        src_pts = 25.0
    elif src_upper in ("HIGH", "HAUTE"):
        src_pts = 18.0
    elif src_upper in ("MEDIUM", "MOYENNE"):
        src_pts = 10.0
    else:
        src_pts = 4.0

    # 2. Confiance de la preuve (facteur multiplicateur de certitude 0.3 à 1.0)
    conf_factor = max(0.3, min(1.0, float(evidence_confidence)))
    conf_pts = round(conf_factor * 10.0, 1)  # 0 à 10 pts

    # 3. Confiance du site (AUTHORITATIVE: 10, PARTIAL: 7, LIMITED: 4, UNKNOWN: 2)
    st_upper = (site_trust or "UNKNOWN").upper()
    if st_upper == "AUTHORITATIVE":
        trust_pts = 10.0
    elif st_upper == "PARTIAL":
        trust_pts = 7.0
    elif st_upper == "LIMITED":
        trust_pts = 4.0
    else:
        trust_pts = 2.0

    # 4. Criticité du rôle topologique (0 à 20 pts)
    role_lower = (device_role or "access").lower()
    if role_lower in ("core", "cœur"):
        role_pts = 20.0
    elif role_lower in ("firewall", "pare-feu", "wan"):
        role_pts = 18.0
    elif role_lower in ("distribution",):
        role_pts = 14.0
    elif role_lower in ("server", "serveur"):
        role_pts = 10.0
    else:  # access / poe
        role_pts = 6.0

    # 5. Redondance observée (point de défaillance unique = 12 pts, redondé = 3 pts)
    red_pts = 3.0 if is_redundant else 12.0

    # 6. Rayon d'impact (blast radius) (0 à 13 pts)
    if blast_radius_scope == "site_wide":
        blast_pts = 13.0
    elif blast_radius_scope in ("subnet", "multi_device"):
        blast_pts = 9.0
    else:
        blast_pts = 4.0

    # 7. Persistance temporelle (0 à 5 pts)
    persist_pts = 5.0 if persistence in ("persistent", "permanent") else 2.5

    # 8. Exploitabilité / Applicabilité prouvée (0 à 5 pts)
    if exploitability in ("confirmed", "active"):
        exploit_pts = 5.0
    elif exploitability in ("potential", "possible"):
        exploit_pts = 2.0
    else:
        exploit_pts = 0.0

    total_score = round(
        src_pts + conf_pts + trust_pts + role_pts + red_pts + blast_pts + persist_pts + exploit_pts,
        1,
    )
    total_score = min(100.0, max(0.0, total_score))

    if total_score >= 75.0:
        level = "CRITICAL"
    elif total_score >= 50.0:
        level = "HAUTE"
    elif total_score >= 25.0:
        level = "MOYENNE"
    else:
        level = "BASSE"

    components = {
        "source_severity": {"value": src_upper, "points": src_pts, "max": 25.0},
        "evidence_confidence": {"value": conf_factor, "points": conf_pts, "max": 10.0},
        "site_trust": {"value": st_upper, "points": trust_pts, "max": 10.0},
        "role_criticality": {"value": role_lower, "points": role_pts, "max": 20.0},
        "redundancy": {"value": "redundant" if is_redundant else "single_point_of_failure", "points": red_pts, "max": 12.0},
        "blast_radius": {"value": blast_radius_scope, "points": blast_pts, "max": 13.0},
        "persistence": {"value": persistence, "points": persist_pts, "max": 5.0},
        "exploitability": {"value": exploitability, "points": exploit_pts, "max": 5.0},
    }

    rationale = (
        f"Priorité calculée : {level} ({total_score}/100) — "
        f"Sévérité source {src_upper} ({src_pts} pts) ajustée par rôle {role_lower} ({role_pts} pts), "
        f"confiance de preuve {conf_factor} ({conf_pts} pts), "
        f"{'redondé' if is_redundant else 'SPOF'} ({red_pts} pts), "
        f"rayon d'impact {blast_radius_scope} ({blast_pts} pts)."
    )

    return {
        "level": level,
        "score": total_score,
        "source_severity": src_upper,
        "components": components,
        "rationale": rationale,
    }
