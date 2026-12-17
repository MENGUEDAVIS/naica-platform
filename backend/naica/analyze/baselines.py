"""
NAICA — Configurations standardisées par type d'équipement (baselines / « gold config »).

Pour chaque type de switch (cœur, distribution, accès, PoE), génère un template de
durcissement à partir des règles CIS/ANSSI **applicables à ce rôle**, et mesure l'**écart
de chaque équipement à son standard de type** (taux de conformité).

Les pare-feu (FortiGate) et serveurs ont leurs propres référentiels (hors baseline IOS).
"""

from typing import Any, Dict, List, Set

from naica.database import db
from naica.analyze.references import reference_for

SWITCH_ROLES = ["core", "distribution", "access", "poe"]
ROLE_LABEL = {
    "core": "Cœur de réseau", "distribution": "Distribution",
    "access": "Accès", "poe": "Switches PoE",
}

# Règle → rôles auxquels elle s'applique (défaut : tous les switches)
RULE_ROLES: Dict[str, Set[str]] = {
    "CIS-CDP-ACCESS": {"access", "poe"},          # ports d'accès
    "CIS-BPDUGUARD": {"access", "poe"},           # ports d'accès
    "CIS-2.1.1": {"core", "distribution", "access"},        # trunks
    "CIS-PORTFAST-TRUNK": {"core", "distribution", "access"},  # trunks
    "ANSSI-VLAN-PRUNE": {"core", "distribution"},          # agrégation trunks
}

SEV_ORDER = {"CRITIQUE": 0, "HAUTE": 1, "MOYENNE": 2}


def _applicable_roles(rule_id: str) -> Set[str]:
    return RULE_ROLES.get(rule_id, set(SWITCH_ROLES))


def _rule_catalogue() -> Dict[str, Dict[str, Any]]:
    """Catalogue des règles (issu des findings actifs) : nom, sévérité, remédiation, réf."""
    cat: Dict[str, Dict[str, Any]] = {}
    for f in db.list_active_findings():
        rid = f.get("rule_id")
        if not rid or rid in cat:
            continue
        cat[rid] = {
            "rule_id": rid, "rule_name": f.get("rule_name"), "severity": f.get("severity"),
            "remediation_cmd": f.get("remediation_cmd"), "reference": reference_for(rid),
        }
    return cat


def _template_text(role: str, rules: List[Dict[str, Any]]) -> str:
    lines = [f"! === Configuration standardisée — {ROLE_LABEL.get(role, role)} ===",
             "! Modèle de durcissement à adapter par équipement (VLAN, ACL, communautés).",
             "configure terminal"]
    for r in rules:
        if (r.get("remediation_cmd") or "").strip():
            lines.append(f"! {r['rule_id']} [{r['severity']}] — {r['rule_name']}")
            lines.append(r["remediation_cmd"])
    lines += ["end", "write memory"]
    return "\n".join(lines)


def build_type_baselines() -> Dict[str, Any]:
    devices = db.list_devices()
    catalogue = _rule_catalogue()

    # Types présents dans le parc (parmi les switches)
    roles_present = [r for r in SWITCH_ROLES if any((d.get("role") or "") == r for d in devices)]

    types = []
    for role in roles_present:
        rules = [c for rid, c in catalogue.items() if role in _applicable_roles(rid)]
        rules.sort(key=lambda r: (SEV_ORDER.get(r["severity"], 3), r["rule_id"]))
        types.append({
            "role": role, "label": ROLE_LABEL.get(role, role),
            "device_count": sum(1 for d in devices if (d.get("role") or "") == role),
            "rules": rules, "template": _template_text(role, rules),
        })

    # Écart de chaque équipement à son standard de type
    findings_by_dev: Dict[int, Set[str]] = {}
    for f in db.list_active_findings():
        findings_by_dev.setdefault(f["device_id"], set()).add(f.get("rule_id"))

    conformity = []
    for d in devices:
        role = (d.get("role") or "").lower()
        if role not in SWITCH_ROLES:
            continue
        applicable = [rid for rid in catalogue if role in _applicable_roles(rid)]
        failed = [rid for rid in applicable if rid in findings_by_dev.get(d["id"], set())]
        pct = round(100 * (len(applicable) - len(failed)) / len(applicable)) if applicable else 100
        conformity.append({
            "hostname": d.get("hostname"), "site": d.get("site"), "role": role,
            "applicable": len(applicable), "failed": len(failed),
            "conformity": pct, "failed_rules": failed,
        })
    conformity.sort(key=lambda x: x["conformity"])

    # Rôles hors baseline IOS (pare-feu, serveurs)
    other_roles = sorted({(d.get("role") or "?") for d in devices if (d.get("role") or "").lower() not in SWITCH_ROLES})

    return {
        "types": types,
        "conformity": conformity,
        "other_roles": other_roles,
        "avg_conformity": round(sum(c["conformity"] for c in conformity) / len(conformity)) if conformity else None,
    }
