"""
Network Knowledge Coverage — quelle part de ce qu'il faudrait savoir sur un site NAICA a-t-elle réellement
collecté ?

Ce n'est PAS une mesure d'exactitude : un site couvert à 100 % peut être mal décrit (config obsolète,
voisin CDP erroné, VLAN mal rattaché). Elle ne mesure que la quantité de faits observés disponibles.
Chaque composante est un ratio numérateur/dénominateur explicite ; une composante sans objet pour le
site (ex. aucun pare-feu déclaré) est exclue du calcul, jamais comptée comme réussie.
"""

from typing import Any, Dict, List, Optional

CAVEAT = ("Couverture = quantité de faits collectés, pas exactitude du réseau : un site couvert à 100 % "
          "peut être mal décrit (configuration ancienne, voisinage erroné, rattachement VLAN à confirmer).")

FORMULA = ("score = 100 × Σ(poids × ratio) / Σ(poids des composantes applicables). "
           "Une composante sans dénominateur (ex. aucun pare-feu déclaré) est exclue, pas comptée à 100 %.")

FRESH_HOURS = 48.0

WEIGHTS = {
    "config_freshness": 20, "neighbor_discovery": 15, "role_coverage": 10, "interface_knowledge": 10,
    "firewall_knowledge": 15, "vlan_subnet_mapping": 15, "gateway_resolution": 10, "fhrp_state": 5,
}

LABELS = {
    "config_freshness": "Configurations fraîches (≤ 48 h)",
    "neighbor_discovery": "Équipements avec voisins CDP/LLDP",
    "role_coverage": "Équipements avec rôle d'inventaire",
    "interface_knowledge": "Équipements avec table d'interfaces",
    "firewall_knowledge": "Pare-feu avec interfaces/routes récentes",
    "vlan_subnet_mapping": "VLAN rattachés à un sous-réseau",
    "gateway_resolution": "Sous-réseaux avec passerelle identifiée",
    "fhrp_state": "Groupes HSRP/VRRP avec état observé",
}


def _c(cid: str, num: int, den: int, detail: str) -> Dict[str, Any]:
    return {"id": cid, "label": LABELS[cid], "weight": WEIGHTS[cid], "numerator": num, "denominator": den,
            "ratio": (num / den) if den else None, "applicable": den > 0, "detail": detail}


def compute_coverage(m: Dict[str, Any]) -> Dict[str, Any]:
    """m = mesures brutes : collectable, fresh, with_neighbors, devices_total, with_role, with_ifaces,
    firewalls_declared, firewalls_known, vlans_total, vlans_with_subnet, subnets_total, subnets_with_gateway,
    fhrp_total, fhrp_observed."""
    comps: List[Dict[str, Any]] = [
        _c("config_freshness", m["fresh"], m["collectable"], "collectables = équipements avec accès console, hors pare-feu et serveurs"),
        _c("neighbor_discovery", m["with_neighbors"], m["collectable"], "au moins un voisin CDP ou LLDP lu"),
        _c("role_coverage", m["with_role"], m["devices_total"], "rôle d'inventaire reconnu (core, distribution, accès, pare-feu…)"),
        _c("interface_knowledge", m["with_ifaces"], m["collectable"], "show interfaces status lisible"),
        _c("firewall_knowledge", m["firewalls_known"], m["firewalls_declared"], "instantané API FortiGate récent avec interfaces"),
        _c("vlan_subnet_mapping", m["vlans_with_subnet"], m["vlans_total"], "sous-réseau issu d'une interface L3 (jamais supposé)"),
        _c("gateway_resolution", m["subnets_with_gateway"], m["subnets_total"], "VIP HSRP/VRRP, SVI ou interface pare-feu"),
        _c("fhrp_state", m["fhrp_observed"], m["fhrp_total"], "show standby / show vrrp lisible"),
    ]
    app = [c for c in comps if c["applicable"]]
    wsum = sum(c["weight"] for c in app)
    applicable_coverage = round(100 * sum(c["weight"] * c["ratio"] for c in app) / wsum) if wsum else 0
    known_scope_coverage = round(sum(c["weight"] * (c["ratio"] or 0) for c in comps))

    # Infrastructure attendue sur un site de campus : commutateurs collectables et segmentation VLAN locale
    unresolved_expected: List[str] = []
    if m.get("collectable", 0) == 0:
        unresolved_expected.extend(["config_freshness", "neighbor_discovery", "interface_knowledge"])
    if m.get("vlans_total", 0) == 0:
        unresolved_expected.append("vlan_subnet_mapping")

    # Un site ne peut pas atteindre 100 % simplement parce que plusieurs dénominateurs sont à zéro
    if unresolved_expected:
        score = min(applicable_coverage, known_scope_coverage)
    else:
        score = applicable_coverage

    for c in comps:
        c["ratio"] = round(c["ratio"], 3) if c["ratio"] is not None else None
    return {
        "label": "Network Knowledge Coverage",
        "score": score,
        "governing_score": score,
        "applicable_coverage": applicable_coverage,
        "known_scope_coverage": known_scope_coverage,
        "unresolved_expected_infrastructure": unresolved_expected,
        "components": comps,
        "not_applicable": [c["id"] for c in comps if not c["applicable"]],
        "formula": FORMULA,
        "caveat": CAVEAT,
        "fresh_hours": FRESH_HOURS,
    }
