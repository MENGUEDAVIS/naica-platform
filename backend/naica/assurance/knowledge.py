"""
Lacunes de connaissance (KnowledgeGap) de première classe + Discovery Coverage par site.

Une lacune N'EST PAS une alerte opérationnelle : elle n'envoie aucune notification (`is_alert` est toujours False) et ne crée
aucune ligne dans `alerts`. Elle peut influencer : la couverture, la confiance des recommandations, la « disponibilité » d'un
traitement (treatment readiness) et la confiance du plan de renouvellement.

La couverture mesure la QUANTITÉ DE FAITS OBSERVÉS disponibles, pas l'exactitude du réseau (jamais appelée « précision »).
"""

from typing import Any, Dict, List, Optional

from naica.assurance.commands import LAYERS

CAVEAT = ("Couverture de connaissance = part des faits attendus qui ont été observés. Ce n'est PAS une mesure d'exactitude : "
          "un site couvert à 100 % peut être mal décrit (configuration ancienne, voisinage erroné, rattachement à confirmer).")

# (scope, kind) historiques de netmodel.site -> (code, couche de découverte, comment lever la lacune)
LEGACY_MAP = {
    ("device", "no_config"): ("CONFIG_NOT_COLLECTED", 2, "collecter l'équipement (accès console) en mode lecture seule"),
    ("device", "stale_config"): ("STALE_CONFIG", 2, "relancer la collecte ; vérifier la joignabilité"),
    ("device", "no_neighbors"): ("NO_CDP_LLDP", 4, "activer/collecter CDP ou LLDP (`show cdp neighbors detail`, `show lldp neighbors detail`)"),
    ("device", "no_role"): ("ROLE_UNKNOWN", 0, "renseigner le rôle dans l'inventaire"),
    ("device", "unlinked"): ("DEVICE_UNLINKED", 4, "collecter les voisins CDP/LLDP des équipements adjacents"),
    ("firewall", "no_snapshot"): ("FIREWALL_SNAPSHOT_MISSING", 8, "lancer la collecte API FortiGate (GET uniquement)"),
    ("firewall", "snapshot_failed"): ("FIREWALL_SNAPSHOT_STALE", 8, "vérifier le jeton API FortiGate"),
    ("firewall", "snapshot_stale"): ("FIREWALL_SNAPSHOT_STALE", 8, "relancer la collecte FortiGate"),
    ("firewall", "partial_snapshot"): ("FIREWALL_SNAPSHOT_PARTIAL", 8, "vérifier les droits du profil API sur les endpoints manquants"),
    ("firewall", "no_relation"): ("UNRESOLVED_FIREWALL_LINK", 8, "LLDP FortiGate / MAC d'interface sur la table MAC du cœur (voir evidence-hardening.md)"),
    ("vlan", "no_subnet"): ("VLAN_WITHOUT_SUBNET", 6, "collecter la configuration L3 (SVI) du cœur/distribution"),
    ("vlan", "no_gateway"): ("UNKNOWN_GATEWAY", 6, "collecter `show standby/vrrp` ; scopes DHCP (default-router) comme preuve complémentaire"),
    ("vlan", "subnet_conflict"): ("SUBNET_CONFLICT", 6, "arbitrer entre les sous-réseaux annoncés"),
    ("vlan", "name_conflict"): ("VLAN_NAME_CONFLICT", 5, "harmoniser les noms de VLAN"),
    ("vlan", "dual_gateway"): ("DUAL_GATEWAY", 6, "confirmer quelle passerelle est utilisée par les hôtes"),
    ("vlan", "dhcp_mismatch"): ("DHCP_ROUTER_MISMATCH", 6, "arbitrer entre le routeur DHCP et la passerelle identifiée"),
    ("fhrp", "state_unknown"): ("FHRP_STATE_UNKNOWN", 6, "collecter `show standby` / `show vrrp` (jamais déduit de la priorité)"),
    ("fhrp", "conflict"): ("FHRP_CONFLICT", 6, "recollecter les deux pairs au même instant"),
    ("fhrp", "vip_conflict"): ("FHRP_VIP_CONFLICT", 6, "comparer les configurations des pairs"),
    ("port_channel", "protocol_unknown"): ("PORT_CHANNEL_PROTOCOL_UNKNOWN", 5, "collecter `show etherchannel summary` complet / `show lacp neighbor`"),
    ("port_channel", "member_not_bundled"): ("PORT_CHANNEL_MEMBER_NOT_BUNDLED", 5, "vérifier l'état des membres"),
    ("port_channel", "protocol_conflict"): ("PORT_CHANNEL_PROTOCOL_CONFLICT", 5, "comparer les deux extrémités"),
    ("routing", "no_route_table"): ("ROUTE_TABLE_MISSING", 7, "collecter `show ip route`"),
    ("routing", "no_default_route"): ("NO_DEFAULT_ROUTE_COLLECTED", 7, "collecter `show ip route`"),
    ("routing", "dynamic_routing_not_simulated"): ("ROUTING_NOT_SIMULATED", 7, "limite de conception (pas de simulation de routage)"),
    ("wan", "technology_unknown"): ("UNKNOWN_WAN_TECHNOLOGY", 8, "renseigner la technologie du lien dans wan_links (déclaré)"),
    ("wan", "operator_not_declared"): ("WAN_OPERATOR_NOT_DECLARED", 8, "déclarer le lien dans wan_links"),
    ("wan", "not_measured"): ("WAN_NOT_MEASURED", 8, "vérifier la sonde SD-WAN"),
    ("wan", "no_link"): ("WAN_NO_LINK", 8, "déclarer les liens WAN du site"),
    ("site", "no_l3_device"): ("NO_L3_DEVICE_DECLARED", 6, "déclarer le cœur/distribution L3"),
    ("site", "no_l3_config"): ("NO_L3_CONFIG", 6, "collecter le running-config des équipements L3"),
}


def gap(code: str, scope: str, subject: str, message: str, layer: int, impact: str = "info", how: Optional[str] = None,
        site: Optional[str] = None) -> Dict[str, Any]:
    return {"code": code, "scope": scope, "subject": subject, "message": message, "layer": layer, "layer_name": LAYERS.get(layer),
            "impact": impact, "how_to_resolve": how, "site": site, "is_alert": False}


def normalize_gaps(site_model: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Lacunes historiques du modèle de site -> KnowledgeGap à code stable."""
    out = []
    for g in site_model.get("knowledge_gaps", []):
        code, layer, how = LEGACY_MAP.get((g["scope"], g["kind"]), (f"{g['scope']}_{g['kind']}".upper(), 6, None))
        out.append(gap(code, g["scope"], g["subject"], g["message"], layer, g.get("impact", "info"), how, site_model.get("site")))
    return out


def assurance_gaps(site: str, devices: List[Dict[str, Any]], identities: Dict[str, Dict[str, Any]], parsed: Dict[str, Dict[str, Any]],
                   lifecycle_missing: Dict[str, bool], applicability: Dict[str, List[Dict[str, Any]]],
                   open_conflicts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Lacunes issues de l'identité, du cycle de vie, des VRF/LACP/OSPF non collectés et des conflits de preuve."""
    out: List[Dict[str, Any]] = []
    for d in devices:
        h = d["hostname"]
        idn = identities.get(h)
        if (d.get("role") or "") == "server" or (d.get("protocol") or "telnet").lower() in ("none", ""):
            continue
        if idn is None:
            out.append(gap("DEVICE_IDENTITY_INCOMPLETE", "device", h, f"{h} : identité non établie (aucun show version/inventory exploitable).", 2,
                           "limits_analysis", "collecter `show version` et `show inventory`", site))
            continue
        for code in idn.get("gaps", []):
            msg = {"PRODUCT_PID_UNKNOWN": f"{h} : PID exact inconnu (`show inventory` absent ou illisible).",
                   "PRODUCT_PID_NOT_CONFIRMED": f"{h} : PID non confirmé (modèle {idn['product']['exact_pid'].get('state')}, issu de `show version` ou de l'inventaire).",
                   "DEVICE_IDENTITY_INCOMPLETE": f"{h} : famille d'OS ou version non normalisée.",
                   "SERIAL_UNKNOWN": f"{h} : numéro de série inconnu.",
                   "INVENTORY_COMMAND_UNSUPPORTED": f"{h} : `show inventory` non pris en charge (UNKNOWN, pas une panne).",
                   "INVENTORY_EMPTY": f"{h} : `show inventory` vide.",
                   "IDENTITY_CONFLICT": f"{h} : sources d'identité contradictoires."}.get(code, f"{h} : {code}")
            out.append(gap(code, "device", h, msg, 2, "limits_analysis" if code in ("PRODUCT_PID_UNKNOWN", "DEVICE_IDENTITY_INCOMPLETE") else "info",
                           "obtenir `show inventory` en lecture seule", site))
        if lifecycle_missing.get(h):
            out.append(gap("LIFECYCLE_SOURCE_MISSING", "device", h, f"{h} : aucune source de cycle de vie datée pour ce PID/train (matériel et/ou logiciel).", 10, "info",
                           "importer un export du portail Cisco (/sources/lifecycle-import) ou activer l'API EoX", site))
        p = parsed.get(h) or {}
        if (d.get("role") in ("core", "distribution")) and p and p.get("vrf") is None:
            out.append(gap("VRF_NOT_COLLECTED", "device", h, f"{h} : `show vrf` non collecté ; les contextes de routage ne sont pas établis.", 6, "info", "exécuter `show vrf` (lecture seule)", site))
        apps = applicability.get(h)
        if apps and any(a["state"] == "unknown" for a in apps):
            out.append(gap("VULN_APPLICABILITY_UNKNOWN", "device", h, f"{h} : {sum(a['state']=='unknown' for a in apps)} avis d'applicabilité indéterminable.", 10, "info",
                           "établir identité (PID/OS) et état des fonctions exigées", site))
    for c in open_conflicts:
        out.append(gap("EVIDENCE_CONFLICT", "evidence", f"{c['subject']}:{c['field']}", f"Conflit de preuve ({c['field']}) sur {c['subject']} : "
                       f"{(c['previous'] or {}).get('value')} ≠ {(c['new'] or {}).get('value')}", 0, "limits_analysis", "arbitrer et marquer le conflit « resolved »", site))
    return out


# ---------------------------------------------------------------------------------------------
# Discovery coverage
# ---------------------------------------------------------------------------------------------

COMPONENTS = [
    ("inventory", "Inventaire déclaré complet (IP, site, rôle)", 0, 5),
    ("device_identity", "Identité d'équipement (PID exact confirmé + OS normalisé)", 2, 12),
    ("fresh_collection", "Collecte fraîche (≤ 48 h)", 2, 10),
    ("interface", "Table d'interfaces", 3, 5),
    ("cdp_lldp", "Voisins CDP/LLDP", 4, 8),
    ("l2_link", "Équipements rattachés à au moins un lien L2", 4, 8),
    ("port_channel", "Port-channels avec état opérationnel observé", 5, 5),
    ("vlan", "VLAN définis et nommés de façon cohérente", 5, 5),
    ("subnet", "VLAN rattachés à un sous-réseau", 6, 8),
    ("gateway", "Sous-réseaux avec passerelle identifiée", 6, 6),
    ("fhrp", "Groupes FHRP avec état observé", 6, 4),
    ("firewall_interface", "Pare-feu avec interfaces/routes récentes", 8, 6),
    ("routing", "Équipements L3 avec table de routage lue", 7, 4),
    ("wan_metadata", "Liens WAN avec opérateur déclaré", 8, 3),
    ("endpoint_attachment", "Équipements d'accès avec table MAC lue", 9, 4),
    ("lifecycle_identity", "Actifs avec PID exact + version → recherche de cycle de vie possible", 10, 5),
    ("vulnerability_applicability", "Avis dont l'applicabilité est tranchée (confirmé/non applicable)", 10, 4),
]


def _row(cid: str, label: str, layer: int, weight: int, num: int, den: int, detail: str = "") -> Dict[str, Any]:
    return {"id": cid, "label": label, "layer": layer, "weight": weight, "numerator": num, "denominator": den,
            "ratio": round(num / den, 3) if den else None, "applicable": den > 0, "detail": detail}


def discovery_coverage(site_model: Dict[str, Any], devices: List[Dict[str, Any]], identities: Dict[str, Dict[str, Any]],
                       applicability: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
    cov = {c["id"]: c for c in site_model.get("coverage", {}).get("components", [])}
    ctx = site_model.get("_ctx", {}).get("parsed", {})
    coll = [d for d in devices if (d.get("role") or "") not in ("firewall", "server") and (d.get("protocol") or "telnet").lower() not in ("none", "")]
    fws = [d for d in devices if (d.get("role") or "") == "firewall"]

    def cn(cid: str):
        c = cov.get(cid)
        return (c["numerator"], c["denominator"]) if c else (0, 0)

    nodes = {n["id"]: n for n in site_model.get("nodes", [])}
    linked = sum(1 for d in coll if nodes.get(d["hostname"], {}).get("linked"))
    pcs = site_model.get("port_channels", [])
    pc_ok = sum(1 for p in pcs if (p.get("operational") or {}).get("state", "configured_only").startswith(("operational", "not_operational", "not_lacp")))
    vl = site_model.get("vlans", [])
    wan = (site_model.get("wan") or {}).get("links", [])
    l3 = [r for r in site_model.get("routing", {}).get("devices", [])]
    ident_ok = sum(1 for d in coll + fws if (identities.get(d["hostname"]) or {}).get("identity_state") == "confirmed")
    life_ok = sum(1 for d in coll if ((identities.get(d["hostname"]) or {}).get("product", {}).get("exact_pid", {}).get("state") == "confirmed"
                                     and (identities.get(d["hostname"]) or {}).get("software", {}).get("version")))
    all_apps = [a for d in devices for a in applicability.get(d["hostname"], [])]
    decided = sum(1 for a in all_apps if a["state"] in ("confirmed", "not_applicable"))
    inv_ok = sum(1 for d in devices if d.get("ip") and d.get("site") and d.get("role"))
    mac_ok = sum(1 for d in coll if (ctx.get(d["hostname"]) or {}).get("mac"))

    nums = {
        "inventory": (inv_ok, len(devices)), "device_identity": (ident_ok, len(coll) + len(fws)), "fresh_collection": cn("config_freshness"),
        "interface": cn("interface_knowledge"), "cdp_lldp": cn("neighbor_discovery"), "l2_link": (linked, len(coll)),
        "port_channel": (pc_ok, len(pcs)), "vlan": (sum(1 for v in vl if v["defined_on"] and v["name_consistency"] != "conflict"), len(vl)),
        "subnet": cn("vlan_subnet_mapping"), "gateway": cn("gateway_resolution"), "fhrp": cn("fhrp_state"),
        "firewall_interface": cn("firewall_knowledge"), "routing": (sum(1 for r in l3 if r["has_route_table"]), len(l3)),
        "wan_metadata": (sum(1 for l in wan if l.get("declared")), len(wan)), "endpoint_attachment": (mac_ok, len(coll)),
        "lifecycle_identity": (life_ok, len(coll)), "vulnerability_applicability": (decided, len(all_apps)),
    }
    comps = [_row(cid, label, layer, w, *nums[cid]) for cid, label, layer, w in COMPONENTS]
    app = [c for c in comps if c["applicable"]]
    wsum = sum(c["weight"] for c in app)
    score = round(100 * sum(c["weight"] * c["ratio"] for c in app) / wsum) if wsum else None
    by_layer: Dict[int, Dict[str, Any]] = {}
    for c in app:
        b = by_layer.setdefault(c["layer"], {"layer": c["layer"], "name": LAYERS.get(c["layer"]), "num": 0, "den": 0})
        b["num"] += c["numerator"]
        b["den"] += c["denominator"]
    for b in by_layer.values():
        b["ratio"] = round(b["num"] / b["den"], 3) if b["den"] else None
    return {"label": "Network Knowledge Coverage", "score": score, "components": comps,
            "not_applicable": [c["id"] for c in comps if not c["applicable"]], "by_layer": [by_layer[k] for k in sorted(by_layer)],
            "caveat": CAVEAT, "accuracy_claim": False}
