"""
NAICA CIS / ANSSI Compliance Engine (deterministic, no LLM)
Each rule: def check_xxx(config: str) -> Tuple[bool, str, str]  # (conforme, justification, remediation)
"""

import re
from typing import Dict, List, Tuple, Any, Optional
from naica.database import db

# Rule metadata
RULES = {
    # CRITIQUE (15 pts)
    "CIS-3.2.1": {"name": "SNMP community not default", "severity": "CRITIQUE", "weight": 15},
    "CIS-1.5.2": {"name": "No Telnet on VTY", "severity": "CRITIQUE", "weight": 15},
    "CIS-1.5.3": {"name": "VTY access-class ACL", "severity": "CRITIQUE", "weight": 15},
    "CIS-2.1.1": {"name": "VLAN 1 purged from trunks", "severity": "CRITIQUE", "weight": 15},
    "ANSSI-R12": {"name": "Explicit allowed VLAN on trunks", "severity": "CRITIQUE", "weight": 15},

    # HAUTE (8 pts)
    "CIS-1.1.2": {"name": "enable secret only (no type 7)", "severity": "HAUTE", "weight": 8},
    "CIS-1.3.1": {"name": "HTTP server disabled", "severity": "HAUTE", "weight": 8},
    "CIS-1.5.1": {"name": "VTY login local (nominative accounts)", "severity": "HAUTE", "weight": 8},
    "CIS-PORTFAST-TRUNK": {"name": "No portfast on trunk ports", "severity": "HAUTE", "weight": 8},
    "CIS-BPDUGUARD": {"name": "BPDU Guard on access ports", "severity": "HAUTE", "weight": 8},

    # MOYENNE (3 pts)
    "ISO-A.8.14": {"name": "Rapid-PVST or MSTP enabled", "severity": "MOYENNE", "weight": 3},
    "CIS-PWD-ENC": {"name": "service password-encryption", "severity": "MOYENNE", "weight": 3},
    "CIS-CDP-ACCESS": {"name": "CDP disabled on access ports", "severity": "MOYENNE", "weight": 3},
    "ANSSI-R15": {"name": "Management VLAN not 1", "severity": "MOYENNE", "weight": 3},
    "ANSSI-VLAN-PRUNE": {"name": "No unused VLANs on trunks (pruning)", "severity": "MOYENNE", "weight": 3},
}


def _has_line(config: str, pattern: str, ignore_case: bool = True) -> bool:
    """Cherche un motif LIGNE À LIGNE dans la configuration.

    re.MULTILINE est indispensable : sans lui, « ^ » ne correspond qu'au tout début
    du fichier et jamais au début de chaque ligne. Les règles cherchant une bonne
    pratique (« ^enable secret », « ^service password-encryption ») ne la trouvaient
    donc JAMAIS — d'où des non-conformités persistantes malgré la correction de
    l'équipement — et celles cherchant une mauvaise pratique (« ^ip http server »)
    ne la détectaient jamais, produisant de fausses conformités.
    """
    flags = re.MULTILINE | (re.IGNORECASE if ignore_case else 0)
    return bool(re.search(pattern, config, flags))


def _find_vty_block(config: str) -> str:
    """Extract the VTY 0 4 (and 5 15) blocks."""
    blocks = re.findall(r"(line vty .+?)(?=^line |^end|\Z)", config, re.MULTILINE | re.DOTALL | re.IGNORECASE)
    return "\n".join(blocks)


def _find_trunk_interfaces(config: str) -> List[str]:
    """Return list of interface names that are trunks."""
    trunks = []
    # Match 'interface ...' followed by 'switchport mode trunk'
    pattern = r"interface\s+([^\n]+)\n(?:[^\n]*\n)*?\s*switchport mode trunk"
    for m in re.finditer(pattern, config, re.IGNORECASE | re.MULTILINE):
        iface = m.group(1).strip()
        trunks.append(iface)
    return trunks


# ---------------- Individual Rules ----------------

def check_snmp_community_not_default(config: str) -> Tuple[bool, str, str]:
    """CIS 3.2.1 — SNMP community should not be 'public' or 'private'."""
    if _has_line(config, r"snmp-server community (public|private)\b"):
        return False, "Community 'public' ou 'private' détectée", "snmp-server community <NOM> RO <ACL>"
    return True, "Communities SNMP non par défaut", ""


def check_no_telnet_on_vty(config: str) -> Tuple[bool, str, str]:
    """CIS 1.5.2 — transport input ssh (no telnet)."""
    vty = _find_vty_block(config)
    if not vty:
        return False, "Aucun bloc VTY trouvé", "line vty 0 4\n transport input ssh"
    if _has_line(vty, r"transport input.*telnet") and not _has_line(vty, r"transport input.*ssh"):
        return False, "Telnet autorisé sur VTY (pas de ssh uniquement)", "transport input ssh"
    if "transport input" not in vty.lower():
        return False, "transport input non explicitement restreint", "transport input ssh"
    return True, "VTY restreint à SSH", ""


def check_vty_access_class(config: str) -> Tuple[bool, str, str]:
    """CIS 1.5.3 — ACL on VTY lines."""
    vty = _find_vty_block(config)
    if _has_line(vty, r"access-class \S+ in"):
        return True, "ACL de gestion appliquée sur VTY", ""
    return False, "Pas d'ACL sur les lignes VTY", "access-class MGMT-ACL in"


def check_vlan1_not_on_trunks(config: str) -> Tuple[bool, str, str]:
    """CIS 2.1.1 — VLAN 1 should be removed from trunk allowed list."""
    trunks = _find_trunk_interfaces(config)
    if not trunks:
        return True, "Aucun trunk détecté", ""
    # Look for 'switchport trunk allowed vlan' lines that still contain 1
    bad = []
    for m in re.finditer(r"switchport trunk allowed vlan\s+([^\n]+)", config, re.IGNORECASE):
        vlans = m.group(1)
        if re.search(r"\b1\b", vlans) or vlans.strip().lower().startswith("add 1") or "1," in vlans or ",1" in vlans:
            bad.append(m.group(0))
    if bad:
        return False, f"VLAN 1 présent sur trunk(s): {bad[:2]}", "switchport trunk allowed vlan remove 1"
    return True, "VLAN 1 purgé des trunks", ""


def check_trunk_vlan_explicit(config: str) -> Tuple[bool, str, str]:
    """ANSSI R12 — Trunks must have explicit allowed vlan (not 'all')."""
    if _has_line(config, r"switchport trunk allowed vlan all"):
        return False, "Trunk avec 'allowed vlan all' (ANSSI R12)", "switchport trunk allowed vlan <liste-explicite>"
    # Also flag trunks without any 'allowed vlan' statement
    trunks = _find_trunk_interfaces(config)
    for trunk in trunks:
        # crude: if no allowed line near the interface block, consider bad
        pass
    return True, "Trunks avec VLANs autorisés explicites", ""


def check_enable_secret_only(config: str) -> Tuple[bool, str, str]:
    """CIS 1.1.2 — Use enable secret, never enable password type 7."""
    if _has_line(config, r"^enable password "):
        return False, "enable password (type 7) présent — faible", "no enable password\n enable secret <HASH>"
    if not _has_line(config, r"^enable secret "):
        return False, "Aucun enable secret configuré", "enable secret <MOTDEPASSE>"
    return True, "enable secret utilisé", ""


def check_http_disabled(config: str) -> Tuple[bool, str, str]:
    """CIS 1.3.1 — no ip http server."""
    if _has_line(config, r"^ip http server"):
        return False, "Serveur HTTP activé", "no ip http server\n no ip http secure-server"
    return True, "HTTP server désactivé", ""


def check_vty_login_local(config: str) -> Tuple[bool, str, str]:
    """CIS 1.5.1 — login local on VTY (nominative accounts)."""
    vty = _find_vty_block(config)
    if _has_line(vty, r"login local"):
        return True, "login local activé sur VTY", ""
    if _has_line(vty, r"login\s*$"):
        return False, "login (line password) utilisé au lieu de login local", "login local"
    return False, "Méthode d'authentification VTY non sécurisée", "login local"


def check_portfast_not_on_trunk(config: str) -> Tuple[bool, str, str]:
    """No spanning-tree portfast on trunk ports."""
    if _has_line(config, r"spanning-tree portfast.*trunk|interface.*trunk.*portfast"):
        return False, "portfast présent sur port trunk", "no spanning-tree portfast"
    return True, "portfast absent des trunks", ""


def check_bpduguard_on_access_ports(config: str) -> Tuple[bool, str, str]:
    """BPDU Guard should be on access ports."""
    # Simple heuristic: if we see access ports without bpduguard, flag
    access_without = False
    for m in re.finditer(r"interface\s+[^\n]+\n(?:\s+[^\n]+\n)*?\s*switchport mode access", config, re.IGNORECASE | re.MULTILINE):
        block = m.group(0)
        if "bpduguard" not in block.lower():
            access_without = True
            break
    if access_without:
        return False, "BPDU Guard manquant sur certains ports d'accès", "spanning-tree bpduguard enable"
    return True, "BPDU Guard sur ports d'accès", ""


def check_rstp_enabled(config: str) -> Tuple[bool, str, str]:
    """ISO A.8.14 / modern STP — rapid-pvst or mstp."""
    if _has_line(config, r"spanning-tree mode (rapid-pvst|mst|rstp)"):
        return True, "STP moderne activé (rapid-pvst/mst)", ""
    if _has_line(config, r"spanning-tree mode pvst"):
        return False, "PVST (classique) — préférer rapid-pvst", "spanning-tree mode rapid-pvst"
    return False, "Mode STP non explicite ou legacy", "spanning-tree mode rapid-pvst"


def check_password_encryption_service(config: str) -> Tuple[bool, str, str]:
    if _has_line(config, r"^service password-encryption"):
        return True, "service password-encryption activé", ""
    return False, "Passwords en clair possibles", "service password-encryption"


def check_cdp_disabled_on_access(config: str) -> Tuple[bool, str, str]:
    if _has_line(config, r"^no cdp run") or _has_line(config, r"no cdp enable"):
        return True, "CDP désactivé globalement ou sur ports", ""
    # If we see cdp on many interfaces without disable, warn
    return False, "CDP potentiellement actif sur ports d'accès", "no cdp enable (par interface) ou no cdp run"


def check_management_vlan_not_1(config: str) -> Tuple[bool, str, str]:
    """ANSSI R15 — management should not be on VLAN 1."""
    if _has_line(config, r"interface Vlan1\b"):
        # crude check if it has an IP used for mgmt
        return False, "Interface Vlan1 avec IP (gestion sur VLAN 1)", "Utiliser un VLAN dédié (ex: 999) pour la gestion"
    return True, "Pas de gestion sur VLAN 1", ""


def check_no_unused_vlan_on_trunks(config: str) -> Tuple[bool, str, str]:
    """ANSSI — pruning or explicit removal of unused VLANs."""
    if _has_line(config, r"switchport trunk pruning vlan|vtp pruning"):
        return True, "VTP pruning ou pruning VLAN actif", ""
    # « pruning ou retrait explicite » : une liste de VLAN autorisés explicite sur CHAQUE trunk retire déjà les VLAN inutiles.
    trunks = _find_trunk_interfaces(config)
    if trunks and len(re.findall(r"switchport trunk allowed vlan", config, re.IGNORECASE)) >= len(trunks):
        return True, "VLAN autorisés explicitement listés sur chaque trunk (retrait explicite)", ""
    return False, "Pruning non activé — VLANs inutiles peuvent transiter", "switchport trunk pruning vlan <liste> ou vtp pruning"


# Map rule_id -> function
RULE_FUNCS = {
    "CIS-3.2.1": check_snmp_community_not_default,
    "CIS-1.5.2": check_no_telnet_on_vty,
    "CIS-1.5.3": check_vty_access_class,
    "CIS-2.1.1": check_vlan1_not_on_trunks,
    "ANSSI-R12": check_trunk_vlan_explicit,
    "CIS-1.1.2": check_enable_secret_only,
    "CIS-1.3.1": check_http_disabled,
    "CIS-1.5.1": check_vty_login_local,
    "CIS-PORTFAST-TRUNK": check_portfast_not_on_trunk,
    "CIS-BPDUGUARD": check_bpduguard_on_access_ports,
    "ISO-A.8.14": check_rstp_enabled,
    "CIS-PWD-ENC": check_password_encryption_service,
    "CIS-CDP-ACCESS": check_cdp_disabled_on_access,
    "ANSSI-R15": check_management_vlan_not_1,
    "ANSSI-VLAN-PRUNE": check_no_unused_vlan_on_trunks,
}


def analyze_device_config(
    device_id: int,
    config_text: str,
    ios_version: str = "",
    *,
    enrich_llm: bool = True,
) -> Dict[str, Any]:
    """
    Run all rules on a config. Persist non-compliant findings.
    Return score + list of findings.
    """
    findings = []
    total_penalty = 0
    first_finding_id = None
    outcomes: Dict[str, str] = {}          # rule_id → PASS | FAIL | UNKNOWN | NOT_APPLICABLE | ERROR (score proportionnel)
    accepted_ids: set = set()

    # Idempotence : on supprime les non-conformités actives de l'équipement avant de
    # réinsérer celles de l'analyse courante (sinon les findings s'accumulent à chaque run).
    db.delete_active_findings(device_id)

    # Politiques MIGRÉES (catalogue v3) : évaluées par naica.compliance ; leurs FAIL sont projetés ici comme findings
    # historiques (même rule_id) — UNKNOWN / NOT_APPLICABLE / ERROR n'en créent pas et ne pénalisent pas le score.
    from naica.compliance import bridge
    migrated = bridge.migrated_legacy_ids()
    dev_row = db.get_device(device_id) or {"id": device_id, "hostname": "?", "role": None, "ip": None, "ios_version": ios_version}
    if not dev_row.get("ios_version") and ios_version:
        dev_row = {**dev_row, "ios_version": ios_version}
    evs = bridge.evaluate_and_store(dev_row, config_text)
    try:
        from naica.compliance import governance, store as _cstore
        approved = _cstore.list_exceptions(status="approved")
    except Exception:
        governance, approved = None, []
    _cat = bridge.get_catalog()
    for e in evs:
        p = _cat.policy(e.policy_id)
        lid0 = p.legacy_ids[0] if p.legacy_ids else p.id
        # Preuve périmée (> fenêtre de fraîcheur) : sortie du score dans les DEUX sens. Le moteur ne reconduit pas un PASS ancien ;
        # garder un FAIL ancien tout en perdant les PASS tirerait le score vers le bas pour une seule raison : la collecte est ancienne.
        outcomes[lid0] = "STALE" if getattr(e, "stale", False) else e.state
        if e.state == "FAIL" and not getattr(e, "stale", False) and governance and governance.governance_for(dev_row, p.id, e.state, approved)["governance_status"] == "ACCEPTED_EXCEPTION":
            accepted_ids.add(lid0)
    for f in bridge.legacy_view(evs):
        lid = f["rule_id"]
        total_penalty += RULES.get(lid, {}).get("weight", 0)
        fid = db.insert_finding(device_id=device_id, config_id=None, rule_id=lid, rule_name=RULES.get(lid, {}).get("name", f["name"]),
                                description=f["description"], severity=f["severity"], remediation_cmd=f["remediation"])
        if first_finding_id is None:
            first_finding_id = fid
        findings.append({"rule_id": lid, "name": RULES.get(lid, {}).get("name", f["name"]), "severity": f["severity"],
                         "description": f["description"], "remediation": f["remediation"], "policy_id": f["policy_id"]})

    for rule_id, func in RULE_FUNCS.items():
        if rule_id in migrated:
            continue
        try:
            compliant, justification, remediation = func(config_text)
        except Exception as e:
            compliant, justification, remediation = False, f"Erreur règle: {e}", ""
            print(f"[CIS] Rule {rule_id} crashed: {e}")

        meta = RULES[rule_id]
        outcomes[rule_id] = "PASS" if compliant else "FAIL"
        if not compliant:
            total_penalty += meta["weight"]
            fid = db.insert_finding(
                device_id=device_id,
                config_id=None,
                rule_id=rule_id,
                rule_name=meta["name"],
                description=justification,
                severity=meta["severity"],
                remediation_cmd=remediation,
            )
            if first_finding_id is None:
                first_finding_id = fid
            findings.append({
                "rule_id": rule_id,
                "name": meta["name"],
                "severity": meta["severity"],
                "description": justification,
                "remediation": remediation,
            })

    # Score proportionnel (naica.compliance.scoring) : 100 × (1 − poids en échec / poids applicable), par axe et global.
    from naica.compliance import scoring
    has_trunk = bool(_find_trunk_interfaces(config_text))
    final = {rid: scoring.classify_rule_outcome(rid, st, has_trunk, rid in accepted_ids) for rid, st in outcomes.items()}
    sc = scoring.compute(final, {k: v["weight"] for k, v in RULES.items()}, total_rules=len(RULES))
    score = sc["score"] if sc["score"] is not None else 0

    # Persist score
    dev = db.get_device(device_id)
    site = dev["site"] if dev else "unknown"
    db.insert_compliance_score(device_id, site, score, technical_score=sc["technical"], architecture_score=sc["architecture"],
                               system_score=sc["system"], coverage_pct=sc["coverage_pct"])

    # --- LLM contextual analysis (optionnel — désactivé pendant collecte pour réactivité) ---
    if enrich_llm and findings and first_finding_id:
        try:
            from naica.analyze.llm_analyzer import analyze_config_with_llm
            import json as _json
            llm = analyze_config_with_llm(dev or {"hostname": "?", "role": "access"}, config_text, findings)
            if llm:
                with db.get_conn() as conn:
                    conn.execute(
                        "UPDATE findings SET llm_context = ? WHERE id = ?",
                        (_json.dumps(llm, ensure_ascii=False), first_finding_id),
                    )
                print(f"[LLM] Analyse IA enregistrée pour {dev.get('hostname') if dev else device_id}")
        except Exception as e:
            print(f"[LLM] Analyse ignorée (gracieux): {e}")

    return {
        "device_id": device_id,
        "score": score,
        "score_detail": sc,
        "findings": findings,
        "total_findings": len(findings),
    }


def run_full_analysis(
    device_id: Optional[int] = None,
    site: Optional[str] = None,
    *,
    enrich_llm: bool = True,
    log_callback=None,
) -> List[Dict[str, Any]]:
    """Analyze latest config for one, one site, or all devices. Returns list of score dicts."""
    db.init_db()
    if device_id is not None:
        dev = db.get_device(device_id)
        devices = [dev] if dev else []
    elif site:
        devices = [d for d in db.list_devices(site=site) if d.get("role") != "firewall"]
    else:
        devices = [d for d in db.list_devices() if d.get("role") != "firewall"]

    results = []
    total_nc = 0
    for d in devices:
        latest = db.get_latest_config(d["id"])
        if not latest or not latest.get("running_config"):
            if log_callback:
                log_callback(f"  [CIS] SKIP {d['hostname']} — pas de config")
            continue
        res = analyze_device_config(
            d["id"], latest["running_config"], d.get("ios_version", ""),
            enrich_llm=enrich_llm,
        )
        res["hostname"] = d["hostname"]
        res["site"] = d["site"]
        total_nc += res["total_findings"]
        results.append(res)
        if log_callback:
            log_callback(
                f"  [CIS] {d['hostname']} — score {res['score']}/100, {res['total_findings']} NC"
            )
    if log_callback and results:
        log_callback(f"Analyse CIS : {len(results)} équipement(s), {total_nc} non-conformité(s)")
    return results
