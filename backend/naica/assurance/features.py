"""
Détection de fonctions activées à partir du running-config / sorties show déjà collectés (lecture seule).

Sortie : {feature: {status: enabled|disabled|unknown, evidence: [lignes], source, detail}}.
Règle : l'absence d'une ligne n'est « disabled » QUE si la fonction est désactivée par défaut sur toutes les versions
(SNMP, IKE, SIP…). Pour les fonctions dont le défaut dépend de la plate-forme/version (HTTP, Smart Install…),
l'absence donne `unknown` — jamais une conclusion tirée d'un défaut supposé.
"""

import re
from typing import Any, Dict, List, Optional


def _lines(cfg: str) -> List[str]:
    return [l.strip() for l in (cfg or "").splitlines()]


def _res(status: str, evidence: List[str], source: str, detail: str) -> Dict[str, Any]:
    return {"status": status, "evidence": evidence[:5], "source": source, "detail": detail}


def _vty_blocks(cfg: str) -> List[List[str]]:
    blocks, cur = [], None
    for raw in (cfg or "").splitlines():
        if raw.startswith("line vty"):
            cur = []
            blocks.append(cur)
        elif cur is not None:
            if raw and not raw[0].isspace() and raw.strip() != "!":
                cur = None
            elif raw.strip() and raw.strip() != "!":
                cur.append(raw.strip())
    return blocks


def detect_features(running_config: Optional[str], extra: Optional[Dict[str, str]] = None) -> Dict[str, Dict[str, Any]]:
    extra = extra or {}
    cfg = running_config or ""
    if len(cfg.strip()) < 50 or "% Invalid" in cfg[:200]:
        return {f: _res("unknown", [], "none", "running-config absent ou illisible") for f in
                ("http_server", "snmp", "smart_install", "ssh", "telnet", "dhcp_server", "ikev2_ipsec", "sip")}
    L = _lines(cfg)
    out: Dict[str, Dict[str, Any]] = {}

    http_on = [l for l in L if re.match(r"^ip http (server|secure-server)\b", l)]
    http_off = [l for l in L if re.match(r"^no ip http (server|secure-server)\b", l)]
    if http_on:
        out["http_server"] = _res("enabled", http_on, "running-config", "serveur HTTP/HTTPS activé explicitement")
    elif len({re.sub("^no ", "", l) for l in http_off}) >= 2:
        out["http_server"] = _res("disabled", http_off, "running-config", "« no ip http server » et « no ip http secure-server » présents")
    else:
        out["http_server"] = _res("unknown", http_off, "running-config",
                                  "état par défaut dépendant de la version/plate-forme et non écrit dans la configuration")

    snmp = [l for l in L if re.match(r"^snmp-server (community|user|group|host|enable traps)\b", l)]
    snmp_show = (extra.get("show_snmp") or "")
    if snmp:
        out["snmp"] = _res("enabled", snmp, "running-config", "agent SNMP configuré")
    elif re.search(r"SNMP agent not enabled", snmp_show, re.I):
        out["snmp"] = _res("disabled", [], "show_snmp", "« SNMP agent not enabled »")
    else:
        out["snmp"] = _res("disabled", [], "running-config", "aucune ligne snmp-server ; SNMP est désactivé par défaut")

    vs_off = [l for l in L if re.match(r"^no vstack\b", l)]
    vs_on = [l for l in L if re.match(r"^vstack\b", l)]
    if vs_on:
        out["smart_install"] = _res("enabled", vs_on, "running-config", "vstack configuré")
    elif vs_off:
        out["smart_install"] = _res("disabled", vs_off, "running-config", "« no vstack »")
    else:
        out["smart_install"] = _res("unknown", [], "running-config", "activé par défaut sur certaines versions sans ligne de configuration ; `show vstack config` non collecté")

    ssh_txt = extra.get("show_ip_ssh") or ""
    if re.search(r"SSH Enabled", ssh_txt):
        out["ssh"] = _res("enabled", [l.strip() for l in ssh_txt.splitlines() if "SSH" in l][:1], "show_ip_ssh", "SSH activé")
    elif re.search(r"SSH Disabled", ssh_txt):
        out["ssh"] = _res("disabled", [l.strip() for l in ssh_txt.splitlines() if "SSH" in l][:1], "show_ip_ssh", "SSH désactivé")
    else:
        out["ssh"] = _res("unknown", [], "none", "`show ip ssh` absent ou illisible")

    vty = _vty_blocks(cfg)
    transports = [l for b in vty for l in b if l.startswith("transport input")]
    if any(re.search(r"\b(telnet|all)\b", t) for t in transports):
        out["telnet"] = _res("enabled", transports, "running-config", "transport input telnet/all sur au moins une ligne VTY")
    elif transports and all(re.search(r"\b(ssh|none)\b", t) and not re.search(r"\b(telnet|all)\b", t) for t in transports):
        out["telnet"] = _res("disabled", transports, "running-config", "VTY limitées à SSH/none")
    else:
        out["telnet"] = _res("unknown", transports, "running-config", "transport VTY non explicite (défaut dépendant de la version)")

    if any(re.match(r"^ip dhcp pool\b", l) for l in L):
        out["dhcp_server"] = _res("enabled", [l for l in L if l.startswith("ip dhcp pool")], "running-config", "pool DHCP configuré")
    elif any(l == "no service dhcp" for l in L):
        out["dhcp_server"] = _res("disabled", ["no service dhcp"], "running-config", "service DHCP désactivé")
    else:
        out["dhcp_server"] = _res("unknown", [], "running-config", "service DHCP actif par défaut sur de nombreuses versions ; aucun pool configuré")

    ike = [l for l in L if re.match(r"^crypto (ikev2|isakmp|map|ipsec)\b", l)]
    out["ikev2_ipsec"] = _res("enabled", ike, "running-config", "configuration crypto présente") if ike else \
        _res("disabled", [], "running-config", "aucune configuration crypto IKE/IPsec")
    sip = [l for l in L if re.match(r"^(voice service voip|sip-ua)\b", l)]
    out["sip"] = _res("enabled", sip, "running-config", "service voix/SIP configuré") if sip else \
        _res("disabled", [], "running-config", "aucune configuration voix SIP")
    return out
