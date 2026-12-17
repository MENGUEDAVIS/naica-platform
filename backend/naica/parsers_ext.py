"""
Parseurs d'état opérationnel additionnels (Infrastructure Assurance v4) — LACP, VRF, OSPF, BGP.

Principes communs :
  - lecture seule : ces fonctions ne font que parser du texte déjà collecté ;
  - commande non prise en charge (« % Invalid input… ») -> {"supported": False} (état UNKNOWN en aval, jamais une panne) ;
  - protocole non configuré / non actif -> {"applicable": False} (NOT_APPLICABLE, jamais une alerte) ;
  - une ligne non reconnue est comptée dans `unparsed` : l'information manquante reste visible.
Les formats viennent des sorties IOS 12.2 / 15.x / IOS-XE ; les variantes non vérifiées sur le matériel du CFAO sont signalées
dans docs/runbooks/cfao-live-validation.md (à confirmer en phase A/B).
"""

import re
from typing import Any, Dict, List, Optional

from naica.parsers import normalize_ifname

_UNSUP = re.compile(r"%\s*(Invalid input|Ambiguous command|Incomplete command|Unrecognized command)|Unknown command|Invalid command", re.I)
_MAC = r"(?:[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})"


def _status(text: Optional[str]) -> str:
    if text is None:
        return "missing"
    t = text.strip()
    if not t:
        return "empty"
    if _UNSUP.search(t[:300]) or t.startswith("ERROR:"):
        return "unsupported"
    return "ok"


# ---------------------------------------------------------------------------------------------
# LACP
# ---------------------------------------------------------------------------------------------

def decode_lacp_state(hexstate: str) -> Dict[str, bool]:
    """Octet « Port State » LACP (IEEE 802.1AX) : bit0 Activity, 1 Timeout, 2 Aggregation, 3 Synchronization,
    4 Collecting, 5 Distributing, 6 Defaulted, 7 Expired."""
    try:
        v = int(hexstate, 16)
    except (TypeError, ValueError):
        return {}
    names = ("activity", "timeout_short", "aggregation", "synchronization", "collecting", "distributing", "defaulted", "expired")
    return {n: bool(v & (1 << i)) for i, n in enumerate(names)}


def _norm_mac(m: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", m).lower()
    return f"{h[0:4]}.{h[4:8]}.{h[8:12]}" if len(h) == 12 else m.lower()


def parse_lacp_neighbor(text: Optional[str]) -> Dict[str, Any]:
    """`show lacp neighbor` / `show lacp neighbor detail`.
    Retourne {supported, neighbors:[{local_port, channel_group, partner_system_id, partner_port, partner_state, flags,
    in_sync_bundle, has_partner, protocol, source}], unparsed}. Un identifiant de système partenaire nul = aucun partenaire."""
    st = _status(text)
    out: Dict[str, Any] = {"supported": st not in ("unsupported",), "status": st, "neighbors": [], "unparsed": 0}
    if st != "ok":
        return out
    group = None
    row = re.compile(rf"^\s*(\S+)\s+([SAFP]+)\s+(\d+)\s+({_MAC})\s+(\S+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s*$")
    # variante « detail » à une ligne par port : Port, Flags, State(bndl…), Priority, keys, number, state
    det = re.compile(r"^\s*(\S+)\s+([SAFP]+)\s+(bndl|susp|indep|hot-sby|hot-s|down|\S+)\s+(\d+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s*$")
    pending_sysid: Optional[str] = None
    for line in text.splitlines():
        g = re.match(r"^\s*Channel group\s+(\d+)\s+neighbors", line, re.I)
        if g:
            group = g.group(1)
            continue
        sid = re.search(rf"(?:Partner'?s?\s+)?(?:System ID|Dev ID|Partner Dev ID)[:\s]+({_MAC})", line, re.I)
        if sid:
            pending_sysid = _norm_mac(sid.group(1))
            continue
        m = row.match(line)
        if m:
            sysid = _norm_mac(m.group(4))
            state = decode_lacp_state(m.group(9))
            out["neighbors"].append(_neighbor(m.group(1), group, sysid, m.group(8), m.group(9), m.group(2), state, int(m.group(3))))
            continue
        d = det.match(line)
        if d and d.group(1)[0].isalpha() and not line.strip().lower().startswith(("port", "flags")):
            state = decode_lacp_state(d.group(8))
            out["neighbors"].append(_neighbor(d.group(1), group, pending_sysid, d.group(7), d.group(8), d.group(2), state, int(d.group(4)),
                                              bundle_word=d.group(3)))
            continue
        if re.match(r"^\s*(Gi|Te|Fa|Eth|Twe|Fo|Hu)\S+\s+[SAFP]+\s", line):
            out["unparsed"] += 1
    return out


def _neighbor(port: str, group: Optional[str], sysid: Optional[str], partner_port_no: str, state_hex: str, flags: str,
              state: Dict[str, bool], priority: int, bundle_word: Optional[str] = None) -> Dict[str, Any]:
    zero = sysid is None or sysid.replace(".", "").strip("0") == ""
    in_sync = bool(state) and all(state.get(k) for k in ("aggregation", "synchronization", "collecting", "distributing")) \
        and not state.get("defaulted") and not state.get("expired")
    if bundle_word and bundle_word != "bndl":
        in_sync = False
    return {"local_port": normalize_ifname(port), "channel_group": group, "partner_system_id": None if zero else sysid,
            "partner_port": partner_port_no, "partner_port_priority": priority, "partner_state": state_hex, "flags": flags,
            "state_flags": state, "in_sync_bundle": in_sync, "has_partner": not zero, "protocol": "lacp", "source": "show_lacp"}


def lacp_operational(port_channels: List[Dict[str, Any]], lacp: Optional[Dict[str, Any]], expected_remote: Optional[Dict[str, str]] = None,
                     observed_at: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Distingue le port-channel CONFIGURÉ du port-channel OPÉRATIONNEL avec partenaire attendu.

    port_channels : [{name, group, members:[{port,state}], protocol, remote_devices}] ; lacp : parse_lacp_neighbor().
    Retourne {pc_name: {state, partner_system_ids, members:[…], expected_partner, evidence}} avec state :
      operational_expected_partner · operational_partner_unverified · operational_split_partners · not_operational ·
      configured_only (LACP non interrogé/pas de voisin) · unknown (commande non prise en charge) · not_lacp.
    `expected_remote` = {pc_name: hostname attendu via CDP/LLDP}."""
    res: Dict[str, Dict[str, Any]] = {}
    for pc in port_channels:
        name = pc["name"]
        if pc.get("protocol") not in ("lacp", None):
            res[name] = {"state": "not_lacp", "detail": f"protocole {pc.get('protocol')}", "partner_system_ids": [], "members": []}
            continue
        if lacp is None or lacp.get("status") == "missing":
            res[name] = {"state": "configured_only", "detail": "show lacp neighbor non collecté", "partner_system_ids": [], "members": []}
            continue
        if not lacp.get("supported", True):
            res[name] = {"state": "unknown", "detail": "commande non prise en charge sur cette plate-forme (UNKNOWN, pas une panne)",
                         "partner_system_ids": [], "members": []}
            continue
        ports = {m["port"] for m in pc.get("members", [])}
        mem = [n for n in lacp["neighbors"] if n["local_port"] in ports or (n["channel_group"] and n["channel_group"] == str(pc.get("group")))]
        if not mem:
            res[name] = {"state": "configured_only", "detail": "aucun voisin LACP lu pour ce groupe", "partner_system_ids": [], "members": []}
            continue
        bundled = [n for n in mem if n["in_sync_bundle"] and n["has_partner"]]
        sysids = sorted({n["partner_system_id"] for n in bundled})
        exp = (expected_remote or {}).get(name)
        if not bundled:
            state, detail = "not_operational", "aucun membre en synchronisation avec un partenaire (collecting/distributing)"
        elif len(sysids) > 1:
            state, detail = "operational_split_partners", f"{len(sysids)} identifiants de système partenaires différents : {sysids}"
        elif exp:
            state, detail = "operational_expected_partner", f"partenaire {sysids[0]} ; voisin CDP/LLDP attendu : {exp} (correspondance MAC non vérifiable sans `show lacp sys-id` du pair)"
        else:
            state, detail = "operational_partner_unverified", f"partenaire {sysids[0]} ; aucun voisin attendu établi"
        res[name] = {"state": state, "detail": detail, "partner_system_ids": sysids, "expected_partner": exp, "members": mem,
                     "bundled_count": len(bundled), "evidence": {"state": "confirmed", "source": "show_lacp", "observed_at": observed_at, "confidence": 0.9,
                                                                 "detail": "sortie `show lacp neighbor`"}}
    return res


# ---------------------------------------------------------------------------------------------
# VRF
# ---------------------------------------------------------------------------------------------

def parse_vrf_list(text: Optional[str]) -> Dict[str, Any]:
    """`show vrf` / `show ip vrf` -> {supported, vrfs:[{name, rd, protocols, interfaces}]}.
    Sortie vide ou « No VRFs » = aucun VRF (état connu), pas une erreur."""
    st = _status(text)
    out: Dict[str, Any] = {"supported": st != "unsupported", "status": st, "vrfs": []}
    if st != "ok":
        return out
    if re.search(r"No VRFs? (configured|defined)", text, re.I):
        return out
    cur = None
    in_table = False
    for line in text.splitlines():
        if re.match(r"^\s*Name\s+Default RD", line):
            in_table = True
            continue
        if not in_table or not line.strip():
            continue
        if line[0].isspace() and cur is not None and not re.match(r"^\s+\S+\s+(<not set>|\d+[:.]\d+)", line):
            cur["interfaces"].extend(normalize_ifname(x) for x in line.split() if re.match(r"^[A-Za-z]{2,}\S*\d", x))
            continue
        m = re.match(r"^\s*(\S+)\s+(<not set>|\S+:\S+)\s*(ipv4(?:,ipv6)?|ipv6(?:,ipv4)?|\S+)?\s*(.*)$", line)
        if m:
            protos = [p for p in (m.group(3) or "").split(",") if p in ("ipv4", "ipv6")]
            ifs = [normalize_ifname(x) for x in re.findall(r"[A-Za-z][A-Za-z\-]*\d\S*", m.group(4) or "")]
            cur = {"name": m.group(1), "rd": None if m.group(2) == "<not set>" else m.group(2), "protocols": protos, "interfaces": ifs}
            out["vrfs"].append(cur)
    return out


def parse_vrf_config(running_config: str) -> Dict[str, List[str]]:
    """{vrf: [interfaces]} d'après `ip vrf forwarding X` / `vrf forwarding X` (configuration, pas état)."""
    res: Dict[str, List[str]] = {}
    cur = None
    for raw in (running_config or "").splitlines():
        if raw and not raw[0].isspace():
            m = re.match(r"^interface\s+(\S+)", raw.strip(), re.I)
            cur = normalize_ifname(m.group(1)) if m else None
            continue
        m = re.match(r"^\s*(?:ip )?vrf forwarding\s+(\S+)", raw)
        if m and cur:
            res.setdefault(m.group(1), []).append(cur)
    return res


# ---------------------------------------------------------------------------------------------
# OSPF
# ---------------------------------------------------------------------------------------------

def parse_ospf_neighbors(text: Optional[str]) -> Dict[str, Any]:
    st = _status(text)
    out: Dict[str, Any] = {"supported": st != "unsupported", "status": st, "applicable": True, "neighbors": []}
    if st != "ok":
        if st == "empty":
            out["note"] = "aucun voisin OSPF"
        return out
    if re.search(r"OSPF.{0,40}(not (enabled|configured|active)|no router process)", text, re.I):
        out["applicable"] = False
        return out
    rx = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+([A-Z0-9]+)\s*/\s*(\S+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s*$")
    for line in text.splitlines():
        m = rx.match(line.strip())
        if m:
            out["neighbors"].append({"protocol": "ospf", "neighbor": m.group(1), "priority": int(m.group(2)), "state": m.group(3).lower(),
                                     "role": None if m.group(4) == "-" else m.group(4), "dead_time": m.group(5),
                                     "remote_address": m.group(6), "local_interface": normalize_ifname(m.group(7)), "source": "show_ospf"})
    return out


def parse_ospf_interfaces(text: Optional[str]) -> Dict[str, Any]:
    st = _status(text)
    out: Dict[str, Any] = {"supported": st != "unsupported", "status": st, "interfaces": []}
    if st != "ok":
        return out
    rx = re.compile(r"^(\S+)\s+(\d+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(\d+)\s+(\S+)\s+(\d+)/(\d+)\s*$")
    for line in text.splitlines():
        m = rx.match(line.strip())
        if m:
            out["interfaces"].append({"interface": normalize_ifname(m.group(1)), "process": int(m.group(2)), "area": m.group(3),
                                      "address": m.group(4), "cost": int(m.group(5)), "state": m.group(6).lower(),
                                      "neighbors_full": int(m.group(7)), "neighbors_total": int(m.group(8))})
    return out


def count_routes_by_code(text: Optional[str], code_rx: str) -> Optional[int]:
    """Nombre de routes d'un protocole dans `show ip route <proto>` (jamais la table complète). None si commande non lisible."""
    st = _status(text)
    if st in ("unsupported", "missing"):
        return None
    if st == "empty":
        return 0
    return sum(1 for l in text.splitlines() if re.match(code_rx, l))


# ---------------------------------------------------------------------------------------------
# BGP
# ---------------------------------------------------------------------------------------------

def parse_bgp_summary(text: Optional[str]) -> Dict[str, Any]:
    st = _status(text)
    out: Dict[str, Any] = {"supported": st != "unsupported", "status": st, "applicable": True, "router_id": None, "local_as": None,
                           "neighbors": [], "prefixes_total": 0}
    if st != "ok":
        return out
    if re.search(r"BGP not active|BGP (is )?not (enabled|configured)", text, re.I):
        out["applicable"] = False
        return out
    m = re.search(r"BGP router identifier (\S+?),\s*local AS number (\d+)", text)
    if m:
        out["router_id"], out["local_as"] = m.group(1), int(m.group(2))
    lines = text.splitlines()
    rx = re.compile(r"^(\S+)\s+(\d)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s*$")
    i = 0
    while i < len(lines):
        ln = lines[i].strip()
        if re.match(r"^[0-9a-fA-F:.]+$", ln) and i + 1 < len(lines):      # voisin seul sur sa ligne : données sur la suivante
            ln = ln + " " + lines[i + 1].strip()
            i += 1
        mm = rx.match(ln)
        if mm:
            tail = mm.group(10)
            established = tail.isdigit()
            out["neighbors"].append({"protocol": "bgp", "neighbor": mm.group(1), "remote_as": int(mm.group(3)),
                                     "state": "established" if established else tail.lower(),
                                     "learned_routes": int(tail) if established else 0, "uptime": mm.group(9),
                                     "local_interface": None, "source": "show_bgp"})
            if established:
                out["prefixes_total"] += int(tail)
        i += 1
    return out


def parse_bgp_table_count(text: Optional[str]) -> Optional[int]:
    """Nombre de lignes de préfixes d'un `show ip bgp` — jamais stockées une à une."""
    st = _status(text)
    if st in ("unsupported", "missing"):
        return None
    return sum(1 for l in (text or "").splitlines() if re.match(r"^[\s*>irSdhsx%]{1,6}\d+\.\d+\.\d+\.\d+/?\d*\s", l))
