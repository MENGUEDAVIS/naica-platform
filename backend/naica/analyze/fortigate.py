"""
NAICA — Analyseur de politiques FortiGate.

Parse un export de configuration FortiGate (`show` / fichier .conf) en Python pur et
détecte les politiques à risque, sans dépendance externe :
  - règles all→all (source ET destination « all ») ;
  - règles « accept » sans inspection (utm-status disable / aucun profil de sécurité) ;
  - règles temporaires (schedule != always, schedules onetime/recurring) et la règle
    nommée Temp_* laissée active ;
  - règles désactivées (status disable) à nettoyer ;
  - service « ALL » et journalisation désactivée.

Entrée : texte d'un export FortiGate (collé dans l'UI ou lu depuis un fichier).
Aucun accès réseau requis pour l'analyse d'un export ; un connecteur API FortiOS
pourra l'alimenter automatiquement par la suite.
"""

import json
import re
from typing import Dict, List, Any

# Profils de sécurité dont la présence vaut « inspection activée »
_UTM_PROFILES = (
    "av-profile", "ips-sensor", "webfilter-profile", "application-list",
    "dnsfilter-profile", "ssl-ssh-profile", "file-filter-profile", "emailfilter-profile",
)


def parse_fortigate_config(text: str) -> Dict[str, Any]:
    """Extrait les blocs `config firewall policy` et `config system zone`."""
    policies: List[Dict[str, Any]] = []
    zones: List[str] = []
    if not text:
        return {"policies": [], "zones": []}

    lines = text.splitlines()
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i].strip()
        if line.startswith("config firewall policy"):
            i, policies = _parse_block(lines, i + 1, policies, kind="policy")
        elif line.startswith("config system zone"):
            i, zones = _parse_zone_block(lines, i + 1, zones)
        else:
            i += 1
    return {"policies": policies, "zones": zones}


def _parse_block(lines, i, acc, kind):
    n = len(lines)
    cur: Dict[str, Any] = None
    while i < n:
        line = lines[i].strip()
        if line == "end":
            break
        m = re.match(r"^edit\s+(\S+)", line)
        if m:
            cur = {"id": m.group(1).strip('"'), "_raw": {}}
        elif line == "next":
            if cur is not None:
                acc.append(cur)
                cur = None
        elif cur is not None:
            ms = re.match(r'^set\s+(\S+)\s+(.*)$', line)
            if ms:
                key = ms.group(1)
                # valeurs multiples entre guillemets : "a" "b" -> [a, b]
                vals = re.findall(r'"([^"]*)"', ms.group(2))
                if not vals:
                    vals = [ms.group(2).strip().strip('"')]
                cur["_raw"][key] = vals if len(vals) > 1 else vals[0]
        i += 1
    return i + 1, acc


def _parse_zone_block(lines, i, acc):
    n = len(lines)
    while i < n:
        line = lines[i].strip()
        if line == "end":
            break
        m = re.match(r"^edit\s+(.*)$", line)
        if m:
            acc.append(m.group(1).strip().strip('"'))
        i += 1
    return i + 1, acc


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def analyze_policies(policies: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Qualifie chaque politique et produit des findings + une synthèse."""
    findings: List[Dict[str, Any]] = []
    counts = {"total": len(policies), "accept": 0, "deny": 0, "all_to_all": 0,
              "no_inspection": 0, "temporary": 0, "disabled": 0, "service_any": 0,
              "no_log": 0}

    for p in policies:
        raw = p["_raw"]
        name = raw.get("name", p["id"])
        action = (raw.get("action") or "deny")  # FortiOS : défaut = deny si absent
        src = _as_list(raw.get("srcaddr"))
        dst = _as_list(raw.get("dstaddr"))
        svc = _as_list(raw.get("service"))
        schedule = raw.get("schedule", "always")
        status = raw.get("status", "enable")
        has_utm = any(k in raw for k in _UTM_PROFILES) or raw.get("utm-status") == "enable"

        if action == "accept":
            counts["accept"] += 1
        else:
            counts["deny"] += 1

        if status == "disable":
            counts["disabled"] += 1
            findings.append(_f("MOYENNE", name, "Règle désactivée laissée en configuration",
                               "Nettoyer les règles désactivées (hygiène, lisibilité)."))
            continue  # une règle désactivée ne porte pas de risque actif

        is_all_src = any(s.lower() == "all" for s in src)
        is_all_dst = any(d.lower() == "all" for d in dst)
        is_svc_any = any(s.upper() in ("ALL", "ANY") for s in svc)

        if action == "accept" and is_all_src and is_all_dst:
            counts["all_to_all"] += 1
            findings.append(_f("CRITIQUE", name,
                               "Politique all→all (source et destination « all » en accept)",
                               "Restreindre aux sous-réseaux et services strictement nécessaires (moindre privilège, ANSSI R19 / ISO A.8.22)."))

        if action == "accept" and not has_utm:
            counts["no_inspection"] += 1
            findings.append(_f("HAUTE", name,
                               "Trafic autorisé sans inspection (aucun profil UTM/IPS/AV)",
                               "Associer au minimum un profil IPS et antivirus aux flux entre zones."))

        if is_svc_any and action == "accept":
            counts["service_any"] += 1

        # « galways » = planning « global always » poussé par FortiManager : permanent, pas temporaire.
        # Même règle que analyze_json() plus bas — sinon 279 règles permanentes ressortent en constat.
        nonperm = bool(schedule) and schedule.lower() not in ("always", "galways")
        if re.match(r"^(t_|temp)", name, re.I) or nonperm:
            counts["temporary"] += 1
            sev = "HAUTE" if re.match(r"^(t_|temp)", name, re.I) else "MOYENNE"
            findings.append(_f(sev, name,
                               f"Règle temporaire active (préfixe T_/Temp ou planning « {schedule} » non permanent)",
                               "Vérifier qu'elle n'est pas restée active au-delà de son besoin ; documenter une date d'expiration."))

        if raw.get("logtraffic") in ("disable", "utm") and action == "accept":
            if raw.get("logtraffic") == "disable":
                counts["no_log"] += 1
                findings.append(_f("MOYENNE", name,
                                   "Journalisation désactivée sur un flux autorisé",
                                   "Activer la journalisation (ISO A.8.15) pour la traçabilité."))

    # tri par gravité
    order = {"CRITIQUE": 0, "HAUTE": 1, "MOYENNE": 2}
    findings.sort(key=lambda f: order.get(f["severity"], 3))
    return {"findings": findings, "counts": counts}


def _f(severity, policy, issue, remediation):
    return {"severity": severity, "policy": policy, "issue": issue, "remediation": remediation}


# ---------------- Format JSON (export policyList FortiManager/FortiGate) ----------------

_UNITS = {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "PB": 1e15}


def _bytes_to_num(s: str) -> float:
    if not s:
        return 0.0
    m = re.match(r"([\d.]+)\s*([KMGTP]?B)", str(s).strip(), re.I)
    if not m:
        return 0.0
    return float(m.group(1)) * _UNITS.get(m.group(2).upper(), 1)


def _human_bytes(n: float) -> str:
    for unit in ("PB", "TB", "GB", "MB", "KB"):
        if n >= _UNITS[unit]:
            return f"{n / _UNITS[unit]:.2f} {unit}"
    return f"{int(n)} B"


def analyze_json(policies: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Analyse un export JSON 'policyList' (champs Policy/Source/Destination/...)."""
    findings: List[Dict[str, Any]] = []
    counts = {"total": len(policies), "accept": 0, "deny": 0, "all_to_all": 0,
              "no_inspection": 0, "temporary": 0, "disabled": 0, "service_any": 0,
              "no_log": 0}
    top_traffic = []

    def _lst(v):
        return v if isinstance(v, list) else ([v] if v else [])

    for p in policies:
        name = re.sub(r"\s*\(\d+\)\s*$", "", str(p.get("Policy", "")))
        action = str(p.get("Action", "DENY")).upper()
        src = [str(x) for x in _lst(p.get("Source"))]
        dst = [str(x) for x in _lst(p.get("Destination"))]
        svc = [str(x) for x in _lst(p.get("Service"))]
        sched = [str(x) for x in _lst(p.get("Schedule"))]
        profiles = [str(x) for x in _lst(p.get("Security Profiles"))]
        log = str(p.get("Log", "")).lower()
        nbytes = _bytes_to_num(p.get("Bytes"))

        if action == "ACCEPT":
            counts["accept"] += 1
        else:
            counts["deny"] += 1
            continue  # une règle DENY ne porte pas le risque d'autorisation

        is_all_src = any(s.lower() == "all" for s in src)
        is_all_dst = any(d.lower() == "all" for d in dst)
        is_svc_any = any(s.upper() in ("ALL", "ANY") for s in svc)
        # inspection réelle = au moins un profil hors simple certificate-inspection
        real_profiles = [x for x in profiles if "certificate-inspection" not in x.lower()]
        inspected = bool(real_profiles)

        top_traffic.append((name, nbytes, is_all_src and is_all_dst, inspected))

        if is_all_src and is_all_dst:
            counts["all_to_all"] += 1
            extra = f" — {_human_bytes(nbytes)} de trafic observé" if nbytes > 0 else ""
            findings.append(_f("CRITIQUE", name,
                               f"Politique all→all (source et destination « all » en accept){extra}",
                               "Restreindre aux sous-réseaux et services strictement nécessaires (moindre privilège, ANSSI R19 / ISO A.8.22)."))

        if not inspected:
            counts["no_inspection"] += 1
            findings.append(_f("HAUTE", name,
                               "Trafic autorisé sans inspection (aucun profil UTM/IPS/AV ; certificat seul ne suffit pas)",
                               "Associer un profil IPS + antivirus aux flux inter-zones et vers Internet."))

        if is_svc_any:
            counts["service_any"] += 1

        # règles temporaires : préfixe T_/Temp_ ou planning non permanent
        nonperm = any(s.lower() not in ("always", "galways") for s in sched) if sched else False
        if re.match(r"^(t_|temp)", name, re.I) or nonperm:
            counts["temporary"] += 1
            sev = "HAUTE" if re.match(r"^(t_|temp)", name, re.I) else "MOYENNE"
            findings.append(_f(sev, name,
                               "Règle temporaire active (préfixe T_/Temp ou planning non permanent)",
                               "Vérifier qu'elle n'est pas restée active au-delà de son besoin ; documenter une date d'expiration."))

        if log in ("disable", "disabled", "no_log", ""):
            counts["no_log"] += 1
            findings.append(_f("MOYENNE", name,
                               "Journalisation absente ou partielle sur un flux autorisé",
                               "Activer la journalisation complète (ISO A.8.15)."))

    order = {"CRITIQUE": 0, "HAUTE": 1, "MOYENNE": 2}
    findings.sort(key=lambda f: order.get(f["severity"], 3))
    top_traffic.sort(key=lambda x: x[1], reverse=True)
    top = [{"policy": t[0], "bytes": _human_bytes(t[1]), "all_to_all": t[2], "inspected": t[3]}
           for t in top_traffic[:10] if t[1] > 0]
    return {"findings": findings, "counts": counts, "top_traffic": top}


# ---------------- Format REST API FortiOS (/api/v2/cmdb/firewall/policy) ----------------

def _rest_to_raw(p: Dict[str, Any]) -> Dict[str, Any]:
    """Normalise un objet policy de l'API REST vers la forme interne _raw."""
    def names(v):
        out = []
        for x in (v or []):
            out.append(x.get("name", "") if isinstance(x, dict) else str(x))
        return out

    raw: Dict[str, Any] = {
        "name": p.get("name") or str(p.get("policyid", "")),
        "action": str(p.get("action", "deny")).lower(),
        "srcaddr": names(p.get("srcaddr")),
        "dstaddr": names(p.get("dstaddr")),
        "service": names(p.get("service")),
        "schedule": p.get("schedule", "always"),
        "status": p.get("status", "enable"),
        "logtraffic": p.get("logtraffic", ""),
        "utm-status": p.get("utm-status", "disable"),
    }
    for k in _UTM_PROFILES:
        if p.get(k):
            raw[k] = p[k]
    return {"id": str(p.get("policyid", "")), "_raw": raw}


def _is_rest(data) -> bool:
    return (isinstance(data, list) and data and isinstance(data[0], dict)
            and ("policyid" in data[0] or isinstance(data[0].get("srcintf"), list)))


def _is_policylist(data) -> bool:
    return (isinstance(data, list) and data and isinstance(data[0], dict)
            and "Policy" in data[0])


def diff_findings(prev: List[Dict[str, Any]], curr: List[Dict[str, Any]]) -> Dict[str, list]:
    """Compare deux jeux de findings (par couple règle+problème).
    Retourne les nouveaux risques apparus et ceux résolus depuis le scan précédent."""
    def key(f):
        return (f.get("policy", ""), f.get("issue", ""))
    prev_keys = {key(f) for f in (prev or [])}
    curr_keys = {key(f) for f in (curr or [])}
    new = [f for f in (curr or []) if key(f) not in prev_keys]
    resolved = [f for f in (prev or []) if key(f) not in curr_keys]
    return {"new": new, "resolved": resolved}


def analyze_export(text_or_data) -> Dict[str, Any]:
    """Point d'entrée : accepte CLI (texte), export JSON policyList, ou JSON REST API."""
    data = text_or_data
    if isinstance(text_or_data, str):
        stripped = text_or_data.lstrip()
        if stripped.startswith("[") or stripped.startswith("{"):
            try:
                data = json.loads(text_or_data)
            except Exception:
                data = None
        else:
            data = None
    if isinstance(data, dict):
        data = data.get("results") or data.get("policies") or data.get("data") or []

    if _is_rest(data):
        parsed = [_rest_to_raw(p) for p in data]
        result = analyze_policies(parsed)
        result["zones"] = []
        result["policy_count"] = len(parsed)
        result["top_traffic"] = []
        return result
    if _is_policylist(data):
        result = analyze_json(data)
        result["zones"] = []
        result["policy_count"] = len(data)
        return result

    # repli : format CLI texte
    parsed = parse_fortigate_config(text_or_data if isinstance(text_or_data, str) else "")
    result = analyze_policies(parsed["policies"])
    result["zones"] = parsed["zones"]
    result["policy_count"] = len(parsed["policies"])
    result["top_traffic"] = []
    return result
