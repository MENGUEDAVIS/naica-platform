"""
NAICA — Intelligence par site (vue Sites + drill-down d'un site).

Deux fonctions publiques, toutes deux **lecture seule** :

  build_sites_overview()   -> cartes de site (rôle, présence FW/core/accès, incidents,
                              conformité, état WAN) ; remplace l'ancien agrégat /sites
  build_site_topology(s)   -> topologie observée d'un site + VLAN / SVI / sous-réseaux /
                              passerelles / WAN, chaque élément portant son évidence

Principe : on n'affiche que ce qui a été collecté. Ce qui ne l'est pas est listé dans
`evidence_gaps` plutôt que reconstitué (voir docs/audits/site-intelligence-2026-10-13.md).
"""

import re
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional

from naica.database import db
from naica.netmodel.evidence import get_now
from naica.status import classify_reachability, summarize_fleet
from naica.topology import evidence, role_kind, UNKNOWN_EVIDENCE

_CORE_KINDS = ("core", "distribution")


def _availability_counts(devs: List[Dict]) -> tuple:
    """(ping OK, console OK, hors ligne, inconnus). Tri-état : un équipement jamais
    mesuré n'est ni en ligne ni hors ligne, il est « inconnu »."""
    fleet = summarize_fleet(devs)
    return fleet["online"], fleet["console_reachable"], fleet["offline"], fleet["unknown"]


def _canonical_outage(site: str, by_site: Optional[Dict[str, Dict[str, Any]]] = None) -> Optional[Dict[str, Any]]:
    """Panne du site = incident CANONIQUE ouvert le plus grave (même source que /incidents et les opérations
    de site). Plus de définition « ping seul » propre aux cartes."""
    if by_site is None:
        from naica.operational import queries
        by_site = {}
        for inc in queries.list_incidents(("OPEN",)):
            by_site.setdefault(inc["site"], inc)  # list_incidents est trié par gravité décroissante
    inc = by_site.get(site)
    if not inc:
        return None
    return {"kind": inc["kind"], "severity": inc["severity"], "incident_id": inc["id"]}


def _site_status(devs: List[Dict], online: int, offline: int, console_down: int, unknown: int) -> str:
    """down | degraded | unknown | ok — « ok » exige que TOUT le parc soit mesuré sain."""
    if devs and offline == len(devs):
        return "down"
    if offline or console_down:
        return "degraded"
    if unknown:
        return "unknown"
    return "ok"


# ---------------------------------------------------------------------------
# Rôle du site (HQ / agence) — jamais codé en dur
# ---------------------------------------------------------------------------

def _declared_site_roles() -> Dict[str, str]:
    """Rôles déclarés dans settings.yaml (`site_roles: {Bonaberi: HQ, Beach: Agence}`)."""
    try:
        from config.loader import load_settings
        raw = load_settings().raw().get("site_roles") or {}
        return {str(k): str(v) for k, v in raw.items() if v}
    except Exception:
        return {}


_HQ_NOTE = re.compile(r"\b(HQ|si[eè]ge|headquarter)\b", re.IGNORECASE)


def site_role(site: str, devices: List[Dict], declared: Dict[str, str]) -> Dict[str, Any]:
    """{value, evidence}. Déclaré (settings) > indice d'inventaire (note d'un équipement
    mentionnant « siège/HQ ») > inconnu. Un indice de note est « inferred », pas « confirmed »."""
    for key, val in declared.items():
        if key.lower() == site.lower():
            return {"value": val, "evidence": evidence("declared", "manual", None, 1.0, "settings.yaml › site_roles")}
    for d in devices:
        if _HQ_NOTE.search(d.get("note") or ""):
            return {"value": "HQ", "evidence": evidence("inferred", "manual", None, 0.6,
                                                        f"note de {d['hostname']}: « {d.get('note')} »")}
    return {"value": None, "evidence": UNKNOWN_EVIDENCE}


# ---------------------------------------------------------------------------
# Vue Sites (cartes)
# ---------------------------------------------------------------------------

def _posture(score: Optional[float], crit: int, cve: int) -> str:
    """Posture de conformité : mêmes seuils que les pastilles de score de l'UI (80 / 50) ;
    une CVE critique (CVSS ≥ 9) fait basculer en critique, une non-conformité critique en vigilance."""
    if score is None:
        return "unknown"
    if score < 50 or cve > 0:
        return "critical"
    if score < 80 or crit > 0:
        return "watch"
    return "ok"


def build_sites_overview() -> Dict[str, Any]:
    from naica.analyze.wan_monitor import site_wan_state
    from naica.operational import queries as _queries

    canonical_outages: Dict[str, Dict[str, Any]] = {}
    for _inc in _queries.list_incidents(("OPEN",)):  # trié par gravité décroissante
        canonical_outages.setdefault(_inc["site"], _inc)
    devices = db.enrich_firewall_measurements(db.list_devices())
    site_scores = db.get_latest_scores_by_site()
    latest_scores_map = db.get_latest_scores_map()
    alerts = db.count_active_alerts_by_site()
    findings = db.count_active_findings_by_site()
    cves = db.count_critical_cves_by_site()
    wan = site_wan_state()
    declared_roles = _declared_site_roles()

    by_site: Dict[str, List[Dict]] = {}
    for d in devices:
        by_site.setdefault(d.get("site") or "Inconnu", []).append(d)

    out = []
    for site in sorted(by_site):
        devs = by_site[site]
        kinds = Counter(role_kind(d.get("role")) for d in devs)
        online, reachable, offline, unknown = _availability_counts(devs)
        console_down = sum(1 for d in devs if classify_reachability(d)[1] is False)
        outage = _canonical_outage(site, canonical_outages)
        a = alerts.get(site, {})
        f = findings.get(site, {})
        # Couverture conformité CIS : seuls les équipements réseau (switchs/routeurs) entrent au dénominateur.
        # Les pare-feu FortiGate et les serveurs ne sont pas des switchs Cisco IOS.
        switch_devs = [d for d in devs if role_kind(d.get("role")) not in ("firewall", "server", "ap")]
        switch_scores = [latest_scores_map[d["id"]] for d in switch_devs if d.get("id") in latest_scores_map]
        measured_switches = len(switch_scores)
        total_switches = len(switch_devs)
        score = round(sum(switch_scores) / measured_switches, 1) if measured_switches > 0 else site_scores.get(site)
        crit, cve = f.get("CRITIQUE", 0), cves.get(site, 0)
        w = wan.get(site) or {"state": "unknown", "links": [], "observed_at": None, "technology": None}
        out.append({
            "site": site,
            "role": site_role(site, devs, declared_roles),
            "devices": len(devs),
            "online": online, "offline": offline, "reachable": reachable,
            "unknown": unknown,
            "unreachable": console_down,
            "online_unreachable": sum(1 for d in devs if classify_reachability(d)[2] == "online_unreachable"),
            "by_kind": dict(kinds),
            # présence = ce que l'INVENTAIRE déclare (rôle renseigné), pas ce que le réseau prouve
            "presence": {
                "firewall": kinds.get("firewall", 0) > 0,
                "core": kinds.get("core", 0) > 0,
                "distribution": kinds.get("distribution", 0) > 0,
                "access": kinds.get("access", 0) > 0,
                "unclassified": kinds.get("unknown", 0),
            },
            "score": score,
            "status": _site_status(devs, online, offline, console_down, unknown),
            "outage": outage,
            "incidents": {
                "critical": a.get("CRITIQUE", 0), "high": a.get("HAUTE", 0), "medium": a.get("MOYENNE", 0),
                "important": a.get("CRITIQUE", 0) + a.get("HAUTE", 0),
            },
            "compliance": {
                "score": score,
                "measured_switches": measured_switches,
                "total_switches": total_switches,
                "findings_critical": crit, "findings_high": f.get("HAUTE", 0),
                "cve_critical": cve, "posture": _posture(score, crit, cve),
            },
            "wan": {
                "state": w["state"],
                "operators": [l["operator"] for l in w["links"]],
                "links": w["links"], "observed_at": w["observed_at"],
                "technology": None,  # non collectée : l'UI n'affiche jamais MPLS/fibre/…
                "evidence": (evidence("declared", "fortigate", w["observed_at"], 0.8,
                                      "opérateurs déclarés (wan_links) ; statut mesuré par FortiGate")
                             if w["links"] else UNKNOWN_EVIDENCE),
            },
        })
    return {"sites": out, "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M")}


# ---------------------------------------------------------------------------
# Drill-down d'un site — l'assemblage vit dans naica.netmodel.site (fonction pure) ;
# ce module charge les entrées (SQL groupé, par site) et publie.
# ---------------------------------------------------------------------------

def _declared_links(site: str) -> List[Dict[str, Any]]:
    """Liens L2 déclarés à la main (settings.yaml › declared_links) : toujours « declared », jamais « confirmed »."""
    try:
        from config.loader import load_settings
        raw = load_settings().raw().get("declared_links") or []
        return [x for x in raw if isinstance(x, dict) and (x.get("site") or "").lower() in ("", site.lower())]
    except Exception:
        return []


_TOPOLOGY_CACHE: Dict[Any, tuple] = {}
_TOPOLOGY_TTL_S = 45.0


def clear_topology_cache(site: Optional[str] = None) -> None:
    if site is None:
        _TOPOLOGY_CACHE.clear()
    else:
        for k in [k for k in _TOPOLOGY_CACHE if len(k) > 1 and k[1] == site]:
            _TOPOLOGY_CACHE.pop(k, None)


def _site_posture(site: str, devices: List[Dict]) -> Dict[str, Any]:
    devices = db.enrich_firewall_measurements(devices)
    latest_scores_map = db.get_latest_scores_map()
    switch_devs = [d for d in devices if role_kind(d.get("role")) not in ("firewall", "server", "ap")]
    switch_scores = [latest_scores_map[d["id"]] for d in switch_devs if d.get("id") in latest_scores_map]
    measured_switches = len(switch_scores)
    total_switches = len(switch_devs)
    if (
        getattr(db.get_latest_scores_by_site, "__module__", "") == "naica.database.db"
        and getattr(db.count_active_alerts_by_site, "__module__", "") == "naica.database.db"
        and getattr(db.count_active_findings_by_site, "__module__", "") == "naica.database.db"
        and getattr(db.count_critical_cves_by_site, "__module__", "") == "naica.database.db"
    ):
        with db.get_conn() as conn:
            row = conn.execute(
                """
                SELECT
                  (SELECT ROUND(AVG(cs.score), 1) FROM compliance_scores cs
                   LEFT JOIN devices d ON d.id = cs.device_id
                   WHERE cs.site = ?
                     AND cs.id IN (SELECT MAX(id) FROM compliance_scores WHERE device_id IS NOT NULL GROUP BY device_id)
                     AND LOWER(COALESCE(d.role, '')) != 'server') AS score,
                  (SELECT COUNT(*) FROM operational_alerts a
                   WHERE a.status IN ('OPEN','REOPENED','ACKNOWLEDGED') AND a.site = ?
                     AND (CASE WHEN a.operational_priority IN ('CRITICAL','CRITIQUE') THEN 'CRITIQUE'
                               WHEN a.operational_priority IN ('HIGH','HAUTE') THEN 'HAUTE' ELSE 'MOYENNE' END) = 'CRITIQUE') AS alert_crit,
                  (SELECT COUNT(*) FROM operational_alerts a
                   WHERE a.status IN ('OPEN','REOPENED','ACKNOWLEDGED') AND a.site = ?
                     AND (CASE WHEN a.operational_priority IN ('CRITICAL','CRITIQUE') THEN 'CRITIQUE'
                               WHEN a.operational_priority IN ('HIGH','HAUTE') THEN 'HAUTE' ELSE 'MOYENNE' END) = 'HAUTE') AS alert_high,
                  (SELECT COUNT(*) FROM operational_alerts a
                   WHERE a.status IN ('OPEN','REOPENED','ACKNOWLEDGED') AND a.site = ?
                     AND (CASE WHEN a.operational_priority IN ('CRITICAL','CRITIQUE') THEN 'CRITIQUE'
                               WHEN a.operational_priority IN ('HIGH','HAUTE') THEN 'HAUTE' ELSE 'MOYENNE' END) = 'MOYENNE') AS alert_med,
                  (SELECT COUNT(*) FROM findings f JOIN devices d ON d.id = f.device_id
                   WHERE f.is_resolved = 0 AND d.site = ? AND UPPER(COALESCE(f.severity,'MOYENNE')) = 'CRITIQUE') AS find_crit,
                  (SELECT COUNT(*) FROM findings f JOIN devices d ON d.id = f.device_id
                   WHERE f.is_resolved = 0 AND d.site = ? AND UPPER(COALESCE(f.severity,'MOYENNE')) = 'HAUTE') AS find_high,
                  (SELECT COUNT(*) FROM cve_findings v JOIN devices d ON d.id = v.device_id
                   WHERE v.is_resolved = 0 AND v.cvss_score >= 9.0 AND d.site = ?) AS cve_crit
                """,
                (site, site, site, site, site, site, site),
            ).fetchone()
        fallback_score = row["score"] if row and row["score"] is not None else None
        score = round(sum(switch_scores) / measured_switches, 1) if measured_switches > 0 else fallback_score
        a = {
            "CRITIQUE": row["alert_crit"] if row else 0,
            "HAUTE": row["alert_high"] if row else 0,
            "MOYENNE": row["alert_med"] if row else 0,
        }
        f = {
            "CRITIQUE": row["find_crit"] if row else 0,
            "HAUTE": row["find_high"] if row else 0,
        }
        cve = row["cve_crit"] if row else 0
    else:
        score = round(sum(switch_scores) / measured_switches, 1) if measured_switches > 0 else db.get_latest_scores_by_site().get(site)
        a = db.count_active_alerts_by_site().get(site, {})
        f = db.count_active_findings_by_site().get(site, {})
        cve = db.count_critical_cves_by_site().get(site, 0)
    online, reachable, offline, unknown = _availability_counts(devices)
    console_down = sum(1 for d in devices if classify_reachability(d)[1] is False)
    outage = _canonical_outage(site)
    return {
        "devices": len(devices), "online": online, "offline": offline, "unknown": unknown,
        "unreachable": console_down, "score": score,
        "status": _site_status(devices, online, offline, console_down, unknown),
        "incidents": {"critical": a.get("CRITIQUE", 0), "high": a.get("HAUTE", 0), "medium": a.get("MOYENNE", 0),
                      "important": a.get("CRITIQUE", 0) + a.get("HAUTE", 0)},
        "compliance": {
            "score": score,
            "measured_switches": measured_switches,
            "total_switches": total_switches,
            "findings_critical": f.get("CRITIQUE", 0), "findings_high": f.get("HAUTE", 0),
            "cve_critical": cve, "posture": _posture(score, f.get("CRITIQUE", 0), cve),
        },
        "outage": outage,
    }


def _assemble(site: str) -> Optional[Dict[str, Any]]:
    from naica.analyze.wan_monitor import site_wan_state, wan_facts_by_site
    from naica.netmodel.site import assemble_site

    all_devices = db.list_devices()
    devices = [d for d in all_devices if (d.get("site") or "Inconnu") == site]
    if not devices:
        return None
    wan_facts = wan_facts_by_site()                                     # une seule lecture WAN
    wan_state = site_wan_state(wan_facts).get(site)
    return assemble_site({
        "now": get_now(),
        "site": site, "devices": devices, "all_devices": all_devices,
        "configs": db.list_latest_configs(site),                       # uniquement ce site (pas toute la flotte)
        "load_running": db.get_latest_running_configs,                  # une requête, seulement les équipements L3
        "scores": db.get_latest_scores_map(),
        "fw_snapshots": db.list_fortigate_snapshots(site),
        "wan_state": wan_state, "wan_facts": wan_facts.get(site, {"declared": [], "observed": []}),
        "role": site_role(site, devices, _declared_site_roles()),
        "posture": _site_posture(site, devices),
        "declared_links": _declared_links(site),
    })


def build_site_topology(site: str, fresh: bool = False) -> Optional[Dict[str, Any]]:
    """Vue canonique d'un site (None si absent de l'inventaire). Voir naica.netmodel.site."""
    import os
    import time
    from naica.netmodel.site import compact_for_listing

    cache_key = (
        str(db.DB_PATH),
        site,
        os.environ.get("NAICA_NOW", ""),
        id(db.list_devices),
        id(db.list_latest_configs),
    )
    if fresh:
        _TOPOLOGY_CACHE.pop(cache_key, None)
    else:
        hit = _TOPOLOGY_CACHE.get(cache_key)
        if hit and (time.time() - hit[0]) < _TOPOLOGY_TTL_S:
            return hit[1]

    out = _assemble(site)
    res = None if out is None else compact_for_listing(out)
    _TOPOLOGY_CACHE[cache_key] = (time.time(), res)
    return res


def build_vlan_detail(site: str, vlan: str) -> Optional[Dict[str, Any]]:
    """Drill-down d'un VLAN : ports d'accès, trunks, SVI, interfaces FortiGate, groupes FHRP, endpoints observés."""
    out = _assemble(site)
    if out is None:
        return None
    row = next((v for v in out["vlans"] if v["id"] == str(vlan)), None)
    if row is None:
        return None
    parsed = out["_ctx"]["parsed"]
    mac_attach = out["_ctx"]["mac_attach"]
    ip_by_mac = {}
    for p in parsed.values():
        for a in p["arp"]:
            if not a.get("local"):
                ip_by_mac.setdefault(a["mac"], a["ip"])
    seen, endpoints = set(), []
    for host, p in parsed.items():
        for m in p["mac"]:
            if m["type"] != "DYNAMIC" or str(m["vlan"]) != str(vlan) or m["mac"] in seen:
                continue
            seen.add(m["mac"])
            att = mac_attach.get(m["mac"])
            endpoints.append({"mac": m["mac"], "ip": ip_by_mac.get(m["mac"]),
                              "device": att[0] if att else host, "port": att[1] if att else m["port"],
                              "evidence": evidence("inferred", "mac_arp", None, 0.6 if (att and att[2] == 1) else 0.4,
                                                   "MAC apprise sur ce port ; IP via ARP de la flotte" if ip_by_mac.get(m["mac"])
                                                   else "MAC apprise sur ce port ; IP inconnue (aucune entrée ARP)")})
    endpoints.sort(key=lambda e: (e["ip"] is None, e["ip"] or "", e["mac"]))
    return {"site": site, "vlan": row, **out["_vlan_detail"].get(str(vlan), {}),
            "endpoints": endpoints[:200], "endpoints_total": len(endpoints)}
