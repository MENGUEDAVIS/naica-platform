"""
NAICA — Corrélation d'incidents (visibilité opérationnelle DSI).

Répond au cinquième constat de l'audit : lorsqu'un site tombe, la DSI ne peut pas
discriminer, depuis le siège, l'origine de la panne. Ce module croise :
  - l'état de joignabilité interne (collecte NAICA : devices.is_reachable) ;
  - les pannes en cours côté OpenNMS (liens WAN) ;
  - la topologie (rôles cœur/distribution/firewall, rattachements),

pour produire, par site, un diagnostic hiérarchisé : « Site X isolé / cœur injoignable /
équipements d'accès down », la liste des équipements impactés et l'action prioritaire.
"""

from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple

from naica.database import db
from naica.status import classify_reachability, summarize_fleet

# Sévérité par type d'incident
_KIND = {
    "site_isolated": {
        "severity": "CRITIQUE",
        "action": "Site entièrement hors ligne (aucun ping ne répond) — vérifier en priorité le lien WAN et l'équipement de tête (firewall/cœur).",
    },
    "core_down": {
        "severity": "HAUTE",
        "action": "Équipement cœur/distribution hors ligne — risque d'isolement d'une partie du site ; vérifier alimentation et uplink.",
    },
    "access_down": {
        "severity": "MOYENNE",
        "action": "Équipements d'accès hors ligne — vérifier ports, câbles et alimentation (PoE) côté armoire.",
    },
    "mgt_unreachable": {
        "severity": "MOYENNE",
        "action": "Équipements en ligne (répondent au ping) mais console SSH/Telnet injoignable — vérifier identifiants, mot de passe enable, lignes VTY ou pivot.",
    },
}

_CORE_ROLES = {"core", "distribution", "firewall"}


def _opennms_down() -> Dict[str, Dict]:
    """Détail des pannes OpenNMS en cours, indexé par label et IP (tolérant aux pannes)."""
    out: Dict[str, Dict] = {}
    try:
        # Cache (TTL 5 min) : ne jamais payer le timeout OpenNMS plein dans la requête.
        from naica.analyze.line_weather import get_cached_weather
        weather = get_cached_weather()
        for l in weather.get("links", []):
            if l.get("status") == "DOWN":
                detail = {"service": l.get("service", ""), "since": l.get("since", "")}
                if l.get("node"):
                    out[str(l["node"]).lower()] = detail
                if l.get("ip"):
                    out[str(l["ip"])] = detail
    except Exception:
        pass
    return out


def classify_site(devs: List[Dict]) -> Tuple[Optional[str], List[Dict], List[Dict]]:
    """Type d'incident d'un site à partir de l'état ping/console de ses équipements.
    Retourne (kind | None, hors_ligne ping, console fermée alors que le ping répond).
    Fonction pure, partagée avec la cartographie. NULL suit classify_reachability
    (défaut du schéma : en ligne et joignable)."""
    flagged = [(d, classify_reachability(d)) for d in devs]
    # Tri-état : seul un échec ENREGISTRÉ (False) est une panne ; None = inconnu, ni panne ni sain.
    offline = [d for d, (online, _reach, _status) in flagged if online is False]
    unreachable = [d for d, (online, reach, _status) in flagged if online is True and reach is False]
    if not offline and not unreachable:
        return None, offline, unreachable
    cores_offline = [d for d in offline if (d.get("role") or "") in _CORE_ROLES]
    cores_unreachable = [d for d in unreachable if (d.get("role") or "") in _CORE_ROLES]
    if len(offline) == len(devs) and devs:
        kind = "site_isolated"
    elif cores_offline:
        kind = "core_down"
    elif offline:
        kind = "access_down"
    elif cores_unreachable or unreachable:
        kind = "mgt_unreachable"
    else:
        kind = "access_down"
    return kind, offline, unreachable


def incident_severity(kind: str) -> str:
    return _KIND[kind]["severity"]


def correlate_incidents() -> Dict[str, Any]:
    """Construit la liste hiérarchisée des incidents par site."""
    devices = db.enrich_firewall_measurements(db.list_devices())
    onms_down = _opennms_down()

    by_site: Dict[str, List[Dict]] = {}
    for d in devices:
        by_site.setdefault(d.get("site") or "Inconnu", []).append(d)

    incidents: List[Dict[str, Any]] = []
    for site, devs in by_site.items():
        kind, offline, console_down = classify_site(devs)
        if kind is None:
            continue
        total = len(devs)
        n_offline = len(offline)
        n_console = len(console_down)
        cores_offline = [d for d in offline if (d.get("role") or "") in _CORE_ROLES]
        flags = {d["id"]: classify_reachability(d) for d in devs}

        # Cause WAN éventuelle (corrélation OpenNMS)
        wan = None
        for d in devs:
            hit = onms_down.get((d.get("hostname") or "").lower()) or onms_down.get(d.get("ip"))
            if hit:
                wan = {"hostname": d.get("hostname"), "ip": d.get("ip"), **hit}
                break

        meta = _KIND[kind]
        impacted = offline + console_down
        incidents.append({
            "site": site,
            "kind": kind,
            "severity": meta["severity"],
            "action": meta["action"],
            "total": total,
            "offline": n_offline,
            "console_down": n_console,
            # Impactés = ping KO ou console fermée. « Hors ligne » reste le ping seul.
            "unreachable": n_offline + n_console,
            "cores_down": [d["hostname"] for d in cores_offline],
            "impacted": sorted(
                [{"hostname": d["hostname"], "ip": d.get("ip"), "role": d.get("role"),
                  "status": flags[d["id"]][2]}
                 for d in impacted],
                key=lambda x: (x["role"] != "core", x["hostname"]),
            ),
            "wan_cause": wan,
        })

    order = {"CRITIQUE": 0, "HAUTE": 1, "MOYENNE": 2}
    incidents.sort(key=lambda i: (order.get(i["severity"], 3), -i["unreachable"]))

    fleet = summarize_fleet(devices)
    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "incidents": incidents,
        # Couverture de la mesure : « aucun incident » n'a de sens que sur les équipements mesurés.
        "reachability": {
            "total": fleet["total"], "up": fleet["up"], "down": fleet["down"],
            "unknown": fleet["unknown"], "stale": fleet["stale"],
            "all_measured": fleet["unknown"] == 0 and fleet["total"] > 0,
        },
        "summary": {
            "sites_impacted": len(incidents),
            "sites_isolated": sum(1 for i in incidents if i["kind"] == "site_isolated"),
            "devices_down": sum(i["offline"] for i in incidents),
            "devices_console_down": sum(i["console_down"] for i in incidents),
            "wan_outages": len(set(v.get("since", "") for v in onms_down.values())) if onms_down else 0,
        },
    }
