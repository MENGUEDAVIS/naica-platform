"""
Évidence — l'unique façon de dire « NAICA sait ceci ».

    evidence = {state, source, observed_at, confidence, detail}

    state       confirmed  observé par un protocole / une commande / une API lors d'une collecte
                inferred   déduit d'indices (ARP+MAC, même sous-réseau, même n° de VLAN…)
                declared   affirmé par la configuration, l'inventaire ou un humain, non observé en fonctionnement
                unknown    aucune preuve
    source      voir SOURCES
    observed_at horodatage de la collecte à l'origine du fait (null si non applicable)
    confidence  0..1 (null si non applicable)
    detail      phrase lisible expliquant la preuve

Garde-fou structurel : « confirmed » n'est accordé qu'à une source d'observation. Un fait issu
de l'inventaire, d'une saisie manuelle ou sans source est automatiquement rétrogradé — aucun
code appelant ne peut fabriquer de certitude à partir de rôles compatibles.
"""

import os
from datetime import datetime
from typing import Any, Dict, Optional

STATES = ("confirmed", "inferred", "declared", "unknown")

# Sources d'observation (peuvent fonder un état « confirmed »)
OBSERVED_SOURCES = frozenset({
    "cdp", "lldp", "cdp+lldp",
    "running-config",                      # attribut de configuration de l'équipement lui-même
    "show_trunk", "show_vlan", "show_etherchannel", "show_standby", "show_vrrp", "show_ip_route",
    "arp", "mac",
    "fortigate_api",
    # Infrastructure Assurance v4 : sorties show / API lues en lecture seule
    "show_version", "show_inventory", "show_module", "show_switch", "show_license", "show_ip_ssh",
    "show_lacp", "show_vrf", "show_ospf", "show_bgp", "show_ip_interface", "lldp_snmp",
    "dhcp_windows", "dhcp_fortigate", "fortigate_lldp", "fortigate_arp", "fortigate_interface_mac",
})
# Sources composites déduites : plafonnées à « inferred »
INFERRED_SOURCES = frozenset({"mac_arp", "subnet_match", "vlan_id_match", "probe_guess", "naica_heuristic",
                              "mac_subnet_fusion", "advisory_text_rule"})
# Sources déclaratives : plafonnées à « declared »
DECLARED_SOURCES = frozenset({"inventory", "manual", "ipam"})
LEGACY_SOURCES = frozenset({"fortigate"})   # ancien libellé (WAN) = fortigate_api

SOURCES = OBSERVED_SOURCES | INFERRED_SOURCES | DECLARED_SOURCES | LEGACY_SOURCES | {"none"}


def evidence(state: str, source: str = "none", observed_at: Optional[str] = None,
             confidence: Optional[float] = None, detail: Optional[str] = None,
             stale: Optional[bool] = None) -> Dict[str, Any]:
    """Fabrique une évidence en appliquant les plafonds par source (voir en-tête)."""
    if state not in STATES:
        state = "unknown"
    if state == "confirmed":
        if source in DECLARED_SOURCES:
            state = "declared"
        elif source in INFERRED_SOURCES:
            state = "inferred"
        elif source not in OBSERVED_SOURCES and source not in LEGACY_SOURCES:
            state = "unknown" if source == "none" else "inferred"
    if stale is None:
        stale = bool(observed_at and (age_hours(observed_at) or 0) > 48.0)
    out: Dict[str, Any] = {"state": state, "source": source, "observed_at": observed_at,
                           "confidence": confidence, "detail": detail}
    if stale:
        out["stale"] = True
    return out


UNKNOWN_EVIDENCE = evidence("unknown")


def is_certain(ev: Optional[Dict[str, Any]]) -> bool:
    """Seul un état « confirmed » peut être présenté comme un fait."""
    return bool(ev) and ev.get("state") == "confirmed"


def weakest(*evs: Dict[str, Any]) -> str:
    """État le plus faible d'un ensemble de preuves (une chaîne vaut son maillon le plus faible)."""
    order = {"unknown": 0, "declared": 1, "inferred": 2, "confirmed": 3}
    states = [e.get("state", "unknown") for e in evs if e is not None]
    return min(states, key=lambda s: order.get(s, 0)) if states else "unknown"


_TS = "%Y-%m-%d %H:%M:%S"


def parse_ts(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    for fmt in (_TS, "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(str(ts)[:19], fmt)
        except ValueError:
            continue
    return None


def get_now() -> datetime:
    env = os.environ.get("NAICA_NOW")
    if env:
        try:
            return datetime.fromisoformat(env)
        except Exception:
            pass
    return datetime.now()


def age_hours(ts: Optional[str], now: Optional[datetime] = None) -> Optional[float]:
    t = parse_ts(ts)
    if t is None:
        return None
    ref = now or get_now()
    return max(0.0, (ref - t).total_seconds() / 3600.0)
