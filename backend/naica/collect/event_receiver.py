"""
NAICA — Collecteur Temps Réel Syslog & SNMP Traps (Event-Driven NOC).

Fournit :
- La table SQLite `realtime_network_events` et son initialisation idempotente.
- Les règles de classification Cisco IOS & FortiGate (`REALTIME_RULES`).
- Le parsing Syslog RFC3164 / RFC5424 avec enrichissement automatique depuis `devices`.
- Le parsing SNMP Traps standards (linkDown, linkUp, coldStart, bgpBackwardTransition, entConfigChange).
- L'ingestion unifiée, les requêtes filtrées et la synthèse temps réel.
- Un écouteur UDP Syslog non-bloquant avec repli gracieux si le port est occupé ou restreint.
"""

from __future__ import annotations

import json
import logging
import re
import socket
import threading
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from naica.database import db

logger = logging.getLogger("naica.event_receiver")

# ---------------------------------------------------------------------------
# Constantes & Règles de classification (Cisco IOS & FortiGate)
# ---------------------------------------------------------------------------

VALID_PROTOCOLS = ("SYSLOG", "SNMP_TRAP")
VALID_SEVERITIES = ("CRITICAL", "HIGH", "WARNING", "INFO")
VALID_CATEGORIES = (
    "LINK_FLAP",
    "STP_LOOP",
    "DHCP_ROGUE",
    "AUTH_ATTACK",
    "ROUTING_BGP_HSRP",
    "IPSEC_VPN",
    "SYSTEM",
)

_SEVERITY_RANK: Dict[str, int] = {
    "INFO": 1,
    "WARNING": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# Mapping facilités RFC3164 / RFC5424
SYSLOG_FACILITIES: Dict[int, str] = {
    0: "kern",
    1: "user",
    2: "mail",
    3: "daemon",
    4: "auth",
    5: "syslog",
    6: "lpr",
    7: "news",
    8: "uucp",
    9: "cron",
    10: "authpriv",
    11: "ftp",
    12: "ntp",
    13: "audit",
    14: "alert",
    15: "clock",
    16: "local0",
    17: "local1",
    18: "local2",
    19: "local3",
    20: "local4",
    21: "local5",
    22: "local6",
    23: "local7",
}

# Règles intégrées de détection temps réel (Cisco IOS & FortiGate)
REALTIME_RULES: List[Dict[str, Any]] = [
    {
        "id": "RULE_STP_LOOP",
        "name": "Boucle Spanning-Tree / BPDU Guard / Root Guard",
        "category": "STP_LOOP",
        "severity": "CRITICAL",
        "vendor": "Cisco IOS",
        "patterns": [
            r"%SPANTREE-2-BLOCK_BPDUGUARD",
            r"%SPANTREE-2-ROOTGUARD_BLOCK",
            r"bpduguard",
            r"rootguard_block",
        ],
        "description": "Détection de mise en err-disable par BPDU Guard ou blocage Root Guard (risque de boucle L2).",
        "incident_hint": "Vérifier immédiatement le port bloqué : un switch non autorisé ou une boucle de câblage a injecté des BPDU.",
    },
    {
        "id": "RULE_DHCP_ROGUE",
        "name": "Serveur DHCP Rogue / Usurpation DHCP Snooping",
        "category": "DHCP_ROGUE",
        "severity": "CRITICAL",
        "vendor": "Cisco IOS / FortiGate",
        "patterns": [
            r"%DHCP_SNOOPING-5-DHCP_SNOOPING_MATCH_MAC_FAIL",
            r"%DHCP_SNOOPING-\d+-DHCP_SNOOPING_UNTRUSTED_PORT",
            r"rogue\s+dhcp",
        ],
        "description": "Tentative d'attribution DHCP non autorisée ou discordance MAC détectée par DHCP Snooping.",
        "incident_hint": "Isoler le port d'accès source et vérifier la liste des ports trust DHCP Snooping sur le VLAN concerné.",
    },
    {
        "id": "RULE_AUTH_ATTACK",
        "name": "Échecs d'authentification / Brute-force",
        "category": "AUTH_ATTACK",
        "severity": "HIGH",
        "vendor": "Cisco IOS / FortiGate",
        "patterns": [
            r"%SEC_LOGIN-4-LOGIN_FAILED",
            r"failed\s+login",
            r"login\s+failed",
            r"authentication\s+fail",
        ],
        "description": "Tentatives répétées de connexion SSH/Telnet/WebUI échouées sur un équipement d'infrastructure.",
        "incident_hint": "Vérifier l'adresse IP source de la tentative, contrôler les ACL VTY/management et corréler avec les logs SOC.",
    },
    {
        "id": "RULE_ROUTING_BGP_HSRP",
        "name": "Instabilité Routage L3 / Redondance (BGP / HSRP / OSPF)",
        "category": "ROUTING_BGP_HSRP",
        "severity": "HIGH",
        "vendor": "Cisco IOS / FortiGate",
        "patterns": [
            r"%BGP-5-ADJCHANGE",
            r"%HSRP-5-STATECHANGE",
            r"%OSPF-5-ADJCHG",
            r"bgp.*neighbor.*down",
            r"ospf.*full\s+to\s+down",
        ],
        "description": "Perte d'adjacence BGP/OSPF ou bascule d'état HSRP/VRRP impactant le routage inter-sites.",
        "incident_hint": "Contrôler l'état du lien WAN/interco et vérifier la convergence de la table de routage ainsi que le routeur actif HSRP.",
    },
    {
        "id": "RULE_IPSEC_VPN",
        "name": "Chute Tunnel IPsec / VPN / SD-WAN",
        "category": "IPSEC_VPN",
        "severity": "HIGH",
        "vendor": "FortiGate / Cisco IOS",
        "patterns": [
            r"\bipsec\b",
            r"\bphase1\b",
            r"tunnel\s+down",
            r"sd-wan",
        ],
        "description": "Interruption ou renégociation anormale d'un tunnel IPsec Phase 1/2 ou dégradation SLA SD-WAN.",
        "incident_hint": "Vérifier la joignabilité du pair WAN distant, l'état IKE Phase 1/2 et les métriques SLA SD-WAN sur le FortiGate.",
    },
    {
        "id": "RULE_LINK_FLAP",
        "name": "Bascule d'interface / Link Flap",
        "category": "LINK_FLAP",
        "severity": "WARNING",
        "vendor": "Cisco IOS / FortiGate",
        "patterns": [
            r"%LINK-3-UPDOWN",
            r"%LINEPROTO-5-UPDOWN",
            r"link\s+status\s+changed\s+to\s+down",
        ],
        "description": "Changement d'état physique (LINK) ou protocole (LINEPROTO) d'une interface réseau.",
        "incident_hint": "Vérifier le câblage, le module SFP/optique et les compteurs d'erreurs CRC/input sur le port impacté.",
    },
]

# Pré-compilation des regex pour performances temps réel
_COMPILED_RULES: List[Tuple[Dict[str, Any], List[re.Pattern[str]]]] = [
    (rule, [re.compile(pat, re.IGNORECASE) for pat in rule["patterns"]])
    for rule in REALTIME_RULES
]

# Mapping SNMP Traps standards (noms symboliques et OIDs numériques)
SNMP_TRAP_MAP: Dict[str, Dict[str, str]] = {
    "linkdown": {
        "name": "linkDown",
        "oid": "1.3.6.1.6.3.1.1.5.3",
        "category": "LINK_FLAP",
        "severity": "HIGH",
        "mnemonic": "SNMP_LINK_DOWN",
        "incident_hint": "Interface tombée via SNMP Trap linkDown : vérifier l'état physique du lien et l'équipement voisin.",
    },
    "1.3.6.1.6.3.1.1.5.3": {
        "name": "linkDown",
        "oid": "1.3.6.1.6.3.1.1.5.3",
        "category": "LINK_FLAP",
        "severity": "HIGH",
        "mnemonic": "SNMP_LINK_DOWN",
        "incident_hint": "Interface tombée via SNMP Trap linkDown : vérifier l'état physique du lien et l'équipement voisin.",
    },
    "linkup": {
        "name": "linkUp",
        "oid": "1.3.6.1.6.3.1.1.5.4",
        "category": "LINK_FLAP",
        "severity": "INFO",
        "mnemonic": "SNMP_LINK_UP",
        "incident_hint": "Interface remontée via SNMP Trap linkUp : surveiller d'éventuels battements répétés (flapping).",
    },
    "1.3.6.1.6.3.1.1.5.4": {
        "name": "linkUp",
        "oid": "1.3.6.1.6.3.1.1.5.4",
        "category": "LINK_FLAP",
        "severity": "INFO",
        "mnemonic": "SNMP_LINK_UP",
        "incident_hint": "Interface remontée via SNMP Trap linkUp : surveiller d'éventuels battements répétés (flapping).",
    },
    "coldstart": {
        "name": "coldStart",
        "oid": "1.3.6.1.6.3.1.1.5.1",
        "category": "SYSTEM",
        "severity": "HIGH",
        "mnemonic": "SNMP_COLD_START",
        "incident_hint": "Redémarrage à froid détecté (coupure électrique ou crash système) : vérifier l'onduleur et `show version`.",
    },
    "1.3.6.1.6.3.1.1.5.1": {
        "name": "coldStart",
        "oid": "1.3.6.1.6.3.1.1.5.1",
        "category": "SYSTEM",
        "severity": "HIGH",
        "mnemonic": "SNMP_COLD_START",
        "incident_hint": "Redémarrage à froid détecté (coupure électrique ou crash système) : vérifier l'onduleur et `show version`.",
    },
    "warmstart": {
        "name": "warmStart",
        "oid": "1.3.6.1.6.3.1.1.5.2",
        "category": "SYSTEM",
        "severity": "WARNING",
        "mnemonic": "SNMP_WARM_START",
        "incident_hint": "Redémarrage à chaud SNMP détecté : vérifier si une maintenance planifiée est en cours.",
    },
    "1.3.6.1.6.3.1.1.5.2": {
        "name": "warmStart",
        "oid": "1.3.6.1.6.3.1.1.5.2",
        "category": "SYSTEM",
        "severity": "WARNING",
        "mnemonic": "SNMP_WARM_START",
        "incident_hint": "Redémarrage à chaud SNMP détecté : vérifier si une maintenance planifiée est en cours.",
    },
    "bgpbackwardtransition": {
        "name": "bgpBackwardTransition",
        "oid": "1.3.6.1.2.1.15.7.2",
        "category": "ROUTING_BGP_HSRP",
        "severity": "HIGH",
        "mnemonic": "SNMP_BGP_BACKWARD_TRANSITION",
        "incident_hint": "Session BGP passée d'un état supérieur vers un état inférieur : vérifier la connectivité du pair BGP.",
    },
    "1.3.6.1.2.1.15.7.2": {
        "name": "bgpBackwardTransition",
        "oid": "1.3.6.1.2.1.15.7.2",
        "category": "ROUTING_BGP_HSRP",
        "severity": "HIGH",
        "mnemonic": "SNMP_BGP_BACKWARD_TRANSITION",
        "incident_hint": "Session BGP passée d'un état supérieur vers un état inférieur : vérifier la connectivité du pair BGP.",
    },
    "entconfigchange": {
        "name": "entConfigChange",
        "oid": "1.3.6.1.2.1.47.2.0.1",
        "category": "SYSTEM",
        "severity": "WARNING",
        "mnemonic": "SNMP_ENT_CONFIG_CHANGE",
        "incident_hint": "Changement d'entité matérielle ou de configuration détecté : comparer avec le dernier snapshot NAICA.",
    },
    "1.3.6.1.2.1.47.2.0.1": {
        "name": "entConfigChange",
        "oid": "1.3.6.1.2.1.47.2.0.1",
        "category": "SYSTEM",
        "severity": "WARNING",
        "mnemonic": "SNMP_ENT_CONFIG_CHANGE",
        "incident_hint": "Changement d'entité matérielle ou de configuration détecté : comparer avec le dernier snapshot NAICA.",
    },
    "authenticationfailure": {
        "name": "authenticationFailure",
        "oid": "1.3.6.1.6.3.1.1.5.5",
        "category": "AUTH_ATTACK",
        "severity": "HIGH",
        "mnemonic": "SNMP_AUTH_FAILURE",
        "incident_hint": "Échec d'authentification SNMP (communauté/SNMPv3 invalide) : vérifier la source de la requête.",
    },
    "1.3.6.1.6.3.1.1.5.5": {
        "name": "authenticationFailure",
        "oid": "1.3.6.1.6.3.1.1.5.5",
        "category": "AUTH_ATTACK",
        "severity": "HIGH",
        "mnemonic": "SNMP_AUTH_FAILURE",
        "incident_hint": "Échec d'authentification SNMP (communauté/SNMPv3 invalide) : vérifier la source de la requête.",
    },
}

# Regex Syslog
_RE_PRI = re.compile(r"^<(\d{1,3})>(.*)$", re.DOTALL)
_RE_RFC5424 = re.compile(
    r"^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:-|(\[.*?\]))\s*(.*)$",
    re.DOTALL,
)
_RE_RFC3164 = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([A-Za-z0-9._-]+)\s+(.*)$",
    re.DOTALL,
)
_RE_CISCO_MNEMONIC = re.compile(r"%([A-Z0-9_]+-\d+-[A-Z0-9_]+)")
_RE_FORTI_LOGID = re.compile(r'\blogid="([^"]+)"')
_RE_FORTI_SUBTYPE = re.compile(r'\bsubtype="([^"]+)"')

# État de l'écouteur UDP optionnel
_listener_lock = threading.Lock()
_listener_state: Dict[str, Any] = {
    "active": False,
    "host": None,
    "port": None,
    "error": None,
    "started_at": None,
    "packets_received": 0,
}
_listener_stop_event: Optional[threading.Event] = None
_listener_socket: Optional[socket.socket] = None
_listener_thread: Optional[threading.Thread] = None


# ---------------------------------------------------------------------------
# Helpers temps & base de données
# ---------------------------------------------------------------------------

def _now_str() -> str:
    """Horodatage local naïf canonique NAICA (YYYY-MM-DD HH:MM:SS)."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _since_hours_str(hours: int = 24) -> str:
    return (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")


def _max_severity(sev_a: str, sev_b: str) -> str:
    a = sev_a if sev_a in _SEVERITY_RANK else "INFO"
    b = sev_b if sev_b in _SEVERITY_RANK else "INFO"
    return a if _SEVERITY_RANK[a] >= _SEVERITY_RANK[b] else b


def _syslog_sev_to_naica(syslog_sev: int) -> str:
    """Convertit la sévérité Syslog RFC (0=emerg .. 7=debug) en sévérité NAICA."""
    if syslog_sev <= 2:
        return "CRITICAL"
    if syslog_sev == 3:
        return "HIGH"
    if syslog_sev == 4:
        return "WARNING"
    return "INFO"


def ensure_realtime_events_table(conn=None) -> None:
    """Crée la table `realtime_network_events` et ses index si nécessaire."""
    ddl = """
    CREATE TABLE IF NOT EXISTS realtime_network_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        received_at TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        device_hostname TEXT,
        site TEXT,
        protocol TEXT NOT NULL,
        facility TEXT,
        severity TEXT NOT NULL,
        category TEXT NOT NULL,
        mnemonic TEXT,
        message TEXT NOT NULL,
        correlated_incident_hint TEXT,
        raw_payload TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_rne_received_at ON realtime_network_events(received_at DESC);
    CREATE INDEX IF NOT EXISTS idx_rne_severity ON realtime_network_events(severity);
    CREATE INDEX IF NOT EXISTS idx_rne_category ON realtime_network_events(category);
    CREATE INDEX IF NOT EXISTS idx_rne_site ON realtime_network_events(site);
    """
    if conn is not None:
        conn.executescript(ddl)
        return
    with db.get_conn() as c:
        c.executescript(ddl)


def _resolve_device_by_ip(source_ip: str) -> Tuple[Optional[str], Optional[str]]:
    """Résout `source_ip` contre la table `devices` pour enrichir hostname et site."""
    ip_clean = (source_ip or "").strip()
    if not ip_clean:
        return None, None
    try:
        with db.get_conn() as conn:
            row = conn.execute(
                "SELECT hostname, site FROM devices WHERE ip = ? LIMIT 1",
                (ip_clean,),
            ).fetchone()
            if row:
                return row["hostname"], row["site"]
    except Exception as exc:
        logger.debug("Résolution device échouée pour %s: %s", ip_clean, exc)
    return None, None


def _resolve_device_id_by_ip(source_ip: str) -> Optional[int]:
    """Résout l'identifiant SQLite `devices.id` à partir de `source_ip`."""
    ip_clean = (source_ip or "").strip()
    if not ip_clean:
        return None
    try:
        with db.get_conn() as conn:
            row = conn.execute(
                "SELECT id FROM devices WHERE ip = ? LIMIT 1",
                (ip_clean,),
            ).fetchone()
            if row:
                return int(row["id"])
    except Exception as exc:
        logger.debug("Résolution device_id échouée pour %s: %s", ip_clean, exc)
    return None


def _classify_text(text: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Applique `REALTIME_RULES` sur le texte et retourne (category, rule_severity, incident_hint)."""
    for rule, patterns in _COMPILED_RULES:
        for pat in patterns:
            if pat.search(text):
                return rule["category"], rule["severity"], rule["incident_hint"]
    return "SYSTEM", None, None


def get_realtime_rules() -> List[Dict[str, Any]]:
    """Retourne le catalogue sérialisable des règles de classification temps réel."""
    return [dict(r) for r in REALTIME_RULES]


# ---------------------------------------------------------------------------
# Parsing Syslog & SNMP Traps
# ---------------------------------------------------------------------------

def parse_syslog_message(raw_text: str, source_ip: str) -> Dict[str, Any]:
    """
    Parse un message Syslog RFC3164 ou RFC5424 (Cisco IOS / FortiGate / générique).

    Extrait :
    - Priorité `<PRI>` -> `facility` et sévérité RFC
    - Mnemonic Cisco (`%FACILITY-SEV-MNEMONIC`) ou identifiant FortiGate
    - Classification (`category`, `severity`, `correlated_incident_hint`) via `REALTIME_RULES`
    - Enrichissement `device_hostname` et `site` via la table `devices`
    """
    raw = (raw_text or "").strip()
    ip_clean = (source_ip or "0.0.0.0").strip()

    facility: Optional[str] = None
    pri_severity: Optional[str] = None
    body = raw
    parsed_host: Optional[str] = None

    m_pri = _RE_PRI.match(raw)
    if m_pri:
        pri = int(m_pri.group(1))
        fac_code = pri // 8
        sev_code = pri % 8
        facility = SYSLOG_FACILITIES.get(fac_code, f"facility{fac_code}")
        pri_severity = _syslog_sev_to_naica(sev_code)
        body = m_pri.group(2).strip()

    # Essai RFC5424 puis RFC3164
    m_5424 = _RE_RFC5424.match(body)
    if m_5424:
        host_tok = m_5424.group(3)
        if host_tok and host_tok != "-":
            parsed_host = host_tok
        msg_part = (m_5424.group(8) or "").strip()
        if msg_part:
            body = msg_part
    else:
        m_3164 = _RE_RFC3164.match(body)
        if m_3164:
            host_tok = m_3164.group(1)
            if host_tok and not host_tok.startswith("%"):
                parsed_host = host_tok
            body = m_3164.group(2).strip()

    # Extraction du mnemonic
    mnemonic: Optional[str] = None
    m_cisco = _RE_CISCO_MNEMONIC.search(raw)
    if m_cisco:
        mnemonic = f"%{m_cisco.group(1)}"
    else:
        m_flog = _RE_FORTI_LOGID.search(raw)
        m_fsub = _RE_FORTI_SUBTYPE.search(raw)
        if m_fsub and m_flog:
            mnemonic = f"FG-{m_fsub.group(1).upper()}-{m_flog.group(1)}"
        elif m_fsub:
            mnemonic = f"FG-{m_fsub.group(1).upper()}"
        elif m_flog:
            mnemonic = f"FG-{m_flog.group(1)}"

    # Classification par règles
    category, rule_sev, incident_hint = _classify_text(raw)

    # Calcul de la sévérité finale
    if rule_sev and pri_severity:
        severity = _max_severity(rule_sev, pri_severity)
    elif rule_sev:
        severity = rule_sev
    elif pri_severity:
        severity = pri_severity
    else:
        severity = "INFO"

    # Enrichissement via inventaire `devices`
    db_hostname, db_site = _resolve_device_by_ip(ip_clean)
    device_hostname = db_hostname or parsed_host
    site = db_site

    return {
        "received_at": _now_str(),
        "source_ip": ip_clean,
        "device_hostname": device_hostname,
        "site": site,
        "protocol": "SYSLOG",
        "facility": facility or "local7",
        "severity": severity,
        "category": category,
        "mnemonic": mnemonic,
        "message": body or raw,
        "correlated_incident_hint": incident_hint,
        "raw_payload": raw,
    }


def parse_snmp_trap(
    oid: str,
    varbinds: Any,
    source_ip: str,
) -> Dict[str, Any]:
    """
    Parse un SNMP Trap (OID symbolique ou numérique + varbinds) vers le modèle unifié.

    Prend en charge les traps standards :
    `linkDown`, `linkUp`, `coldStart`, `warmStart`, `bgpBackwardTransition`,
    `entConfigChange`, `authenticationFailure`.
    """
    oid_clean = (oid or "").strip().lstrip(".")
    ip_clean = (source_ip or "0.0.0.0").strip()

    # Normalisation des varbinds
    if isinstance(varbinds, dict):
        vb_text = ", ".join(f"{k}={v}" for k, v in varbinds.items())
        raw_payload = json.dumps({"oid": oid_clean, "varbinds": varbinds}, ensure_ascii=False)
    elif isinstance(varbinds, (list, tuple)):
        vb_text = ", ".join(str(x) for x in varbinds)
        raw_payload = json.dumps({"oid": oid_clean, "varbinds": list(varbinds)}, ensure_ascii=False)
    else:
        vb_text = str(varbinds or "").strip()
        raw_payload = json.dumps({"oid": oid_clean, "varbinds": vb_text}, ensure_ascii=False)

    lookup_key = oid_clean.lower()
    # Supporte aussi les OIDs suffixés ou préfixés (ex: IF-MIB::linkDown)
    if "::" in lookup_key:
        lookup_key = lookup_key.split("::", 1)[1]

    trap_meta = SNMP_TRAP_MAP.get(lookup_key)
    if trap_meta:
        category = trap_meta["category"]
        severity = trap_meta["severity"]
        mnemonic = trap_meta["mnemonic"]
        incident_hint = trap_meta["incident_hint"]
        trap_label = trap_meta["name"]
    else:
        # Tentative de classification sur le texte OID + varbinds
        combined = f"{oid_clean} {vb_text}"
        category, rule_sev, incident_hint = _classify_text(combined)
        severity = rule_sev or "INFO"
        mnemonic = f"SNMP_TRAP_{oid_clean[:32]}" if oid_clean else "SNMP_TRAP_UNKNOWN"
        trap_label = oid_clean or "unknownTrap"

    message = f"SNMP Trap {trap_label}" + (f" ({vb_text})" if vb_text else "")

    db_hostname, db_site = _resolve_device_by_ip(ip_clean)

    return {
        "received_at": _now_str(),
        "source_ip": ip_clean,
        "device_hostname": db_hostname,
        "site": db_site,
        "protocol": "SNMP_TRAP",
        "facility": "snmp",
        "severity": severity,
        "category": category,
        "mnemonic": mnemonic,
        "message": message,
        "correlated_incident_hint": incident_hint,
        "raw_payload": raw_payload,
    }


# ---------------------------------------------------------------------------
# Ingestion & Requêtes SQLite
# ---------------------------------------------------------------------------

def ingest_event(
    protocol: str,
    raw_message: str,
    source_ip: str,
    oid: Optional[str] = None,
    varbinds: Any = None,
) -> Dict[str, Any]:
    """
    Parse un événement Syslog ou SNMP Trap, le persiste dans `realtime_network_events`
    et retourne l'enregistrement sauvegardé (avec son `id`).
    """
    proto = (protocol or "SYSLOG").strip().upper()
    if proto not in VALID_PROTOCOLS:
        raise ValueError(f"Protocole non supporté: {protocol!r}. Attendu: {VALID_PROTOCOLS}")

    ensure_realtime_events_table()

    if proto == "SNMP_TRAP":
        vb = varbinds if varbinds is not None else raw_message
        event = parse_snmp_trap(oid or "unknown", vb, source_ip)
    else:
        event = parse_syslog_message(raw_message, source_ip)

    escalated_alert_id: Optional[int] = None
    if event["severity"] == "CRITICAL":
        try:
            device_id = _resolve_device_id_by_ip(event["source_ip"])
            category = event["category"]
            mnemonic = event.get("mnemonic") or category
            target_label = event.get("device_hostname") or event["source_ip"]
            title = f"[{category}] {mnemonic} sur {target_label}"
            escalated_alert_id = db.insert_alert(
                device_id=device_id,
                alert_type="realtime_syslog",
                severity="CRITICAL",
                title=title,
                description=event["message"],
                remediation=event.get("correlated_incident_hint") or "",
            )
            if escalated_alert_id is not None:
                base_hint = (event.get("correlated_incident_hint") or "").strip()
                escalation_note = f"Alerte #{escalated_alert_id} créée automatiquement"
                event["correlated_incident_hint"] = (
                    f"{base_hint} — {escalation_note}" if base_hint else escalation_note
                )
        except Exception as exc:
            logger.warning("Escalade automatique d'alerte échouée pour %s: %s", event["source_ip"], exc)

    with db.get_conn() as conn:
        ensure_realtime_events_table(conn)
        cur = conn.execute(
            """
            INSERT INTO realtime_network_events (
                received_at, source_ip, device_hostname, site, protocol,
                facility, severity, category, mnemonic, message,
                correlated_incident_hint, raw_payload
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["received_at"],
                event["source_ip"],
                event["device_hostname"],
                event["site"],
                event["protocol"],
                event["facility"],
                event["severity"],
                event["category"],
                event["mnemonic"],
                event["message"],
                event["correlated_incident_hint"],
                event["raw_payload"],
            ),
        )
        event_id = cur.lastrowid

    saved = dict(event)
    saved["id"] = event_id
    saved["escalated_alert_id"] = escalated_alert_id
    return saved


def _events_table_exists() -> bool:
    """Les lectures ne créent aucune table : sans événement reçu, il n'y a rien à lire."""
    with db.get_conn() as conn:
        return db.table_exists(conn, "realtime_network_events")


def get_realtime_events(
    limit: int = 100,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    site: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Retourne les événements temps réel filtrés, les plus récents d'abord."""
    if not _events_table_exists():
        return []
    safe_limit = max(1, min(int(limit or 100), 1000))

    clauses: List[str] = []
    params: List[Any] = []

    if severity and severity.strip().upper() != "ALL":
        clauses.append("severity = ?")
        params.append(severity.strip().upper())
    if category and category.strip().upper() != "ALL":
        clauses.append("category = ?")
        params.append(category.strip().upper())
    if site and site.strip().upper() != "ALL":
        clauses.append("LOWER(COALESCE(site, '')) = LOWER(?)")
        params.append(site.strip())

    where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = f"""
        SELECT id, received_at, source_ip, device_hostname, site, protocol,
               facility, severity, category, mnemonic, message,
               correlated_incident_hint, raw_payload
        FROM realtime_network_events
        {where_sql}
        ORDER BY received_at DESC, id DESC
        LIMIT ?
    """
    params.append(safe_limit)

    with db.get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def get_realtime_summary() -> Dict[str, Any]:
    """
    Synthèse temps réel :
    - Compteurs par sévérité et par catégorie
    - Volume sur les dernières 24h
    - Statut de l'écouteur (`UDP 514 / UDP 162`)
    - Catalogue des règles de classification actives
    """
    total_events = last_24h_count = 0
    since_24h = _since_hours_str(24)

    by_severity: Dict[str, int] = {s: 0 for s in VALID_SEVERITIES}
    by_category: Dict[str, int] = {c: 0 for c in VALID_CATEGORIES}
    by_protocol: Dict[str, int] = {p: 0 for p in VALID_PROTOCOLS}
    top_sources: List[Dict[str, Any]] = []

    if _events_table_exists():      # lecture seule : sans événement reçu, les compteurs restent à zéro
        with db.get_conn() as conn:
            total_events = conn.execute(
                "SELECT COUNT(*) FROM realtime_network_events"
            ).fetchone()[0]

            last_24h_count = conn.execute(
                "SELECT COUNT(*) FROM realtime_network_events WHERE received_at >= ?",
                (since_24h,),
            ).fetchone()[0]

            for row in conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM realtime_network_events GROUP BY severity"
            ).fetchall():
                sev = row["severity"]
                if sev in by_severity:
                    by_severity[sev] = row["cnt"]
                else:
                    by_severity[sev] = row["cnt"]

            for row in conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM realtime_network_events GROUP BY category"
            ).fetchall():
                cat = row["category"]
                by_category[cat] = row["cnt"]

            for row in conn.execute(
                "SELECT protocol, COUNT(*) AS cnt FROM realtime_network_events GROUP BY protocol"
            ).fetchall():
                proto = row["protocol"]
                by_protocol[proto] = row["cnt"]

            for row in conn.execute(
                """
                SELECT source_ip, COALESCE(device_hostname, source_ip) AS label,
                       site, COUNT(*) AS cnt
                FROM realtime_network_events
                GROUP BY source_ip, device_hostname, site
                ORDER BY cnt DESC
                LIMIT 5
                """
            ).fetchall():
                top_sources.append(dict(row))

    with _listener_lock:
        listener_snapshot = dict(_listener_state)

    listener_status = get_listener_status()
    rules = get_realtime_rules()

    return {
        "total_events": total_events,
        "last_24h_count": last_24h_count,
        "by_severity": by_severity,
        "by_category": by_category,
        "by_protocol": by_protocol,
        "top_sources": top_sources,
        "listener": {
            "ports": "UDP 514 / UDP 162",
            "syslog_udp_active": bool(listener_snapshot["active"]),
            "syslog_host": listener_snapshot["host"] or "0.0.0.0",
            "syslog_port": listener_snapshot["port"] or 5140,
            "snmp_trap_port": 162,
            "packets_received": listener_snapshot["packets_received"],
            "started_at": listener_snapshot["started_at"],
            "error": listener_snapshot["error"],
            "ingestion_api": "/api/v1/events/realtime/ingest",
        },
        "listener_status": listener_status,
        "rules": rules,
        "rules_count": len(rules),
    }


# ---------------------------------------------------------------------------
# Écouteur UDP Syslog optionnel non-bloquant
# ---------------------------------------------------------------------------

def get_listener_status() -> Dict[str, Any]:
    """Retourne l'état structuré de l'écouteur Syslog UDP / SNMP Trap."""
    with _listener_lock:
        return {
            "syslog_running": bool(_listener_state["active"]),
            "syslog_host": _listener_state["host"] or "0.0.0.0",
            "syslog_port": int(_listener_state["port"]) if _listener_state["port"] is not None else 5140,
            "trap_port": 162,
            "last_error": _listener_state["error"],
        }

def start_udp_syslog_listener(host: str = "0.0.0.0", port: int = 5140) -> Dict[str, Any]:
    """
    Démarre un écouteur UDP Syslog dans un thread daemon non-bloquant.

    Repli gracieux si le port est occupé ou si les droits sont insuffisants
    (ne lève jamais d'exception fatale).
    """
    global _listener_stop_event, _listener_socket, _listener_thread

    with _listener_lock:
        if _listener_state["active"]:
            return {
                "started": True,
                "already_running": True,
                "host": _listener_state["host"],
                "port": _listener_state["port"],
            }

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
        except OSError as exc:
            sock.close()
            _listener_state.update(
                {
                    "active": False,
                    "host": host,
                    "port": port,
                    "error": str(exc),
                }
            )
            logger.warning("Écouteur UDP Syslog non démarré sur %s:%s (%s)", host, port, exc)
            return {
                "started": False,
                "host": host,
                "port": port,
                "error": str(exc),
            }

        bound_port = sock.getsockname()[1]
        sock.settimeout(0.5)
        stop_ev = threading.Event()
        _listener_stop_event = stop_ev
        _listener_socket = sock

        def _loop() -> None:
            while not stop_ev.is_set():
                try:
                    data, addr = sock.recvfrom(8192)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    text = data.decode("utf-8", errors="replace").strip()
                    if text:
                        ingest_event("SYSLOG", text, addr[0])
                        with _listener_lock:
                            _listener_state["packets_received"] += 1
                except Exception as exc:
                    logger.debug("Erreur ingestion paquet Syslog depuis %s: %s", addr, exc)

        t = threading.Thread(target=_loop, name="naica-syslog-udp", daemon=True)
        t.start()
        _listener_thread = t
        _listener_state.update(
            {
                "active": True,
                "host": host,
                "port": bound_port,
                "error": None,
                "started_at": _now_str(),
            }
        )
        return {
            "started": True,
            "host": host,
            "port": bound_port,
        }


def stop_udp_syslog_listener() -> None:
    """Arrête proprement l'écouteur UDP Syslog s'il est actif."""
    global _listener_stop_event, _listener_socket, _listener_thread

    with _listener_lock:
        if _listener_stop_event is not None:
            _listener_stop_event.set()
        if _listener_socket is not None:
            try:
                _listener_socket.close()
            except OSError:
                pass
            _listener_socket = None
        thread = _listener_thread
        _listener_thread = None
        _listener_stop_event = None
        _listener_state["active"] = False

    if thread is not None and thread.is_alive():
        thread.join(timeout=2.0)
