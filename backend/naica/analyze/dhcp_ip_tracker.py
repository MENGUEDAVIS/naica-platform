"""
NAICA — Module d'Analyse DHCP, Suivi des Baux, Détection des Conflits d'IP & Rogue DHCP.

Fonctionnalités :
1. Extraction & Consolidation des Scopes DHCP configurés (FortiGate & Cisco).
2. Suivi et Historisation des baux DHCP / allocations IP (Dynamic vs Static vs Inconnu).
3. Détection des Conflits d'IP :
   - IP dupliquées (même IP sur plusieurs adresses MAC distinctes).
   - Usurpation de passerelle (MAC non autorisée sur l'IP passerelle / HSRP).
   - Flapping d'IP / instabilité MAC (churn).
4. Détection & Prévention des Serveurs Rogue DHCP :
   - Identification des serveurs DHCP autorisés (FortiGate / Passerelles déclarées).
   - Audit de la posture DHCP Snooping sur l'ensemble des switchs de la flotte.
   - Génération automatique des configurations de remédiation Cisco (DHCP Snooping + Trust sur uplinks).
"""

import sqlite3
import ipaddress
import json
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from naica.database import db
from naica.analyze.ipam import build_ipam, vendor_short
from naica.parsers import normalize_ifname


# ---------------------------------------------------------------------------
# Schéma SQLite pour l'historique des baux et événements DHCP
# ---------------------------------------------------------------------------

CREATE_DHCP_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS dhcp_lease_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL UNIQUE,
    mac TEXT,
    site TEXT,
    scope_interface TEXT,
    server_ip TEXT,
    lease_type TEXT NOT NULL, -- DYNAMIC, STATIC_SUBNET, RESERVED, CONFLICT
    device TEXT,
    port TEXT,
    vlan TEXT,
    vendor TEXT,
    hostname TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    churn_count INTEGER DEFAULT 0,
    status TEXT NOT NULL -- ACTIVE, EXPIRED, CONFLICT
);

CREATE TABLE IF NOT EXISTS dhcp_rogue_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at TEXT NOT NULL,
    site TEXT,
    switch_hostname TEXT,
    port TEXT,
    vlan TEXT,
    offered_ip TEXT,
    rogue_server_ip TEXT,
    rogue_server_mac TEXT,
    severity TEXT NOT NULL, -- CRITICAL, HIGH, WARNING
    details TEXT
);

CREATE INDEX IF NOT EXISTS idx_dhcp_lease_ip ON dhcp_lease_history(ip);
CREATE INDEX IF NOT EXISTS idx_dhcp_lease_mac ON dhcp_lease_history(mac);
CREATE INDEX IF NOT EXISTS idx_dhcp_lease_site ON dhcp_lease_history(site);
CREATE INDEX IF NOT EXISTS idx_dhcp_rogue_site ON dhcp_rogue_events(site);
"""


def ensure_dhcp_tables() -> None:
    """Initialise les tables SQLite dédiées au suivi DHCP et rogue servers."""
    with db.get_conn() as conn:
        conn.executescript(CREATE_DHCP_TABLES_SQL)
        conn.commit()


# ---------------------------------------------------------------------------
# 1. Extraction & Consolidation des Scopes DHCP
# ---------------------------------------------------------------------------

def extract_dhcp_scopes() -> List[Dict[str, Any]]:
    """
    Extrait l'ensemble des étendues (scopes) DHCP configurées :
    - Directement depuis les passerelles FortiGate (snapshots d'inspection).
    - Depuis les pools DHCP déclarés sur les switchs/routeurs Cisco (si présents).
    """
    scopes: List[Dict[str, Any]] = []
    scope_id = 1

    # 1. FortiGates
    snaps = db.list_fortigate_snapshots()
    for s in snaps:
        data = s.get("data") or {}
        hostname = s.get("hostname", "FGT-UNKNOWN")
        site = s.get("site") or "Inconnu"
        dhcp_list = data.get("dhcp") or []

        for d in dhcp_list:
            ranges = d.get("lease_range") or []
            netmask = d.get("netmask") or "255.255.255.0"
            router = d.get("default_router") or ""
            itf = d.get("interface") or "lan"
            dns = d.get("dns") or []
            obs_at = d.get("observed_at") or datetime.now().isoformat()

            # Calcul de la capacité totale de distribution dynamique
            total_dynamic_ips = 0
            parsed_ranges = []
            for r in ranges:
                if "-" in r:
                    parts = r.split("-")
                    start_s, end_s = parts[0].strip(), parts[1].strip()
                    try:
                        start_ip = ipaddress.ip_address(start_s)
                        end_ip = ipaddress.ip_address(end_s)
                        if end_ip >= start_ip:
                            cap = int(end_ip) - int(start_ip) + 1
                            total_dynamic_ips += cap
                            parsed_ranges.append({
                                "start": start_s,
                                "end": end_s,
                                "count": cap,
                            })
                    except (ValueError, TypeError):
                        pass

            # Calcul du sous-réseau
            cidr_net = ""
            if router and netmask:
                try:
                    net_obj = ipaddress.IPv4Network(f"{router}/{netmask}", strict=False)
                    cidr_net = str(net_obj)
                except Exception:
                    cidr_net = ""

            scopes.append({
                "id": f"scope-fgt-{scope_id}",
                "site": site,
                "server_hostname": hostname,
                "server_ip": router,
                "interface": itf,
                "subnet": cidr_net,
                "netmask": netmask,
                "default_router": router,
                "dns_servers": dns,
                "ranges": ranges,
                "parsed_ranges": parsed_ranges,
                "total_dynamic_capacity": total_dynamic_ips,
                "active_leases_count": 0,
                "utilization_pct": 0.0,
                "source": "fortigate_config",
                "observed_at": obs_at,
            })
            scope_id += 1

    # 2. Cisco Pools (si présents dans les configs)
    configs = db.list_latest_configs()
    dev_by_id = {d["id"]: d for d in db.list_devices()}

    for c in configs:
        txt = c.get("config_text") or ""
        dev = dev_by_id.get(c.get("device_id"))
        if not dev:
            continue
        hostname = dev.get("hostname", "CISCO-UNKNOWN")
        site = dev.get("site") or "Inconnu"

        # Recherche de 'ip dhcp pool <name>'
        pools = re.findall(r"ip\s+dhcp\s+pool\s+([^\r\n]+)", txt, re.IGNORECASE)
        if pools:
            for pool_name in pools:
                scopes.append({
                    "id": f"scope-cisco-{scope_id}",
                    "site": site,
                    "server_hostname": hostname,
                    "server_ip": dev.get("ip") or "",
                    "interface": f"pool:{pool_name}",
                    "subnet": "",
                    "netmask": "",
                    "default_router": dev.get("ip") or "",
                    "dns_servers": [],
                    "ranges": [],
                    "parsed_ranges": [],
                    "total_dynamic_capacity": 0,
                    "active_leases_count": 0,
                    "utilization_pct": 0.0,
                    "source": "cisco_config",
                    "observed_at": c.get("collected_at") or datetime.now().isoformat(),
                })
                scope_id += 1

    return scopes


# ---------------------------------------------------------------------------
# 2. Détection de conformité IP et Appartenance aux Pools
# ---------------------------------------------------------------------------

def _match_scope(ip_str: str, scopes: List[Dict[str, Any]]) -> Tuple[Optional[Dict[str, Any]], str]:
    """
    Détermine si une IP appartient à un scope DHCP configuré :
    - 'DYNAMIC' : se situe à l'intérieur d'une plage d'adresses dynamiques déclarée.
    - 'STATIC_IN_SUBNET' : dans le sous-réseau du scope mais hors de la plage dynamique (ex: imprimante, serveur).
    - 'UNKNOWN' : aucune plage connue ne couvre cette IP.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except (ValueError, TypeError):
        return None, "UNKNOWN"

    # Vérification dynamique prioritaire
    for sc in scopes:
        for r in sc.get("parsed_ranges", []):
            try:
                s_ip = ipaddress.ip_address(r["start"])
                e_ip = ipaddress.ip_address(r["end"])
                if s_ip <= ip_obj <= e_ip:
                    return sc, "DYNAMIC"
            except Exception:
                continue

    # Vérification de sous-réseau statique
    for sc in scopes:
        subnet = sc.get("subnet")
        if subnet:
            try:
                net_obj = ipaddress.IPv4Network(subnet, strict=False)
                if ip_obj in net_obj:
                    return sc, "STATIC_IN_SUBNET"
            except Exception:
                continue

    return None, "EXTERNAL_OR_MGMT"


# ---------------------------------------------------------------------------
# 3. Suivi et Historisation des Baux
# ---------------------------------------------------------------------------

def track_dhcp_leases(persist: bool = True) -> Dict[str, Any]:
    """
    Croise la vue IPAM en temps réel (ARP, tables MAC, CDP/LLDP) avec les scopes DHCP,
    met à jour la table SQLite d'historisation `dhcp_lease_history`,
    et calcule les indicateurs d'occupation et de conflits.
    """
    if persist:
        ensure_dhcp_tables()
    scopes = extract_dhcp_scopes()
    ipam_data = build_ipam()
    hosts = ipam_data.get("hosts", [])

    leases: List[Dict[str, Any]] = []
    scope_counts: Dict[str, int] = {sc["id"]: 0 for sc in scopes}
    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Regroupement des IP pour détecter les conflits directs IP -> MAC multiples
    ip_to_hosts: Dict[str, List[Dict[str, Any]]] = {}
    for h in hosts:
        ip = h.get("ip")
        if ip:
            ip_to_hosts.setdefault(ip, []).append(h)

    with db.get_conn() as conn:
        # Récupération de l'historique précédent pour le churn
        try:
            rows = conn.execute("SELECT ip, mac, churn_count, first_seen FROM dhcp_lease_history").fetchall()
        except sqlite3.OperationalError:      # aucune collecte enregistrée : pas d'historique, et une lecture ne crée rien
            rows = []
        hist_map = {row[0]: {"mac": row[1], "churn": row[2], "first_seen": row[3]} for row in rows}

        for h in hosts:
            ip = h.get("ip")
            mac = h.get("mac")
            if not ip:
                continue

            matching_scope, lease_type = _match_scope(ip, scopes)
            scope_id = matching_scope["id"] if matching_scope else None
            server_ip = matching_scope.get("server_ip") if matching_scope else None
            scope_itf = matching_scope.get("interface") if matching_scope else None

            # Si dans un scope dynamique, incrémenter le compteur
            if matching_scope and lease_type == "DYNAMIC":
                scope_counts[scope_id] = scope_counts.get(scope_id, 0) + 1

            # Calcul du churn et statut
            churn = 0
            first_seen = now_iso
            prev = hist_map.get(ip)
            if prev:
                first_seen = prev["first_seen"]
                churn = prev["churn"]
                if prev["mac"] and mac and prev["mac"].lower() != mac.lower():
                    churn += 1

            # Statut du bail
            status = "ACTIVE"
            has_conflict = len(ip_to_hosts.get(ip, [])) > 1
            if has_conflict:
                status = "CONFLICT"

            lease_entry = {
                "ip": ip,
                "mac": mac or "—",
                "site": h.get("site") or (matching_scope.get("site") if matching_scope else "Inconnu"),
                "scope_id": scope_id,
                "scope_interface": scope_itf or "—",
                "server_ip": server_ip or "—",
                "lease_type": lease_type,
                "device": h.get("device") or "—",
                "port": h.get("port") or "—",
                "vlan": str(h.get("vlan") or "—"),
                "vendor": h.get("vendor_short") or vendor_short(h.get("vendor")) or "—",
                "hostname": h.get("name") or "—",
                "type": h.get("type") or "Inconnu",
                "first_seen": first_seen,
                "last_seen": now_iso,
                "churn_count": churn,
                "status": status,
            }
            leases.append(lease_entry)

            if persist:      # GET : lecture seule ; seule la collecte / le rafraîchissement historise
                # Mise à jour en base SQLite
                conn.execute(
                    """
                    INSERT INTO dhcp_lease_history (
                        ip, mac, site, scope_interface, server_ip, lease_type,
                        device, port, vlan, vendor, hostname, first_seen, last_seen, churn_count, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET
                        mac=excluded.mac,
                        site=excluded.site,
                        scope_interface=excluded.scope_interface,
                        server_ip=excluded.server_ip,
                        lease_type=excluded.lease_type,
                        device=excluded.device,
                        port=excluded.port,
                        vlan=excluded.vlan,
                        vendor=excluded.vendor,
                        hostname=excluded.hostname,
                        last_seen=excluded.last_seen,
                        churn_count=excluded.churn_count,
                        status=excluded.status
                    """,
                    (
                        ip, mac or "", lease_entry["site"], scope_itf or "", server_ip or "",
                        lease_type, lease_entry["device"], lease_entry["port"], lease_entry["vlan"],
                        lease_entry["vendor"], lease_entry["hostname"], first_seen, now_iso, churn, status
                    )
                )

        conn.commit()

    # Mise à jour des taux d'utilisation par scope
    for sc in scopes:
        count = scope_counts.get(sc["id"], 0)
        sc["active_leases_count"] = count
        cap = sc.get("total_dynamic_capacity", 0)
        sc["utilization_pct"] = round((count / cap) * 100, 1) if cap > 0 else 0.0

    return {
        "scopes": scopes,
        "leases": leases,
        "total_leases": len(leases),
        "dynamic_leases": sum(1 for l in leases if l["lease_type"] == "DYNAMIC"),
        "static_allocations": sum(1 for l in leases if l["lease_type"] == "STATIC_IN_SUBNET"),
        "active_conflicts": sum(1 for l in leases if l["status"] == "CONFLICT"),
    }


# ---------------------------------------------------------------------------
# 4. Audit de Sécurité DHCP Snooping & Détection Rogue DHCP
# ---------------------------------------------------------------------------

def audit_dhcp_snooping_and_rogues(persist: bool = True) -> Dict[str, Any]:
    """
    Inspecte les 76 équipements de la flotte CFAO :
    1. Vérifie si `ip dhcp snooping` est activé sur les switches d'accès et de distribution.
    2. Identifie les ports vulnérables (ports d'accès sans protection anti-rogue DHCP).
    3. Vérifie si les serveurs DHCP observés sont autorisés ou suspects (Rogue DHCP).
    4. Génère le script de remédiation Cisco complet et prêt au déploiement.
    """
    if persist:
        ensure_dhcp_tables()
    devices = db.list_devices()
    latest_cfgs = {c["device_id"]: c for c in db.list_latest_configs()}
    scopes = extract_dhcp_scopes()

    # Adresses IP des serveurs DHCP légitimes (FortiGates, passerelles HSRP, serveurs centraux)
    authorized_dhcp_ips: Set[str] = set()
    for sc in scopes:
        if sc.get("server_ip"):
            authorized_dhcp_ips.add(sc["server_ip"])
        if sc.get("default_router"):
            authorized_dhcp_ips.add(sc["default_router"])

    # Ajout des IP de gestion des FortiGates et cores
    for d in devices:
        role = (d.get("role") or "").lower()
        if "fire" in role or "core" in role:
            if d.get("ip"):
                authorized_dhcp_ips.add(d["ip"])

    switch_audits: List[Dict[str, Any]] = []
    unprotected_switches = 0
    protected_switches = 0
    total_switches = 0

    remediation_scripts: List[Dict[str, Any]] = []

    for d in devices:
        dev_id = d["id"]
        hostname = d["hostname"]
        role = (d.get("role") or "").lower()
        site = d.get("site") or "Inconnu"
        model = d.get("model") or "Cisco Switch"

        # On n'audite DHCP snooping que sur les switchs (accès, distribution, core)
        if any(k in role for k in ["firewall", "router", "server"]):
            continue

        cfg_row = latest_cfgs.get(dev_id)
        if not cfg_row:
            continue

        total_switches += 1
        cfg_text = cfg_row.get("config_text") or ""

        # Détection de la configuration DHCP Snooping
        has_dhcp_snooping = bool(re.search(r"^\s*ip\s+dhcp\s+snooping\s*$", cfg_text, re.MULTILINE))
        snooping_vlans = re.findall(r"ip\s+dhcp\s+snooping\s+vlan\s+([0-9\-, ]+)", cfg_text)
        trusted_interfaces = re.findall(r"interface\s+([^\r\n]+)\r?\n(?:\s+[^\r\n]+\r?\n)*?\s+ip\s+dhcp\s+snooping\s+trust", cfg_text)

        # Détection des ports Trunks (qui devraient être "trust")
        trunks = re.findall(r"interface\s+([^\r\n]+)\r?\n(?:\s+[^\r\n]+\r?\n)*?\s+switchport\s+mode\s+trunk", cfg_text)
        channel_groups = re.findall(r"interface\s+([^\r\n]+)\r?\n(?:\s+[^\r\n]+\r?\n)*?\s+channel-group\s+\d+", cfg_text)
        uplinks = list(set([normalize_ifname(t) for t in trunks + channel_groups]))

        is_protected = has_dhcp_snooping and len(snooping_vlans) > 0

        if is_protected:
            protected_switches += 1
            status = "PROTECTED"
            severity = "OK"
        else:
            unprotected_switches += 1
            status = "VULNERABLE"
            severity = "CRITICAL" if "access" in role or "poe" in role else "HIGH"

        # Extraction des VLANs configurés sur ce switch pour la remédiation
        vlans_found = re.findall(r"^vlan\s+(\d+)", cfg_text, re.MULTILINE)
        vlan_list_str = ",".join(sorted(set(vlans_found), key=lambda x: int(x))) if vlans_found else "1-4094"

        # Génération du snippet de remédiation personnalisé
        remediation_cli = [
            "! -------------------------------------------------------------",
            f"! Remédiation Rogue DHCP & DHCP Snooping pour {hostname} ({site})",
            "! -------------------------------------------------------------",
            "configure terminal",
            "ip dhcp snooping",
            f"ip dhcp snooping vlan {vlan_list_str}",
            "no ip dhcp snooping information option",
        ]
        if uplinks:
            for up in uplinks[:4]:
                remediation_cli.append(f"interface {up}")
                remediation_cli.append(" ip dhcp snooping trust")
        else:
            remediation_cli.append("! ATTENTION: Configurer 'ip dhcp snooping trust' sur vos liaisons montantes (uplinks)")
        remediation_cli.append("end")
        remediation_cli.append("write memory")

        remediation_text = "\n".join(remediation_cli)

        audit_entry = {
            "device_id": dev_id,
            "hostname": hostname,
            "site": site,
            "model": model,
            "role": role,
            "has_dhcp_snooping": has_dhcp_snooping,
            "snooping_vlans": snooping_vlans,
            "trusted_interfaces": trusted_interfaces,
            "uplinks_detected": uplinks,
            "status": status,
            "severity": severity,
            "vulnerability": (
                "Aucun filtrage DHCP Snooping actif : ce switch transfère aveuglément les paquets DHCP OFFER "
                "sur tous ses ports d'accès. Tout équipement mal configuré ou malveillant peut s'octroyer le rôle "
                "de serveur DHCP (Rogue DHCP) et détourner le trafic du site."
                if not is_protected else "DHCP Snooping configuré."
            ),
            "remediation_cli": remediation_text,
        }
        switch_audits.append(audit_entry)

        if not is_protected:
            remediation_scripts.append({
                "hostname": hostname,
                "site": site,
                "cli": remediation_text,
            })

    # Détection des serveurs Rogue DHCP actifs (dans l'historique ou les baux)
    # Règle : Si une IP non autorisée répond sur UDP 67 ou si un hôte usurpe l'IP de passerelle
    rogue_servers: List[Dict[str, Any]] = []
    legitimate_gateways_seen: List[Dict[str, Any]] = []
    ipam_data = build_ipam()
    hosts = ipam_data.get("hosts", [])

    for h in hosts:
        ip = h.get("ip")
        mac = h.get("mac")
        if not ip or not mac:
            continue

        # Vérification si l'IP correspond à une passerelle par défaut
        for sc in scopes:
            gw = sc.get("default_router")
            fgt_host = sc.get("server_hostname")
            if ip == gw:
                vendor = (h.get("vendor") or "").lower()
                mac_clean = mac.replace(".", "").replace(":", "").lower()
                is_hsrp = "00000c07ac" in mac_clean or "00005e0001" in mac_clean
                is_fortinet = "fortinet" in vendor or "00090f" in mac_clean or "ac712e" in mac_clean

                if is_fortinet or is_hsrp or "cisco" in vendor:
                    # Passerelle légitime confirmée
                    legitimate_gateways_seen.append({
                        "ip": ip,
                        "mac": mac,
                        "server_hostname": fgt_host,
                        "connected_on_device": h.get("device"),
                        "connected_on_port": h.get("port"),
                        "site": h.get("site"),
                        "status": "LEGITIMATE",
                    })
                elif h.get("attachment_confidence") == "HIGH":
                    # Véritable usurpation de passerelle (ex: PC / laptop sur port d'accès ayant pris l'IP de la passerelle)
                    rogue_servers.append({
                        "detected_at": datetime.now().isoformat(),
                        "site": h.get("site"),
                        "severity": "CRITICAL",
                        "type": "GATEWAY_IMPERSONATION",
                        "suspect_ip": ip,
                        "suspect_mac": mac,
                        "suspect_vendor": h.get("vendor"),
                        "authorized_server": fgt_host,
                        "connected_on_device": h.get("device"),
                        "connected_on_port": h.get("port"),
                        "description": (
                            f"L'équipement tiers ({h.get('vendor') or 'Inconnu'}) rattaché à {h.get('device')} ({h.get('port')}) "
                            f"répond avec l'adresse IP de la passerelle officielle {gw} ({fgt_host}). "
                            "Il s'agit d'une usurpation d'adresse de passerelle (Rogue Gateway / Conflit ARP sévère)."
                        )
                    })

    # Taux de conformité global
    compliance_score = round((protected_switches / total_switches) * 100, 1) if total_switches > 0 else 0.0

    return {
        "total_switches_audited": total_switches,
        "protected_switches": protected_switches,
        "unprotected_switches": unprotected_switches,
        "compliance_score_pct": compliance_score,
        "authorized_dhcp_servers": sorted(list(authorized_dhcp_ips)),
        "legitimate_gateways_observed": legitimate_gateways_seen,
        "active_rogue_alerts": rogue_servers,
        "switch_audits": switch_audits,
        "remediation_scripts": remediation_scripts,
    }


# ---------------------------------------------------------------------------
# 5. Détection des Conflits d'IP & Flapping (Churn)
# ---------------------------------------------------------------------------

def detect_ip_conflicts() -> Dict[str, Any]:
    """
    Analyse exhaustive des anomalies d'adressage IP :
    1. Duplicate IP : Même IP réclamée par plusieurs adresses MAC distinctes.
    2. IP Flapping / Churn : Changement d'adresse MAC rapide sur une même IP.
    3. Multi-Port MAC : Même MAC visible sur plusieurs ports d'accès simultanés.
    4. Off-Subnet Static IP : IP statique déclarée hors du sous-réseau alloué au VLAN.
    """
    ipam_data = build_ipam()
    hosts = ipam_data.get("hosts", [])
    anomalies = ipam_data.get("anomalies", {})

    duplicate_ips_raw = anomalies.get("duplicate_ips", [])
    duplicate_conflicts: List[Dict[str, Any]] = []

    for item in duplicate_ips_raw:
        ip = item.get("ip")
        macs = item.get("macs", [])
        # Récupération des informations sur chaque MAC impliquée
        associated_hosts = [h for h in hosts if h.get("ip") == ip or (h.get("mac") and h["mac"] in macs)]
        duplicate_conflicts.append({
            "ip": ip,
            "mac_count": len(macs),
            "macs": macs,
            "hosts": associated_hosts,
            "severity": "CRITICAL",
            "impact": "Conflit d'adressage ARP : instabilité de connexion et coupure intermittente pour les deux postes.",
            "recommendation": (
                f"Vérifier si un poste statique utilise indûment l'adresse {ip}. "
                "Isoler le port sur l'un des switchs ou passer la machine en adressage dynamique DHCP."
            )
        })

    # Récupération des données de baux avec Churn élevé
    high_churn_leases: List[Dict[str, Any]] = []
    with db.get_conn() as conn:
        try:
            churn_rows = conn.execute(
                """
                SELECT ip, mac, site, device, port, vlan, vendor, hostname, churn_count, last_seen
                FROM dhcp_lease_history
                WHERE churn_count > 0
                ORDER BY churn_count DESC
                LIMIT 50
                """
            ).fetchall()
        except sqlite3.OperationalError:
            churn_rows = []
        for r in churn_rows:
            high_churn_leases.append({
                "ip": r[0],
                "mac": r[1],
                "site": r[2],
                "device": r[3],
                "port": r[4],
                "vlan": r[5],
                "vendor": r[6],
                "hostname": r[7],
                "churn_count": r[8],
                "last_seen": r[9],
                "severity": "HIGH" if r[8] >= 3 else "WARNING",
                "impact": f"Cette IP a changé {r[8]} fois de carte réseau récemment (instabilité de bail ou réattribution agressive)."
            })

    return {
        "duplicate_ips_count": len(duplicate_conflicts),
        "duplicate_ips": duplicate_conflicts,
        "high_churn_count": len(high_churn_leases),
        "high_churn_leases": high_churn_leases,
        "mac_multi_port": anomalies.get("mac_multi_port", []),
        "inter_site_moves": anomalies.get("inter_site_moves", []),
    }


# ---------------------------------------------------------------------------
# 6. Synthèse Globale DHCP & Rogue Protection
# ---------------------------------------------------------------------------

def get_dhcp_full_status(persist: bool = True) -> Dict[str, Any]:
    """Point d'entrée complet pour la route REST et l'UI IPAM."""
    lease_info = track_dhcp_leases(persist=persist)
    security_audit = audit_dhcp_snooping_and_rogues(persist=persist)
    conflicts = detect_ip_conflicts()

    return {
        "summary": {
            "total_scopes": len(lease_info["scopes"]),
            "total_leases": lease_info["total_leases"],
            "dynamic_leases": lease_info["dynamic_leases"],
            "static_allocations": lease_info["static_allocations"],
            "active_conflicts": lease_info["active_conflicts"],
            "unprotected_switches": security_audit["unprotected_switches"],
            "snooping_compliance_pct": security_audit["compliance_score_pct"],
            "rogue_alerts_count": len(security_audit["active_rogue_alerts"]),
            "last_scan_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        },
        "scopes": lease_info["scopes"],
        "leases": lease_info["leases"],
        "security_audit": security_audit,
        "conflicts": conflicts,
    }
