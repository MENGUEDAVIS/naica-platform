"""
NAICA — Module 6 : Collecte & Analytique NetFlow / IPFIX Ciblée (FortiGates + Catalyst 9200L).

Fournit deux moteurs complémentaires :
1. Matrice de Compatibilité Matérielle ASIC & Générateur de Configuration Exporteurs (`build_netflow_readiness`) :
   - Classifie chaque équipement de l'inventaire selon ses capacités matérielles réelles :
     * SUPPORTED_HARDWARE_ASIC : FortiGate (NP6/NP7/SoC4, 0% pénalité CPU) & Catalyst 9200/9300/9500 (UADP Flexible NetFlow).
     * PARTIAL_NETFLOW_LITE    : Catalyst 2960-X / 2960-XR (échantillonnage NetFlow-Lite uniquement, non recommandé).
     * RISKY_SOFTWARE_CPU      : Catalyst 3560G / 3750G (risque élevé de saturation CPU, non recommandé).
     * UNSUPPORTED_HARDWARE    : Catalyst 2960 / 2960+ / 2960-S / 2960-L (ASIC L2 pur sans NetFlow).
   - Génère la configuration CLI exacte prête à déployer pour FortiOS et Cisco IOS-XE.

2. Analytique de Flux (`build_netflow_analytics`) :
   - Interroge la table SQLite `flows` sur une fenêtre horaire.
   - Enrichit les Top Talkers et Top Destinations avec l'IPAM (hostname, site, vendor/OUI).
   - Ventile le trafic par catégorie applicative (HTTP/HTTPS, DNS, SMB, RDP, VoIP/SIP, ERP, Other).
   - Détecte les anomalies de volume / exfiltration externe / scan latéral / tunneling DNS.
   - Principe de Vérité NAICA : si 0 flux reçu sur la fenêtre, retourne `status: "NO_FLOWS_COLLECTED"`
     et `has_data: False` sans jamais fabriquer de trafic synthétique.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from naica.database import db

DEFAULT_COLLECTOR_IP = "10.68.0.10"
DEFAULT_COLLECTOR_PORT = 2055
_TS_FMT = "%Y-%m-%d %H:%M:%S"

# Seuils de détection d'anomalies (octets / comptes)
_EXFIL_HIGH_BYTES = 100 * 1024 * 1024       # 100 Mo vers IP publique
_EXFIL_CRITICAL_BYTES = 500 * 1024 * 1024   # 500 Mo vers IP publique
_DOMINANCE_MIN_BYTES = 50 * 1024 * 1024     # 50 Mo minimum pour signaler dominance
_DOMINANCE_SHARE_PCT = 60.0                 # >= 60% du trafic total
_LATERAL_FANOUT_THRESHOLD = 20              # >= 20 destinations distinctes sur ports sensibles
_DNS_TUNNEL_BYTES = 10 * 1024 * 1024        # 10 Mo sur UDP/TCP 53
_SENSITIVE_LATERAL_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}

# Catégories applicatives canoniques
APP_CATEGORIES = ("HTTP/HTTPS", "DNS", "SMB", "RDP", "VoIP/SIP", "ERP", "Other")

_HTTP_PORTS = {80, 443, 8080, 8443, 8008, 3128}
_DNS_PORTS = {53, 853}
_SMB_PORTS = {139, 445}
_RDP_PORTS = {3389}
_VOIP_PORTS = {2000, 5060, 5061}
_ERP_PORTS = {1433, 1521, 1522, 3200, 3201, 3300, 3306, 5432, 8000}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_private_or_internal_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast)
    except ValueError:
        return False


def classify_device_netflow_capability(device: Dict[str, Any]) -> Dict[str, Any]:
    """
    Classifie un équipement selon sa capacité matérielle ASIC à exporter du NetFlow/IPFIX
    sans impact CPU.
    """
    hostname = str(device.get("hostname") or "").strip()
    model = str(device.get("model") or "").strip()
    role = str(device.get("role") or "").strip().lower()

    host_u = hostname.upper()
    model_u = model.upper()
    combined = f"{host_u} {model_u}"

    # 1. FortiGate (Firewall ASIC NP6/NP7/SoC4)
    if (
        role == "firewall"
        or "FGT" in host_u
        or "FGT" in model_u
        or "FORTIGATE" in combined
        or re.search(r"\bFG[-_]?\d+", combined)
    ):
        return {
            "tier": "SUPPORTED_HARDWARE_ASIC",
            "recommended": True,
            "platform": "fortigate",
            "protocol": "NetFlow v9 / IPFIX",
            "cpu_impact": "0% (Offload ASIC FortiGate)",
            "reason": "Export NetFlow v9 / IPFIX accéléré matériellement par ASIC FortiGate (0% pénalité CPU).",
        }

    # 2. Catalyst 9200 / 9300 / 9500 (Cisco UADP ASIC — Flexible NetFlow)
    if re.search(r"\bC?9[235]00", combined):
        return {
            "tier": "SUPPORTED_HARDWARE_ASIC",
            "recommended": True,
            "platform": "cisco_ios_xe_fnf",
            "protocol": "Flexible NetFlow (FNF) v9",
            "cpu_impact": "Très faible (< 2%, ASIC UADP)",
            "reason": "Flexible NetFlow (FNF) natif sur ASIC Cisco UADP (Catalyst 9200/9300/9500).",
        }

    # 3. Catalyst 2960-X / 2960-XR (NetFlow-Lite échantillonné uniquement)
    if re.search(r"2960-?XR?\b", combined) and "2960X" in combined.replace("-", ""):
        return {
            "tier": "PARTIAL_NETFLOW_LITE",
            "recommended": False,
            "platform": "cisco_2960x",
            "protocol": "NetFlow-Lite (Échantillonné)",
            "cpu_impact": "Modéré (échantillonnage requis)",
            "reason": "Supporte uniquement NetFlow-Lite échantillonné (visibilité partielle, non recommandé).",
        }

    # 4. Catalyst 3560 / 3750 (Risque CPU élevé, pas d'offload matériel NetFlow)
    if re.search(r"\b(WS-C)?3[57]6?5?0", combined) or "3560" in combined or "3750" in combined:
        return {
            "tier": "RISKY_SOFTWARE_CPU",
            "recommended": False,
            "platform": "cisco_legacy_l3",
            "protocol": "Logiciel / Non-ASIC",
            "cpu_impact": "Élevé (risque saturation CPU)",
            "reason": "Catalyst 3560/3750 sans offload NetFlow matériel — risque élevé de surcharge CPU.",
        }

    # 5. Catalyst 2960 / 2960+ / 2960-S / 2960-L (ASIC L2 uniquement)
    if "2960" in combined:
        return {
            "tier": "UNSUPPORTED_HARDWARE",
            "recommended": False,
            "platform": "cisco_2960_l2",
            "protocol": "Aucun",
            "cpu_impact": "N/A (ASIC L2 uniquement)",
            "reason": "Catalyst 2960/2960+/2960-S/2960-L : ASIC L2 uniquement, export NetFlow impossible. Capturer en amont sur FortiGate ou C9200L.",
        }

    # 6. Autres équipements non certifiés
    return {
        "tier": "UNSUPPORTED_HARDWARE",
        "recommended": False,
        "platform": "other",
        "protocol": "Non supporté / Non certifié",
        "cpu_impact": "Inconnu",
        "reason": "Modèle matériel non certifié pour l'export NetFlow/IPFIX ASIC NAICA.",
    }


def generate_exporter_config(
    device: Dict[str, Any],
    collector_ip: str = DEFAULT_COLLECTOR_IP,
    collector_port: int = DEFAULT_COLLECTOR_PORT,
) -> Dict[str, Any]:
    """
    Génère la configuration CLI prête à déployer pour un exporteur supporté
    (FortiGate FortiOS ou Catalyst 9200/9300/9500 IOS-XE).
    """
    cap = classify_device_netflow_capability(device)
    hostname = device.get("hostname") or "UNKNOWN"
    ip = device.get("ip") or ""
    site = device.get("site") or "Inconnu"
    model = device.get("model") or "Inconnu"

    cli_config: Optional[str] = None
    syntax = "none"

    if cap["platform"] == "fortigate":
        syntax = "fortios"
        source_ip_line = f"    set source-ip {ip}\n" if ip else ""
        cli_config = (
            f"# Configuration Exporteur NetFlow v9 / IPFIX — {hostname} ({site})\n"
            f"config system netflow\n"
            f"    set collector-ip {collector_ip}\n"
            f"    set collector-port {collector_port}\n"
            f"{source_ip_line}"
            f"    set active-flow-timeout 1\n"
            f"    set inactive-flow-timeout 15\n"
            f"    set template-tx-timeout 30\n"
            f"end\n\n"
            f"# Activer l'export sur les interfaces LAN / WAN ciblées :\n"
            f"config system interface\n"
            f"    edit \"lan\"\n"
            f"        set netflow-sampler both\n"
            f"    next\n"
            f"    edit \"wan1\"\n"
            f"        set netflow-sampler both\n"
            f"    next\n"
            f"end"
        )
    elif cap["platform"] == "cisco_ios_xe_fnf":
        syntax = "ios-xe"
        cli_config = (
            f"! Configuration Flexible NetFlow (FNF) — {hostname} ({site})\n"
            f"flow record NAICA-FLOW-RECORD\n"
            f" match ipv4 protocol\n"
            f" match ipv4 source address\n"
            f" match ipv4 destination address\n"
            f" match transport source-port\n"
            f" match transport destination-port\n"
            f" collect counter bytes long\n"
            f" collect counter packets long\n"
            f" collect timestamp absolute first\n"
            f" collect timestamp absolute last\n"
            f"!\n"
            f"flow exporter NAICA-EXPORTER\n"
            f" destination {collector_ip}\n"
            f" transport udp {collector_port}\n"
            f" export-protocol netflow-v9\n"
            f" template data timeout 60\n"
            f"!\n"
            f"flow monitor NAICA-FLOW-MONITOR\n"
            f" exporter NAICA-EXPORTER\n"
            f" record NAICA-FLOW-RECORD\n"
            f" cache timeout active 60\n"
            f" cache timeout inactive 15\n"
            f"!\n"
            f"! Appliquer sur les interfaces Uplink / SVI :\n"
            f"interface GigabitEthernet1/0/1\n"
            f" ip flow monitor NAICA-FLOW-MONITOR input\n"
            f" ip flow monitor NAICA-FLOW-MONITOR output"
        )

    return {
        "hostname": hostname,
        "ip": ip or None,
        "site": site,
        "model": model,
        "role": device.get("role") or "unknown",
        "supported": cap["recommended"],
        "tier": cap["tier"],
        "platform": cap["platform"],
        "protocol": cap["protocol"],
        "cpu_impact": cap["cpu_impact"],
        "reason": cap["reason"],
        "collector_ip": collector_ip,
        "collector_port": collector_port,
        "syntax": syntax,
        "cli_config": cli_config,
    }


def _collect_inventory_devices() -> List[Dict[str, Any]]:
    """
    Charge tous les équipements de `db.list_devices()`, complétés le cas échéant
    par les FortiGates présents uniquement dans `fortigate_snapshots`.
    """
    devices = list(db.list_devices() or [])
    known_hosts = {str(d.get("hostname") or "").strip().lower() for d in devices}

    try:
        snaps = db.list_fortigate_snapshots() or []
    except Exception:
        snaps = []

    for snap in snaps:
        h = str(snap.get("hostname") or "").strip()
        if not h or h.lower() in known_hosts:
            continue
        known_hosts.add(h.lower())
        devices.append({
            "hostname": h,
            "ip": snap.get("host_ip"),
            "site": snap.get("site") or "Inconnu",
            "model": "FortiGate",
            "role": "firewall",
            "is_online": True,
        })

    return devices


def _active_exporter_ips(hours: int = 24) -> set:
    """Retourne l'ensemble des IP exportatrices ayant émis des flux sur la fenêtre."""
    since = (datetime.now() - timedelta(hours=hours)).strftime(_TS_FMT)
    try:
        with db.get_conn() as conn:
            rows = conn.execute(
                "SELECT DISTINCT exporter_ip FROM flows WHERE collected_at >= ?",
                (since,),
            ).fetchall()
            return {r["exporter_ip"] for r in rows if r["exporter_ip"]}
    except Exception:
        return set()


def build_netflow_readiness(
    collector_ip: str = DEFAULT_COLLECTOR_IP,
    collector_port: int = DEFAULT_COLLECTOR_PORT,
) -> Dict[str, Any]:
    """
    Construit la matrice matérielle NetFlow/IPFIX de l'ensemble du parc NAICA,
    avec les configurations CLI exporteurs pour chaque FortiGate et Catalyst 9200/9300/9500.
    """
    devices = _collect_inventory_devices()
    active_ips = _active_exporter_ips(hours=24)

    tier_order = {
        "SUPPORTED_HARDWARE_ASIC": 0,
        "PARTIAL_NETFLOW_LITE": 1,
        "RISKY_SOFTWARE_CPU": 2,
        "UNSUPPORTED_HARDWARE": 3,
    }

    rows: List[Dict[str, Any]] = []
    counts = {
        "SUPPORTED_HARDWARE_ASIC": 0,
        "PARTIAL_NETFLOW_LITE": 0,
        "RISKY_SOFTWARE_CPU": 0,
        "UNSUPPORTED_HARDWARE": 0,
    }
    fortigate_count = 0
    catalyst_9k_count = 0
    active_exporters_count = 0

    for dev in devices:
        cfg = generate_exporter_config(dev, collector_ip=collector_ip, collector_port=collector_port)
        tier = cfg["tier"]
        counts[tier] = counts.get(tier, 0) + 1
        if cfg["platform"] == "fortigate":
            fortigate_count += 1
        elif cfg["platform"] == "cisco_ios_xe_fnf":
            catalyst_9k_count += 1

        is_exporting = bool(cfg["ip"] and cfg["ip"] in active_ips)
        if is_exporting:
            active_exporters_count += 1

        rows.append({
            "hostname": cfg["hostname"],
            "ip": cfg["ip"],
            "site": cfg["site"],
            "model": cfg["model"],
            "role": cfg["role"],
            "tier": tier,
            "recommended": cfg["supported"],
            "platform": cfg["platform"],
            "protocol": cfg["protocol"],
            "cpu_impact": cfg["cpu_impact"],
            "reason": cfg["reason"],
            "active_exporting": is_exporting,
            "syntax": cfg["syntax"],
            "cli_config": cfg["cli_config"],
        })

    rows.sort(
        key=lambda r: (
            tier_order.get(r["tier"], 99),
            0 if r["platform"] == "fortigate" else 1,
            (r["site"] or "").lower(),
            (r["hostname"] or "").lower(),
        )
    )

    return {
        "generated_at": _now_iso(),
        "collector_ip": collector_ip,
        "collector_port": collector_port,
        "summary": {
            "total_devices": len(rows),
            "supported_asic_count": counts["SUPPORTED_HARDWARE_ASIC"],
            "fortigate_count": fortigate_count,
            "catalyst_9k_count": catalyst_9k_count,
            "partial_count": counts["PARTIAL_NETFLOW_LITE"],
            "risky_cpu_count": counts["RISKY_SOFTWARE_CPU"],
            "unsupported_count": counts["UNSUPPORTED_HARDWARE"],
            "active_exporters_count": active_exporters_count,
        },
        "devices": rows,
    }


def get_exporter_config_for_device(
    hostname: str,
    collector_ip: str = DEFAULT_COLLECTOR_IP,
    collector_port: int = DEFAULT_COLLECTOR_PORT,
) -> Optional[Dict[str, Any]]:
    """Retourne la configuration exporteur CLI pour un équipement précis (par hostname)."""
    target = (hostname or "").strip().lower()
    if not target:
        return None
    for dev in _collect_inventory_devices():
        if str(dev.get("hostname") or "").strip().lower() == target:
            return generate_exporter_config(dev, collector_ip=collector_ip, collector_port=collector_port)
    return None


def _classify_app_category(
    app: Optional[str],
    dst_port: Optional[int],
    src_port: Optional[int],
    protocol: Optional[int],
) -> str:
    """Classe un flux dans une catégorie applicative métier standardisée."""
    app_u = (app or "").upper()
    ports = {p for p in (dst_port, src_port) if p is not None and p > 0}

    if (ports & _HTTP_PORTS) or "HTTP" in app_u:
        return "HTTP/HTTPS"
    if (ports & _DNS_PORTS) or app_u == "DNS":
        return "DNS"
    if (ports & _SMB_PORTS) or "SMB" in app_u or "NETBIOS" in app_u:
        return "SMB"
    if (ports & _RDP_PORTS) or "RDP" in app_u:
        return "RDP"
    if (ports & _VOIP_PORTS) or "SIP" in app_u or "VOIP" in app_u or "RTP" in app_u:
        return "VoIP/SIP"
    if (
        (ports & _ERP_PORTS)
        or any(k in app_u for k in ("SQL", "ORACLE", "POSTGRES", "MYSQL", "SAP", "ERP"))
    ):
        return "ERP"
    return "Other"


def _load_ipam_enrichment() -> Dict[str, Dict[str, Any]]:
    """Indexe IP -> {hostname, site, vendor, device_type, known} depuis inventaire + IPAM."""
    index: Dict[str, Dict[str, Any]] = {}

    devices = _collect_inventory_devices()
    dev_site_by_name: Dict[str, str] = {}
    for d in devices:
        h = d.get("hostname") or ""
        s = d.get("site") or "Inconnu"
        if h:
            dev_site_by_name[h] = s
        ip = d.get("ip")
        if ip:
            model = d.get("model") or ""
            vendor = "Fortinet" if ("FGT" in h.upper() or (d.get("role") or "").lower() == "firewall") else (
                "Cisco" if any(k in model.upper() for k in ("WS-C", "C9", "CAT", "2960", "3560", "3750")) else (d.get("vendor") or "Inconnu")
            )
            index[ip] = {
                "hostname": h or ip,
                "site": s,
                "vendor": vendor,
                "device_type": (d.get("role") or "Réseau").capitalize(),
                "known": True,
            }

    try:
        from naica.analyze.ipam import build_ipam
        ipam = build_ipam()
        for host in ipam.get("hosts", []):
            ip = host.get("ip")
            if not ip or ip in index:
                continue
            switch_name = host.get("device") or ""
            index[ip] = {
                "hostname": host.get("name") or host.get("hostname") or ip,
                "site": host.get("site") or dev_site_by_name.get(switch_name) or "Inconnu",
                "vendor": host.get("vendor") or "Inconnu",
                "device_type": host.get("type") or "Hôte IPAM",
                "known": True,
            }
    except Exception:
        pass

    return index


def _resolve_ip_meta(ip: str, enrichment: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    if ip in enrichment:
        return enrichment[ip]
    return {
        "hostname": ip,
        "site": "Externe" if not _is_private_or_internal_ip(ip) else "Inconnu",
        "vendor": "Inconnu",
        "device_type": "Externe" if not _is_private_or_internal_ip(ip) else "Inconnu",
        "known": False,
    }


def _collector_runtime_status(collector_ip: str, collector_port: int) -> Dict[str, Any]:
    enabled = False
    running = False
    listen_port = collector_port
    try:
        from config.loader import load_settings
        cfg = load_settings().raw().get("flows", {})
        enabled = bool(cfg.get("enabled", False))
        listen_port = int(cfg.get("listen_port", collector_port))
    except Exception:
        pass
    try:
        from naica.collect.flow_collector import get_collector
        c = get_collector()
        if c:
            running = bool(getattr(c, "_running", False))
    except Exception:
        pass
    return {
        "collector_ip": collector_ip,
        "collector_port": listen_port,
        "enabled": enabled,
        "running": running,
    }


def build_netflow_analytics(
    hours: int = 24,
    collector_ip: str = DEFAULT_COLLECTOR_IP,
    collector_port: int = DEFAULT_COLLECTOR_PORT,
) -> Dict[str, Any]:
    """
    Calcule les analytiques NetFlow/IPFIX à partir de la table SQLite `flows`.

    Principe de Vérité NAICA : si la table `flows` ne contient aucune ligne sur la fenêtre,
    retourne `status: "NO_FLOWS_COLLECTED"`, `has_data: False`, et des listes vides.
    """
    since = (datetime.now() - timedelta(hours=hours)).strftime(_TS_FMT)
    collector = _collector_runtime_status(collector_ip, collector_port)

    with db.get_conn() as conn:
        rows = conn.execute(
            """
            SELECT collected_at, exporter_ip, src_ip, dst_ip, src_port, dst_port,
                   protocol, app, bytes, packets
            FROM flows
            WHERE collected_at >= ?
            """,
            (since,),
        ).fetchall()

    if not rows:
        return {
            "status": "NO_FLOWS_COLLECTED",
            "has_data": False,
            "hours": hours,
            "collector": collector,
            "summary": {
                "total_bytes": 0,
                "total_packets": 0,
                "total_flows": 0,
                "unique_talkers": 0,
                "unique_destinations": 0,
                "active_exporters": 0,
                "anomaly_count": 0,
                "last_seen": None,
            },
            "top_talkers": [],
            "top_destinations": [],
            "app_breakdown": [],
            "anomalies": [],
            "exporters": [],
            "message": (
                f"Aucun paquet NetFlow/IPFIX reçu sur les {hours} dernières heures "
                f"(collecteur UDP {collector['collector_ip']}:{collector['collector_port']}). "
                f"Déployez la configuration CLI sur un FortiGate ou Catalyst 9200L depuis l'onglet 1."
            ),
            "generated_at": _now_iso(),
        }

    enrichment = _load_ipam_enrichment()

    total_bytes = 0
    total_packets = 0
    total_flows = 0
    last_seen: Optional[str] = None

    # Agrégations
    talkers_agg: Dict[str, Dict[str, Any]] = {}
    dests_agg: Dict[str, Dict[str, Any]] = {}
    app_agg: Dict[str, Dict[str, Any]] = {
        cat: {"category": cat, "bytes": 0, "packets": 0, "flows": 0}
        for cat in APP_CATEGORIES
    }
    exporters_agg: Dict[str, Dict[str, Any]] = {}

    # Structures pour détection d'anomalies
    external_egress_by_src: Dict[str, Dict[str, Any]] = {}
    lateral_targets_by_src: Dict[str, set] = defaultdict(set)
    dns_bytes_by_src: Dict[str, int] = defaultdict(int)

    for r in rows:
        b = int(r["bytes"] or 0)
        p = int(r["packets"] or 0)
        src_ip = str(r["src_ip"] or "")
        dst_ip = str(r["dst_ip"] or "")
        exporter_ip = str(r["exporter_ip"] or "")
        src_port = r["src_port"]
        dst_port = r["dst_port"]
        proto = r["protocol"]
        app_raw = r["app"]
        ts = r["collected_at"]

        total_bytes += b
        total_packets += p
        total_flows += 1
        if ts and (last_seen is None or str(ts) > last_seen):
            last_seen = str(ts)

        cat = _classify_app_category(app_raw, dst_port, src_port, proto)
        app_agg[cat]["bytes"] += b
        app_agg[cat]["packets"] += p
        app_agg[cat]["flows"] += 1

        # Talkers (src_ip)
        if src_ip:
            t = talkers_agg.setdefault(src_ip, {
                "bytes": 0, "packets": 0, "flows": 0,
                "dsts": set(), "cats": defaultdict(int),
            })
            t["bytes"] += b
            t["packets"] += p
            t["flows"] += 1
            if dst_ip:
                t["dsts"].add(dst_ip)
            t["cats"][cat] += b

        # Destinations (dst_ip)
        if dst_ip:
            d = dests_agg.setdefault(dst_ip, {
                "bytes": 0, "packets": 0, "flows": 0, "srcs": set(),
            })
            d["bytes"] += b
            d["packets"] += p
            d["flows"] += 1
            if src_ip:
                d["srcs"].add(src_ip)

        # Exporters
        if exporter_ip:
            e = exporters_agg.setdefault(exporter_ip, {
                "exporter_ip": exporter_ip, "bytes": 0, "packets": 0, "flows": 0,
            })
            e["bytes"] += b
            e["packets"] += p
            e["flows"] += 1

        # Signaux d'anomalies
        if src_ip and dst_ip:
            if _is_private_or_internal_ip(src_ip) and not _is_private_or_internal_ip(dst_ip):
                ext = external_egress_by_src.setdefault(src_ip, {"bytes": 0, "dsts": set()})
                ext["bytes"] += b
                ext["dsts"].add(dst_ip)
            if dst_port in _SENSITIVE_LATERAL_PORTS:
                lateral_targets_by_src[src_ip].add(dst_ip)
            if cat == "DNS":
                dns_bytes_by_src[src_ip] += b

    # Construction Top Talkers
    top_talkers: List[Dict[str, Any]] = []
    for src_ip, agg in sorted(talkers_agg.items(), key=lambda kv: -kv[1]["bytes"])[:20]:
        meta = _resolve_ip_meta(src_ip, enrichment)
        top_cat = max(agg["cats"].items(), key=lambda x: x[1])[0] if agg["cats"] else "Other"
        share_pct = round((agg["bytes"] / total_bytes) * 100.0, 2) if total_bytes > 0 else 0.0
        top_talkers.append({
            "src_ip": src_ip,
            "hostname": meta["hostname"],
            "site": meta["site"],
            "vendor": meta["vendor"],
            "device_type": meta["device_type"],
            "known": meta["known"],
            "bytes": agg["bytes"],
            "packets": agg["packets"],
            "flows": agg["flows"],
            "share_pct": share_pct,
            "unique_destinations": len(agg["dsts"]),
            "top_app": top_cat,
        })

    # Construction Top Destinations
    top_destinations: List[Dict[str, Any]] = []
    for dst_ip, agg in sorted(dests_agg.items(), key=lambda kv: -kv[1]["bytes"])[:20]:
        meta = _resolve_ip_meta(dst_ip, enrichment)
        share_pct = round((agg["bytes"] / total_bytes) * 100.0, 2) if total_bytes > 0 else 0.0
        top_destinations.append({
            "dst_ip": dst_ip,
            "hostname": meta["hostname"],
            "site": meta["site"],
            "vendor": meta["vendor"],
            "is_external": not _is_private_or_internal_ip(dst_ip),
            "bytes": agg["bytes"],
            "packets": agg["packets"],
            "flows": agg["flows"],
            "share_pct": share_pct,
            "unique_sources": len(agg["srcs"]),
        })

    # Ventilation Applicative
    app_breakdown: List[Dict[str, Any]] = []
    for cat_data in sorted(app_agg.values(), key=lambda x: -x["bytes"]):
        if cat_data["flows"] == 0:
            continue
        share_pct = round((cat_data["bytes"] / total_bytes) * 100.0, 2) if total_bytes > 0 else 0.0
        app_breakdown.append({**cat_data, "share_pct": share_pct})

    # Détection d'anomalies (Exfiltration / Volume / Scan latéral / DNS)
    anomalies: List[Dict[str, Any]] = []

    for src_ip, ext in external_egress_by_src.items():
        if ext["bytes"] >= _EXFIL_HIGH_BYTES:
            meta = _resolve_ip_meta(src_ip, enrichment)
            sev = "CRITIQUE" if ext["bytes"] >= _EXFIL_CRITICAL_BYTES else "HAUTE"
            anomalies.append({
                "type": "EXTERNAL_EXFILTRATION_RISK",
                "severity": sev,
                "src_ip": src_ip,
                "hostname": meta["hostname"],
                "site": meta["site"],
                "bytes": ext["bytes"],
                "detail": (
                    f"Émission volumineuse vers {len(ext['dsts'])} destination(s) externe(s) "
                    f"({round(ext['bytes'] / (1024 * 1024), 1)} Mo sur {hours}h)."
                ),
            })

    if len(talkers_agg) >= 3 and total_bytes >= _DOMINANCE_MIN_BYTES:
        for t in top_talkers[:3]:
            if t["share_pct"] >= _DOMINANCE_SHARE_PCT and t["bytes"] >= _DOMINANCE_MIN_BYTES:
                anomalies.append({
                    "type": "VOLUME_DOMINANCE_ANOMALY",
                    "severity": "HAUTE",
                    "src_ip": t["src_ip"],
                    "hostname": t["hostname"],
                    "site": t["site"],
                    "bytes": t["bytes"],
                    "detail": (
                        f"Un seul émetteur concentre {t['share_pct']}% du volume total "
                        f"({round(t['bytes'] / (1024 * 1024), 1)} Mo)."
                    ),
                })

    for src_ip, targets in lateral_targets_by_src.items():
        if len(targets) >= _LATERAL_FANOUT_THRESHOLD:
            meta = _resolve_ip_meta(src_ip, enrichment)
            anomalies.append({
                "type": "LATERAL_SCAN_ANOMALY",
                "severity": "CRITIQUE",
                "src_ip": src_ip,
                "hostname": meta["hostname"],
                "site": meta["site"],
                "bytes": talkers_agg[src_ip]["bytes"],
                "detail": (
                    f"Scan / fan-out latéral suspect sur ports sensibles (SMB/RDP/SSH) : "
                    f"{len(targets)} hôtes distincts contactés."
                ),
            })

    for src_ip, dns_bytes in dns_bytes_by_src.items():
        if dns_bytes >= _DNS_TUNNEL_BYTES:
            meta = _resolve_ip_meta(src_ip, enrichment)
            anomalies.append({
                "type": "DNS_VOLUME_ANOMALY",
                "severity": "HAUTE",
                "src_ip": src_ip,
                "hostname": meta["hostname"],
                "site": meta["site"],
                "bytes": dns_bytes,
                "detail": (
                    f"Volume DNS inhabituel ({round(dns_bytes / (1024 * 1024), 1)} Mo) — "
                    f"risque de tunneling DNS ou boucle de résolution."
                ),
            })

    sev_rank = {"CRITIQUE": 0, "HAUTE": 1, "MOYENNE": 2}
    anomalies.sort(key=lambda a: (sev_rank.get(a["severity"], 9), -a["bytes"]))

    # Exporteurs actifs enrichis
    exporters: List[Dict[str, Any]] = []
    for exp_ip, e in sorted(exporters_agg.items(), key=lambda kv: -kv[1]["bytes"]):
        meta = _resolve_ip_meta(exp_ip, enrichment)
        exporters.append({
            "exporter_ip": exp_ip,
            "hostname": meta["hostname"],
            "site": meta["site"],
            "bytes": e["bytes"],
            "packets": e["packets"],
            "flows": e["flows"],
        })

    return {
        "status": "OK",
        "has_data": True,
        "hours": hours,
        "collector": collector,
        "summary": {
            "total_bytes": total_bytes,
            "total_packets": total_packets,
            "total_flows": total_flows,
            "unique_talkers": len(talkers_agg),
            "unique_destinations": len(dests_agg),
            "active_exporters": len(exporters_agg),
            "anomaly_count": len(anomalies),
            "last_seen": last_seen,
        },
        "top_talkers": top_talkers,
        "top_destinations": top_destinations,
        "app_breakdown": app_breakdown,
        "anomalies": anomalies,
        "exporters": exporters,
        "message": None,
        "generated_at": _now_iso(),
    }


def _is_udp_port_bound(port: int) -> bool:
    """
    Vérifie de manière non destructive si le port UDP `port` est déjà lié/en écoute.
    Retourne True si le collecteur interne NAICA tourne ou si un processus écoute déjà sur ce port.
    """
    try:
        from naica.collect.flow_collector import get_collector
        c = get_collector()
        if c and bool(getattr(c, "_running", False)):
            c_port = int(getattr(c, "port", getattr(c, "listen_port", port)))
            if c_port == port:
                return True
    except Exception:
        pass

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", int(port)))
        return False
    except OSError:
        return True
    finally:
        try:
            sock.close()
        except Exception:
            pass


def get_collector_status(
    collector_ip: str = DEFAULT_COLLECTOR_IP,
    collector_port: int = DEFAULT_COLLECTOR_PORT,
) -> Dict[str, Any]:
    """
    Inspecte la table SQLite `flows` (volume total, exporteurs distincts, dernier horodatage)
    et vérifie de façon non destructive si le port UDP `collector_port` est lié/en écoute.
    """
    flows_total = 0
    active_exporters: List[str] = []
    latest_flow_at: Optional[str] = None

    try:
        with db.get_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt, MAX(collected_at) AS latest FROM flows"
            ).fetchone()
            if row is not None:
                flows_total = int(row["cnt"] or 0)
                latest_flow_at = str(row["latest"]) if row["latest"] else None

            exp_rows = conn.execute(
                "SELECT DISTINCT exporter_ip FROM flows "
                "WHERE exporter_ip IS NOT NULL AND TRIM(exporter_ip) != '' "
                "ORDER BY exporter_ip"
            ).fetchall()
            active_exporters = [str(r["exporter_ip"]).strip() for r in exp_rows if r["exporter_ip"]]
    except Exception:
        flows_total = 0
        active_exporters = []
        latest_flow_at = None

    listening_or_bound = _is_udp_port_bound(collector_port)
    status = "RECEIVING_FLOWS" if flows_total > 0 else "WAITING_FOR_EXPORTERS"

    return {
        "collector_ip": collector_ip,
        "collector_port": collector_port,
        "flows_total": flows_total,
        "active_exporters": active_exporters,
        "latest_flow_at": latest_flow_at,
        "listening_or_bound": listening_or_bound,
        "status": status,
    }


def build_deployment_bundle(
    collector_ip: str = DEFAULT_COLLECTOR_IP,
    collector_port: int = DEFAULT_COLLECTOR_PORT,
) -> Dict[str, Any]:
    """
    Consolide en un seul script texte prêt à copier/télécharger les configurations CLI NetFlow/IPFIX
    de tous les équipements `SUPPORTED_HARDWARE_ASIC` (FortiGates + Catalyst 9200L/9300/9500),
    accompagné de la justification d'exclusion des commutateurs 2960 / 3560 / 3750.
    """
    readiness = build_netflow_readiness(
        collector_ip=collector_ip,
        collector_port=collector_port,
    )
    devices = readiness.get("devices", [])
    summary = readiness.get("summary", {})

    supported = [
        d for d in devices
        if d.get("tier") == "SUPPORTED_HARDWARE_ASIC" and d.get("cli_config")
    ]
    excluded = [d for d in devices if d.get("tier") != "SUPPORTED_HARDWARE_ASIC"]

    partial_count = int(summary.get("partial_count", 0))
    risky_count = int(summary.get("risky_cpu_count", 0))
    unsupported_count = int(summary.get("unsupported_count", 0))
    fortigate_count = sum(1 for d in supported if d.get("platform") == "fortigate")
    catalyst_9k_count = sum(1 for d in supported if d.get("platform") == "cisco_ios_xe_fnf")

    exclusion_summary = (
        f"{len(excluded)} commutateur(s) d'accès/distribution sont volontairement exclus de ce pack "
        f"({unsupported_count} Catalyst 2960/2960+/2960-S/2960-L à ASIC L2 pur sans NetFlow, "
        f"{risky_count} Catalyst 3560/3750 sans offload matériel présentant un risque élevé de saturation CPU, "
        f"et {partial_count} Catalyst 2960-X/XR limités à NetFlow-Lite échantillonné). "
        f"Le trafic de ces commutateurs est capturé sans impact CPU en amont sur les {fortigate_count} FortiGate(s) "
        f"(offload ASIC NP6/NP7/SoC4) et {catalyst_9k_count} Catalyst 9200L/9300/9500 (ASIC UADP)."
    )

    generated_at = readiness.get("generated_at") or _now_iso()
    lines: List[str] = [
        "=" * 78,
        "NAICA — PACK DE DÉPLOIEMENT EXPORTEURS NETFLOW / IPFIX (ASIC CIBLÉ)",
        "=" * 78,
        f"Généré le          : {generated_at}",
        f"Collecteur cible   : UDP {collector_ip}:{collector_port}",
        f"Équipements inclus : {len(supported)} ({fortigate_count} FortiGate(s) + {catalyst_9k_count} Catalyst 9200L/9300/9500)",
        f"Équipements exclus : {len(excluded)} (2960 / 2960-X / 3560 / 3750)",
        "",
        "-" * 78,
        "POURQUOI LES COMMUTATEURS 2960 / 3560 / 3750 SONT VOLONTAIREMENT EXCLUS :",
        "-" * 78,
        f"- Catalyst 2960 / 2960+ / 2960-S / 2960-L ({unsupported_count}) : ASIC L2 uniquement, aucun support NetFlow.",
        f"- Catalyst 3560 / 3750 ({risky_count}) : export logiciel sans ASIC NetFlow, risque critique de saturation CPU.",
        f"- Catalyst 2960-X / 2960-XR ({partial_count}) : NetFlow-Lite échantillonné uniquement (visibilité incomplète).",
        "=> Stratégie NAICA : export 100% ASIC (0% pénalité CPU) sur les FortiGates et Catalyst 9200L/9300 en amont.",
        "",
    ]

    if not supported:
        lines.append("# Aucun équipement SUPPORTED_HARDWARE_ASIC détecté dans l'inventaire NAICA.")
    else:
        total_inc = len(supported)
        for idx, dev in enumerate(supported, start=1):
            ip_label = dev.get("ip") or "IP inconnue"
            lines.extend([
                "=" * 78,
                f"[{idx}/{total_inc}] {dev['hostname']} | Site: {dev['site']} | Modèle: {dev['model']} | IP: {ip_label}",
                f"Plateforme: {dev['platform']} | Protocole: {dev['protocol']} | CPU: {dev['cpu_impact']}",
                "=" * 78,
                str(dev["cli_config"]).rstrip(),
                "",
            ])

    lines.extend([
        "-" * 78,
        "COMMANDES DE VÉRIFICATION POST-DÉPLOIEMENT :",
        "-" * 78,
        "# FortiGate : diagnose test application sflowd 3   |   get system netflow",
        "! IOS-XE    : show flow exporter NAICA-EXPORTER statistics",
        "! IOS-XE    : show flow monitor NAICA-FLOW-MONITOR cache format table",
        "=" * 78,
    ])

    bundle_text = "\n".join(lines) + "\n"
    safe_ip = re.sub(r"[^0-9A-Za-z_-]+", "-", str(collector_ip).strip() or DEFAULT_COLLECTOR_IP)
    filename = f"naica-netflow-bundle-{safe_ip}-udp{collector_port}.txt"

    return {
        "generated_at": generated_at,
        "collector_ip": collector_ip,
        "collector_port": collector_port,
        "filename": filename,
        "included_count": len(supported),
        "fortigate_count": fortigate_count,
        "catalyst_9k_count": catalyst_9k_count,
        "excluded_count": len(excluded),
        "excluded_breakdown": {
            "partial_netflow_lite": partial_count,
            "risky_software_cpu": risky_count,
            "unsupported_hardware": unsupported_count,
        },
        "included_devices": [
            {
                "hostname": d["hostname"],
                "ip": d.get("ip"),
                "site": d["site"],
                "model": d["model"],
                "platform": d["platform"],
                "protocol": d["protocol"],
            }
            for d in supported
        ],
        "exclusion_summary": exclusion_summary,
        "bundle_text": bundle_text,
    }
