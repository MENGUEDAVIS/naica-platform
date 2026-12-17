"""
NAICA — Chantier A : Correction d'Inventaire & Détection Serveurs Multi-NIC.

Fournit :
- Détection automatique des serveurs multi-interfaces (Multi-NIC) :
  1. MACs consécutives (même OUI, 6 derniers hex à distance <= 4) rattachées à au moins un serveur
     connu (`role == 'server'`) ou constructeur serveur (IBM, Dell, HPE, VMware, Proxmox…).
  2. Même IP observée sur plusieurs MACs (NIC teaming / agrégation / redondance active-standby).
  3. Associations Multi-NIC explicitement confirmées et persistées dans `server_nic_bindings`.
- Vue consolidée d'hygiène d'inventaire (`build_inventory_correction_overview`) :
  - Clusters Multi-NIC
  - Serveurs détectés hors inventaire (candidats à promouvoir)
  - Serveurs inactifs / fantômes (hors ligne et sans trace ARP/MAC)
  - Serveurs actifs
- Actions d'écriture ciblées :
  - `promote_host_to_server`
  - `confirm_multi_nic_binding`
  - `retire_device`
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from naica.analyze.ipam import build_ipam
from naica.database import db

_TS_FMT = "%Y-%m-%d %H:%M:%S"

# Constructeurs typiquement serveur pour la détection de MACs consécutives
_SERVER_VENDOR_KEYWORDS = (
    "ibm",
    "dell",
    "hewlett",
    "hpe",
    "hp enterprise",
    "vmware",
    "proxmox",
    "supermicro",
    "nutanix",
    "fujitsu",
    "cisco ucs",
)

# Rôles d'infrastructure réseau (à ne pas confondre avec des serveurs lors du groupement MAC)
_NETWORK_INFRA_ROLES = {
    "core",
    "distribution",
    "access",
    "poe",
    "firewall",
    "router",
    "switch",
    "wan",
    "ap",
    "wlc",
}

# Plage d'adresses IP serveurs Bonaberi (10.68.0.1 – 10.68.0.34)
_BONABERI_SERVER_START = int(ipaddress.IPv4Address("10.68.0.1"))
_BONABERI_SERVER_END = int(ipaddress.IPv4Address("10.68.0.34"))

CONSECUTIVE_MAC_MAX_DISTANCE = 4


def _now() -> str:
    return datetime.now().strftime(_TS_FMT)


def _normalize_mac_hex(mac: Optional[str]) -> Optional[str]:
    """Normalise une adresse MAC en 12 caractères hexadécimaux minuscules."""
    if not mac:
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    if len(cleaned) != 12:
        return None
    return cleaned


def _mac_oui_and_nic(mac_hex: str) -> Tuple[str, int]:
    """Retourne (OUI 6 hex, entier des 6 derniers hex)."""
    return mac_hex[:6], int(mac_hex[6:12], 16)


def _is_server_vendor(vendor: Optional[str]) -> bool:
    v = (vendor or "").lower()
    if not v:
        return False
    return any(kw in v for kw in _SERVER_VENDOR_KEYWORDS)


def _is_in_bonaberi_server_range(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        addr = int(ipaddress.IPv4Address(ip))
        return _BONABERI_SERVER_START <= addr <= _BONABERI_SERVER_END
    except ValueError:
        return False


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (value or "cluster").lower()).strip("-")
    return slug or "cluster"


def _ip_sort_key(ip: Optional[str]) -> Tuple[int, int, int, int]:
    if not ip:
        return (999, 999, 999, 999)
    parts = ip.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return tuple(int(p) for p in parts)  # type: ignore[return-value]
    return (999, 999, 999, 999)


# ---------------------------------------------------------------------------
# Schéma SQLite
# ---------------------------------------------------------------------------

def ensure_inventory_correction_tables() -> None:
    """Crée la table `server_nic_bindings` si elle n'existe pas encore."""
    with db.get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS server_nic_bindings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_hostname TEXT NOT NULL,
                primary_ip TEXT,
                nic_ip TEXT,
                nic_mac TEXT,
                switch_hostname TEXT,
                switch_port TEXT,
                vlan TEXT,
                vendor TEXT,
                detected_via TEXT,
                confirmed INTEGER DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_server_nic_bindings_host "
            "ON server_nic_bindings(server_hostname)"
        )
        conn.commit()


def _load_saved_bindings() -> List[Dict[str, Any]]:
    """Lit les liaisons Multi-NIC persistées en lecture seule (ne crée jamais de table en GET)."""
    try:
        with db.get_conn() as conn:
            rows = conn.execute(
                """
                SELECT id, server_hostname, primary_ip, nic_ip, nic_mac,
                       switch_hostname, switch_port, vlan, vendor,
                       detected_via, confirmed, created_at
                FROM server_nic_bindings
                ORDER BY server_hostname, id
                """
            ).fetchall()
            return [dict(r) for r in rows]
    except sqlite3.OperationalError:
        return []


# ---------------------------------------------------------------------------
# Détection Multi-NIC
# ---------------------------------------------------------------------------

def _build_nic_entry(
    host: Dict[str, Any],
    dev_by_ip: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    ip = host.get("ip")
    dev = dev_by_ip.get(ip) if ip else None
    role = (dev.get("role") or None) if dev else None
    in_inv = bool(dev is not None and (role or "").lower() != "retired")
    vlan = host.get("vlan")
    return {
        "ip": ip,
        "mac": host.get("mac"),
        "vendor": host.get("vendor") or host.get("vendor_short"),
        "switch": host.get("device"),
        "port": host.get("port"),
        "vlan": str(vlan) if vlan is not None else None,
        "in_inventory": in_inv,
        "role": role,
    }


def _dedupe_nics(nics: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Déduplique les NICs par (mac_norm, ip, switch, port) en conservant l'ordre."""
    seen: Set[Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]] = set()
    out: List[Dict[str, Any]] = []
    for n in nics:
        key = (
            _normalize_mac_hex(n.get("mac")) or n.get("mac"),
            n.get("ip"),
            n.get("switch"),
            n.get("port"),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(n)
    return out


def _detect_multi_nic_from_data(
    ipam: Dict[str, Any],
    devices: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Cœur de la détection Multi-NIC (réutilisable sans double appel à `build_ipam()`)."""
    dev_by_ip: Dict[str, Dict[str, Any]] = {
        d["ip"]: d for d in devices if d.get("ip")
    }
    dev_by_hostname: Dict[str, Dict[str, Any]] = {
        d["hostname"]: d for d in devices if d.get("hostname")
    }

    # Filtrer les hôtes IPAM réellement observés (avec MAC)
    observed_hosts: List[Dict[str, Any]] = []
    for h in ipam.get("hosts") or []:
        mac_hex = _normalize_mac_hex(h.get("mac"))
        if not mac_hex:
            continue
        # Ignorer les entrées purement inventaire sans observation réseau
        if h.get("via") == "inventaire":
            continue
        observed_hosts.append({**h, "_mac_hex": mac_hex})

    # Indexation des liaisons sauvegardées par serveur
    saved_bindings = _load_saved_bindings()
    bindings_by_host: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for b in saved_bindings:
        bindings_by_host[b["server_hostname"]].append(b)

    clusters: List[Dict[str, Any]] = []
    used_host_indices: Set[int] = set()
    matched_binding_hosts: Set[str] = set()

    # ------------------------------------------------------------------
    # 1. Même IP sur plusieurs MACs (NIC teaming / redondance)
    # ------------------------------------------------------------------
    by_ip: Dict[str, List[int]] = defaultdict(list)
    for idx, h in enumerate(observed_hosts):
        if h.get("ip"):
            by_ip[h["ip"]].append(idx)

    for ip, indices in sorted(by_ip.items(), key=lambda kv: _ip_sort_key(kv[0])):
        distinct_macs = {observed_hosts[i]["_mac_hex"] for i in indices}
        if len(distinct_macs) < 2:
            continue

        dev = dev_by_ip.get(ip)
        # Ne pas classer un équipement réseau pur comme serveur multi-NIC
        if dev and (dev.get("role") or "").lower() in _NETWORK_INFRA_ROLES:
            continue

        used_host_indices.update(indices)
        group_hosts = [observed_hosts[i] for i in indices]
        nics = _dedupe_nics([_build_nic_entry(h, dev_by_ip) for h in group_hosts])

        primary_hostname = (
            (dev["hostname"] if dev else None)
            or next((h.get("name") for h in group_hosts if h.get("name")), None)
            or ip
        )
        site = (
            (dev.get("site") if dev else None)
            or next((h.get("site") for h in group_hosts if h.get("site")), None)
        )
        switches = {n["switch"] for n in nics if n.get("switch")}

        clusters.append(
            {
                "cluster_id": f"mnic-{_slugify(primary_hostname)}",
                "primary_hostname": primary_hostname,
                "primary_ip": ip,
                "site": site,
                "detection_reason": "SAME_IP_MULTI_MAC_TEAMING",
                "redundant_switches": len(switches) >= 2,
                "nics": nics,
                "confirmed": False,
            }
        )

    # ------------------------------------------------------------------
    # 2. MACs consécutives (même OUI, distance <= 4)
    # ------------------------------------------------------------------
    # Union-Find sur les hôtes non déjà consommés par same-IP teaming
    remaining_indices = [i for i in range(len(observed_hosts)) if i not in used_host_indices]
    by_oui: Dict[str, List[Tuple[int, int]]] = defaultdict(list)
    for idx in remaining_indices:
        oui, nic_val = _mac_oui_and_nic(observed_hosts[idx]["_mac_hex"])
        by_oui[oui].append((nic_val, idx))

    for oui, entries in by_oui.items():
        if len(entries) < 2:
            continue
        entries.sort(key=lambda t: t[0])

        # Partition en composantes connexes où deux éléments consécutifs ont distance <= 4
        components: List[List[int]] = []
        current: List[int] = [entries[0][1]]
        prev_val = entries[0][0]
        for nic_val, idx in entries[1:]:
            if nic_val - prev_val <= CONSECUTIVE_MAC_MAX_DISTANCE:
                current.append(idx)
            else:
                if len(current) >= 2:
                    components.append(current)
                current = [idx]
            prev_val = nic_val
        if len(current) >= 2:
            components.append(current)

        for comp in components:
            group_hosts = [observed_hosts[i] for i in comp]
            distinct_macs = {h["_mac_hex"] for h in group_hosts}
            if len(distinct_macs) < 2:
                continue

            # Vérifier qu'au moins un hôte est un serveur connu, type Serveur ou vendeur serveur
            has_known_server = False
            has_server_vendor = False
            has_server_type = False
            all_infra = True
            for h in group_hosts:
                dev = dev_by_ip.get(h.get("ip") or "")
                role = (dev.get("role") or "").lower() if dev else ""
                if role == "server":
                    has_known_server = True
                    all_infra = False
                elif role in _NETWORK_INFRA_ROLES:
                    pass
                else:
                    all_infra = False
                if (h.get("type") or "") == "Serveur":
                    has_server_type = True
                if _is_server_vendor(h.get("vendor")):
                    has_server_vendor = True

            if all_infra:
                continue
            if not (has_known_server or has_server_vendor or has_server_type):
                continue

            # Choisir le serveur principal : priorité au device inventorié `role == 'server'`,
            # puis device inventorié quelconque, puis plus petite IP.
            primary_dev = None
            for h in sorted(group_hosts, key=lambda x: _ip_sort_key(x.get("ip"))):
                dev = dev_by_ip.get(h.get("ip") or "")
                if dev and (dev.get("role") or "").lower() == "server":
                    primary_dev = dev
                    break
            if primary_dev is None:
                for h in sorted(group_hosts, key=lambda x: _ip_sort_key(x.get("ip"))):
                    dev = dev_by_ip.get(h.get("ip") or "")
                    if dev:
                        primary_dev = dev
                        break

            sorted_hosts = sorted(group_hosts, key=lambda x: _ip_sort_key(x.get("ip")))
            primary_ip = (
                primary_dev["ip"]
                if primary_dev and primary_dev.get("ip")
                else sorted_hosts[0].get("ip")
            )
            primary_hostname = (
                primary_dev["hostname"]
                if primary_dev
                else next((h.get("name") for h in sorted_hosts if h.get("name")), None)
                or primary_ip
                or f"server-{oui}"
            )
            site = (
                (primary_dev.get("site") if primary_dev else None)
                or next((h.get("site") for h in sorted_hosts if h.get("site")), None)
            )
            nics = _dedupe_nics([_build_nic_entry(h, dev_by_ip) for h in sorted_hosts])
            switches = {n["switch"] for n in nics if n.get("switch")}

            clusters.append(
                {
                    "cluster_id": f"mnic-{_slugify(primary_hostname)}",
                    "primary_hostname": primary_hostname,
                    "primary_ip": primary_ip,
                    "site": site,
                    "detection_reason": "CONSECUTIVE_MAC_DUAL_PORT",
                    "redundant_switches": len(switches) >= 2,
                    "nics": nics,
                    "confirmed": False,
                }
            )

    # ------------------------------------------------------------------
    # 3. Fusionner avec les liaisons explicitement sauvegardées
    # ------------------------------------------------------------------
    for cluster in clusters:
        c_host = cluster["primary_hostname"]
        c_ip = cluster.get("primary_ip")
        c_macs = {_normalize_mac_hex(n.get("mac")) for n in cluster["nics"] if n.get("mac")}

        for b_host, rows in bindings_by_host.items():
            b_ips = {r.get("primary_ip") for r in rows if r.get("primary_ip")} | {
                r.get("nic_ip") for r in rows if r.get("nic_ip")
            }
            b_macs = {_normalize_mac_hex(r.get("nic_mac")) for r in rows if r.get("nic_mac")}
            if (
                b_host == c_host
                or (c_ip and c_ip in b_ips)
                or (c_macs and b_macs and bool(c_macs & b_macs))
            ):
                matched_binding_hosts.add(b_host)
                if any(r.get("confirmed") for r in rows):
                    cluster["confirmed"] = True
                # Ajouter les NICs manuelles éventuellement absentes de la collecte courante
                for r in rows:
                    r_mac_norm = _normalize_mac_hex(r.get("nic_mac"))
                    if r_mac_norm and r_mac_norm in c_macs:
                        continue
                    dev = dev_by_ip.get(r.get("nic_ip") or "")
                    role = (dev.get("role") or None) if dev else None
                    cluster["nics"].append(
                        {
                            "ip": r.get("nic_ip"),
                            "mac": r.get("nic_mac"),
                            "vendor": r.get("vendor"),
                            "switch": r.get("switch_hostname"),
                            "port": r.get("switch_port"),
                            "vlan": str(r["vlan"]) if r.get("vlan") is not None else None,
                            "in_inventory": bool(dev is not None and (role or "").lower() != "retired"),
                            "role": role,
                        }
                    )
                cluster["nics"] = _dedupe_nics(cluster["nics"])
                switches = {n["switch"] for n in cluster["nics"] if n.get("switch")}
                cluster["redundant_switches"] = len(switches) >= 2

    # Liaisons manuelles non présentes dans la détection auto
    for b_host, rows in sorted(bindings_by_host.items()):
        if b_host in matched_binding_hosts:
            continue
        dev = dev_by_hostname.get(b_host)
        primary_ip = (
            next((r.get("primary_ip") for r in rows if r.get("primary_ip")), None)
            or (dev.get("ip") if dev else None)
            or next((r.get("nic_ip") for r in rows if r.get("nic_ip")), None)
        )
        nics: List[Dict[str, Any]] = []
        for r in rows:
            n_dev = dev_by_ip.get(r.get("nic_ip") or "")
            n_role = (n_dev.get("role") or None) if n_dev else None
            nics.append(
                {
                    "ip": r.get("nic_ip"),
                    "mac": r.get("nic_mac"),
                    "vendor": r.get("vendor"),
                    "switch": r.get("switch_hostname"),
                    "port": r.get("switch_port"),
                    "vlan": str(r["vlan"]) if r.get("vlan") is not None else None,
                    "in_inventory": bool(n_dev is not None and (n_role or "").lower() != "retired"),
                    "role": n_role,
                }
            )
        nics = _dedupe_nics(nics)
        switches = {n["switch"] for n in nics if n.get("switch")}
        clusters.append(
            {
                "cluster_id": f"mnic-{_slugify(b_host)}",
                "primary_hostname": b_host,
                "primary_ip": primary_ip,
                "site": dev.get("site") if dev else None,
                "detection_reason": "MANUAL_BINDING",
                "redundant_switches": len(switches) >= 2,
                "nics": nics,
                "confirmed": bool(any(r.get("confirmed") for r in rows)),
            }
        )

    # Assurer l'unicité des cluster_id et trier par IP principale
    seen_ids: Dict[str, int] = {}
    for c in clusters:
        cid = c["cluster_id"]
        if cid in seen_ids:
            seen_ids[cid] += 1
            c["cluster_id"] = f"{cid}-{seen_ids[cid]}"
        else:
            seen_ids[cid] = 1

    clusters.sort(key=lambda c: _ip_sort_key(c.get("primary_ip")))
    return clusters


def detect_multi_nic_servers() -> List[Dict[str, Any]]:
    """Détecte les serveurs multi-interfaces (Multi-NIC) à partir d'IPAM, de l'inventaire et des liaisons sauvées."""
    devices = db.list_devices()
    ipam = build_ipam()
    return _detect_multi_nic_from_data(ipam, devices)


# ---------------------------------------------------------------------------
# Vue consolidée d'hygiène et correction d'inventaire
# ---------------------------------------------------------------------------

def build_inventory_correction_overview() -> Dict[str, Any]:
    """Construit la vue complète de correction d'inventaire (Multi-NIC, hors inventaire, inactifs, actifs)."""
    devices = db.list_devices()
    ipam = build_ipam()
    hosts = ipam.get("hosts") or []

    multi_nic_clusters = _detect_multi_nic_from_data(ipam, devices)

    # Index IPAM des hôtes actifs en ARP/MAC (hors entrées purement inventaire)
    arp_hosts_by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for h in hosts:
        ip = h.get("ip")
        if ip and h.get("mac") and h.get("via") != "inventaire":
            arp_hosts_by_ip[ip].append(h)

    dev_by_ip: Dict[str, Dict[str, Any]] = {
        d["ip"]: d for d in devices if d.get("ip")
    }

    # IPs non enregistrées appartenant à un cluster CONSECUTIVE_MAC_DUAL_PORT
    consecutive_nic_server: Dict[str, str] = {}
    for c in multi_nic_clusters:
        if c["detection_reason"] == "CONSECUTIVE_MAC_DUAL_PORT":
            for nic in c["nics"]:
                if nic.get("ip") and not nic.get("in_inventory"):
                    consecutive_nic_server[nic["ip"]] = c["primary_hostname"]

    # 1. Candidats serveurs non enregistrés dans `devices`
    unregistered_candidates: List[Dict[str, Any]] = []
    seen_candidate_ips: Set[str] = set()
    for h in hosts:
        ip = h.get("ip")
        if not ip or ip in dev_by_ip or ip in seen_candidate_ips:
            continue

        is_arp_active = bool(h.get("mac") and h.get("via") != "inventaire")
        reasons: List[str] = []
        related_server = consecutive_nic_server.get(ip)
        if related_server:
            reasons.append(f"MAC consécutive avec {related_server}")
        if (h.get("type") or "") == "Serveur":
            reasons.append("Classifié Serveur (IPAM)")
        if is_arp_active and _is_in_bonaberi_server_range(ip):
            reasons.append("Plage serveurs Bonaberi (10.68.0.1–34) actif ARP/MAC")

        if not reasons:
            continue

        seen_candidate_ips.add(ip)
        suggested = h.get("lldp_name") or (
            f"{related_server}-NIC2" if related_server else f"SRV-{ip.split('.')[-1]}"
        )
        unregistered_candidates.append(
            {
                "ip": ip,
                "mac": h.get("mac"),
                "suggested_hostname": suggested,
                "name": h.get("name"),
                "vendor": h.get("vendor") or h.get("vendor_short"),
                "switch": h.get("device"),
                "port": h.get("port"),
                "vlan": str(h["vlan"]) if h.get("vlan") is not None else None,
                "site": h.get("site") or ("Bonaberi" if _is_in_bonaberi_server_range(ip) else None),
                "type": h.get("type"),
                "related_server": related_server,
                "reasons": reasons,
                "reason": " · ".join(reasons),
            }
        )

    unregistered_candidates.sort(key=lambda x: _ip_sort_key(x.get("ip")))

    # 2. Serveurs inactifs / fantômes vs Serveurs actifs
    stale_or_offline_servers: List[Dict[str, Any]] = []
    active_servers: List[Dict[str, Any]] = []

    for d in devices:
        if (d.get("role") or "").lower() != "server":
            continue
        ip = d.get("ip")
        arp_entries = arp_hosts_by_ip.get(ip, []) if ip else []
        arp_seen = len(arp_entries) > 0
        is_online = d.get("is_online")
        first_arp = arp_entries[0] if arp_entries else {}

        if is_online in (0, False) and not arp_seen:
            stale_or_offline_servers.append(
                {
                    "id": d["id"],
                    "hostname": d["hostname"],
                    "ip": ip,
                    "site": d.get("site"),
                    "role": d.get("role"),
                    "is_online": False,
                    "arp_seen": False,
                    "last_ping": d.get("last_ping"),
                    "last_seen": d.get("last_seen"),
                    "note": d.get("note"),
                    "recommendation": (
                        "Serveur hors ligne sans trace ARP/MAC : vérifier son alimentation/câblage "
                        "ou archiver (retirer) de l'inventaire actif."
                    ),
                }
            )
        elif is_online in (1, True) or arp_seen:
            active_servers.append(
                {
                    "id": d["id"],
                    "hostname": d["hostname"],
                    "ip": ip,
                    "site": d.get("site"),
                    "role": d.get("role"),
                    "is_online": bool(is_online) if is_online is not None else None,
                    "snmp_enabled": bool(d.get("snmp_enabled")),
                    "arp_seen": arp_seen,
                    "mac": first_arp.get("mac"),
                    "switch": first_arp.get("device"),
                    "port": first_arp.get("port"),
                    "vlan": str(first_arp["vlan"]) if first_arp.get("vlan") is not None else None,
                    "last_ping": d.get("last_ping"),
                }
            )

    stale_or_offline_servers.sort(key=lambda x: _ip_sort_key(x.get("ip")))
    active_servers.sort(key=lambda x: _ip_sort_key(x.get("ip")))

    return {
        "generated_at": _now(),
        "multi_nic_clusters": multi_nic_clusters,
        "unregistered_server_candidates": unregistered_candidates,
        "stale_or_offline_servers": stale_or_offline_servers,
        "active_servers": active_servers,
        "summary": {
            "active_servers": len(active_servers),
            "stale_servers": len(stale_or_offline_servers),
            "multi_nic_clusters": len(multi_nic_clusters),
            "unregistered_candidates": len(unregistered_candidates),
            "confirmed_clusters": sum(1 for c in multi_nic_clusters if c.get("confirmed")),
            "redundant_clusters": sum(1 for c in multi_nic_clusters if c.get("redundant_switches")),
        },
    }


# ---------------------------------------------------------------------------
# Actions d'écriture
# ---------------------------------------------------------------------------

def promote_host_to_server(
    ip: str,
    hostname: str,
    site: str = "Bonaberi",
    snmp_enabled: bool = True,
    snmp_community: Optional[str] = None,
    note: Optional[str] = None,
) -> Dict[str, Any]:
    """Ajoute ou met à jour un hôte IPAM dans l'inventaire `devices` avec `role='server'`."""
    clean_ip = (ip or "").strip()
    clean_host = (hostname or "").strip()
    if not clean_ip:
        raise ValueError("L'adresse IP est obligatoire.")
    if not clean_host:
        raise ValueError("Le nom d'hôte (hostname) est obligatoire.")

    payload: Dict[str, Any] = {
        "hostname": clean_host,
        "ip": clean_ip,
        "site": (site or "Bonaberi").strip(),
        "role": "server",
        "snmp_enabled": 1 if snmp_enabled else 0,
    }
    if snmp_community is not None and snmp_community.strip():
        payload["snmp_community"] = snmp_community.strip()
    if note is not None and note.strip():
        payload["note"] = note.strip()

    device_id = db.upsert_device(payload)
    record = db.get_device(device_id)
    if not record:
        raise RuntimeError(f"Échec de lecture de l'équipement promu (id={device_id}).")
    return record


def confirm_multi_nic_binding(
    server_hostname: str,
    primary_ip: Optional[str],
    nics: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Persiste les associations Multi-NIC confirmées dans `server_nic_bindings`."""
    clean_host = (server_hostname or "").strip()
    if not clean_host:
        raise ValueError("Le nom d'hôte du serveur est obligatoire.")
    if not nics:
        raise ValueError("Au moins une interface NIC doit être fournie.")

    ensure_inventory_correction_tables()
    now = _now()
    saved: List[Dict[str, Any]] = []

    with db.get_conn() as conn:
        conn.execute(
            "DELETE FROM server_nic_bindings WHERE server_hostname = ?",
            (clean_host,),
        )
        for nic in nics:
            nic_ip = nic.get("ip") or nic.get("nic_ip")
            nic_mac = nic.get("mac") or nic.get("nic_mac")
            sw = nic.get("switch") or nic.get("switch_hostname")
            port = nic.get("port") or nic.get("switch_port")
            vlan = nic.get("vlan")
            vlan_str = str(vlan) if vlan is not None else None
            vendor = nic.get("vendor")
            detected_via = nic.get("detected_via") or "MANUAL_BINDING"

            cur = conn.execute(
                """
                INSERT INTO server_nic_bindings (
                    server_hostname, primary_ip, nic_ip, nic_mac,
                    switch_hostname, switch_port, vlan, vendor,
                    detected_via, confirmed, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    clean_host,
                    primary_ip,
                    nic_ip,
                    nic_mac,
                    sw,
                    port,
                    vlan_str,
                    vendor,
                    detected_via,
                    now,
                ),
            )
            saved.append(
                {
                    "id": cur.lastrowid,
                    "server_hostname": clean_host,
                    "primary_ip": primary_ip,
                    "nic_ip": nic_ip,
                    "nic_mac": nic_mac,
                    "switch_hostname": sw,
                    "switch_port": port,
                    "vlan": vlan_str,
                    "vendor": vendor,
                    "detected_via": detected_via,
                    "confirmed": 1,
                    "created_at": now,
                }
            )
        conn.commit()

    return {
        "ok": True,
        "server_hostname": clean_host,
        "primary_ip": primary_ip,
        "confirmed": True,
        "nics_saved": len(saved),
        "bindings": saved,
    }


def retire_device(
    device_id: int,
    reason: str = "Retiré de l'inventaire actif",
) -> Dict[str, Any]:
    """Archive un équipement en passant `role='retired'` et en journalisant la raison dans `note`."""
    device = db.get_device(device_id)
    if not device:
        raise ValueError(f"Équipement introuvable (id={device_id}).")

    clean_reason = (reason or "Retiré de l'inventaire actif").strip()
    stamp = _now()
    entry = f"[ARCHIVÉ {stamp[:10]}] {clean_reason}"
    existing_note = (device.get("note") or "").strip()
    new_note = f"{existing_note}\n{entry}" if existing_note else entry

    with db.get_conn() as conn:
        conn.execute(
            "UPDATE devices SET role = 'retired', note = ?, updated_at = ? WHERE id = ?",
            (new_note, stamp, device_id),
        )
        conn.commit()

    updated = db.get_device(device_id)
    if not updated:
        raise RuntimeError(f"Échec de lecture après archivage (id={device_id}).")
    return updated
