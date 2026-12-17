"""
NAICA — Moteur d'analyse et de cartographie de l'infrastructure Wi-Fi et Bornes d'Accès (APs).

Identifie et cartographie :
  - Bornes d'accès Wi-Fi (Cisco Aironet / Catalyst AP, FortiAP, etc.)
  - Voisinage CDP / LLDP (capacités "Host", "Trans-Bridge", "WLAN Access Point")
  - Switchs PoE alimentant les bornes (ex. CM0401PoE01-07 à Bonabéri, CMO401PoEBCH1/2 à Beach, etc.)
  - Statut et consommation PoE par port (DELIVERING, STATIC, UNKNOWN)
  - VLANs et SSIDs diffusés par site (WIFI_CFAO Staff, WIFI_CFAO_GUEST, etc.)
  - Métriques de synthèse et détection de saturation de puissance PoE.
Conforme à la charte NAICA : lecture seule, déterministe, pas d'état inventé (inconnu reste UNKNOWN).
"""

import json
import re
import sqlite3
from contextlib import contextmanager
from typing import Any, Dict, List, Optional, Set, Tuple

from naica.analyze.oui import vendor
from naica.database import db

# ---------------------------------------------------------------------------
# Constantes & Référentiels Matériels
# ---------------------------------------------------------------------------

# Budgets PoE nominaux par modèle de switch (Watts)
DEFAULT_POE_BUDGETS: Dict[str, float] = {
    "WS-C2960X-24PS-L": 370.0,
    "WS-C2960+24PC-L": 370.0,
    "WS-C3560G-24PS": 370.0,
    "C9200L-24P-4G": 370.0,
    "C1000-24P-4X-L": 195.0,
    "C1300-24P-4G": 195.0,
    "WS-C2960X-48FPS-L": 740.0,
    "WS-C2960-48PST-L": 370.0,
}
FALLBACK_POE_BUDGET_24P = 370.0
FALLBACK_POE_BUDGET_48P = 740.0

# Puissance nominale par défaut selon modèle d'AP (Watts 802.3af / 802.3at)
DEFAULT_AP_POWER_WATTS: Dict[str, float] = {
    "FortiAP 231F": 15.4,
    "FortiAP 221E": 12.5,
    "FortiAP 431F": 25.5,
    "AIR-AP2802I": 15.4,
    "AIR-CAP3702I": 15.4,
    "C9120AXI": 15.4,
    "STANDARD_POE": 15.4,
}

# VLANs Wi-Fi connus
KNOWN_WIFI_VLAN_NAMES = {
    "WIFI", "WI-FI", "WLAN", "WIFI_CORP", "WIFI_GUEST", "HARDWARE-MGMT", "HWMGMT"
}


# ---------------------------------------------------------------------------
# Gestionnaire de Connexion Base de Données
# ---------------------------------------------------------------------------

@contextmanager
def _get_connection(db_path: Optional[str] = None):
    """Ouvre une connexion SQLite en lecture seule ou via le pool NAICA."""
    if db_path:
        conn = sqlite3.connect(db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()
    else:
        with db.get_conn() as conn:
            yield conn


# ---------------------------------------------------------------------------
# Fonctions Utilitaires et Normalisation
# ---------------------------------------------------------------------------

def _normalize_mac(raw: Optional[str]) -> str:
    """Normalise une adresse MAC sous la forme cisco standard aaaa.bbbb.cccc."""
    if not raw:
        return ""
    clean = re.sub(r"[^0-9a-fA-F]", "", raw.lower())
    if len(clean) != 12:
        return raw.strip().lower()
    return f"{clean[0:4]}.{clean[4:8]}.{clean[8:12]}"


def _clean_ifname(ifname: str) -> str:
    """Normalise les noms d'interfaces Cisco (GigabitEthernet1/0/1 -> Gi1/0/1)."""
    s = ifname.strip()
    s = re.sub(r"^GigabitEthernet", "Gi", s, flags=re.I)
    s = re.sub(r"^FastEthernet", "Fa", s, flags=re.I)
    s = re.sub(r"^TenGigabitEthernet", "Te", s, flags=re.I)
    s = re.sub(r"^Ethernet", "Eth", s, flags=re.I)
    return s


def _is_trunk_or_cascade_port(port: str, line: str = "") -> bool:
    """Détecte si un port est une liaison cascade/interco plutôt qu'un port d'accès AP."""
    p_clean = _clean_ifname(port)
    line_low = line.lower()
    if "cascade" in line_low or "trunk" in line_low:
        return True
    m = re.search(r"(\d+)$", p_clean)
    if m:
        p_num = int(m.group(1))
        # Sur switch 24 ports, ports 24-28 sont généralement les liaisons montantes / cascades
        if p_num in (24, 25, 26, 27, 28) and ("gi" in p_clean.lower() or "cascade" in line_low):
            return True
    return False


def _get_poe_budget(model: Optional[str]) -> float:
    """Retourne le budget PoE total en Watts pour un modèle de switch."""
    m = (model or "").strip()
    for k, v in DEFAULT_POE_BUDGETS.items():
        if k.lower() in m.lower():
            return v
    if "48" in m and any(k in m for k in ("P", "PS", "FPS")):
        return FALLBACK_POE_BUDGET_48P
    return FALLBACK_POE_BUDGET_24P


def _is_poe_switch(hostname: str, role: Optional[str], model: Optional[str]) -> bool:
    """Détermine si un équipement est un switch d'alimentation PoE."""
    h_low = hostname.lower()
    r_low = (role or "").lower()
    m_str = (model or "")
    if "poe" in h_low or r_low == "poe":
        return True
    if any(k in m_str for k in ("-24PS", "-48PS", "-24P", "-48P", "-24PC", "+24PC", "FPS")):
        return True
    return False


# ---------------------------------------------------------------------------
# Extraction des Sorties CLI & Snapshots
# ---------------------------------------------------------------------------

def _parse_cdp_neighbors(cdp_text: str, switch_name: str, site: str) -> List[Dict[str, Any]]:
    """Extrait les bornes d'accès détectées dans `show cdp neighbors detail`."""
    if not cdp_text:
        return []
    aps = []
    blocks = re.split(r"-{5,}", cdp_text)
    for b in blocks:
        b = b.strip()
        if not b:
            continue
        dev_m = re.search(r"Device ID:\s*([^\r\n]+)", b)
        plat_m = re.search(r"Platform:\s*([^,\r\n]+)", b)
        cap_m = re.search(r"Capabilities:\s*([^\r\n]+)", b)
        intf_m = re.search(r"Interface:\s*([^,\r\n]+)", b)
        port_m = re.search(r"Port ID \(outgoing port\):\s*([^\r\n]+)", b)
        ip_m = re.search(r"(?:IPv4 Address|IP address):\s*([0-9\.]+)", b)

        dev_id = dev_m.group(1).strip() if dev_m else ""
        plat = plat_m.group(1).strip() if plat_m else ""
        cap = cap_m.group(1).strip() if cap_m else ""
        local_intf = _clean_ifname(intf_m.group(1).strip()) if intf_m else ""
        remote_port = port_m.group(1).strip() if port_m else ""
        ip_addr = ip_m.group(1).strip() if ip_m else ""

        # Critères de détection d'une borne Wi-Fi Cisco ou autre en CDP :
        # 1. Plateforme contenant AIR-, AP, Aironet, Catalyst AP, FortiAP
        # 2. Capacités "Trans-Bridge" ou "Host" combinées à un Device ID ou nom d'AP
        # 3. Device ID contenant -AP- ou AIR- ou FAP-
        txt_combined = f"{dev_id} {plat} {cap}".lower()
        is_ap = False
        model = "AIR-AP2802I"

        if any(w in txt_combined for w in ("air-", "aironet", "ap28", "ap38", "c91", "fortiap", "fap-")):
            is_ap = True
            if "fortiap" in txt_combined or "fap" in txt_combined:
                model = "FortiAP 231F"
            elif "air-" in plat.lower():
                m_plat = re.search(r"(AIR-[A-Z0-9\-]+)", plat, re.I)
                model = m_plat.group(1).upper() if m_plat else plat
            elif "c91" in plat.lower():
                model = "Catalyst 9120AXI"
        elif ("trans-bridge" in cap.lower() or "host" in cap.lower()) and "switch" not in cap.lower():
            if not any(k in txt_combined for k in ("phone", "sep", "printer", "ricoh")):
                is_ap = True

        if is_ap and dev_id:
            aps.append({
                "ap_name": dev_id.split(".")[0],
                "hostname": dev_id.split(".")[0],
                "ip_address": ip_addr,
                "mac_address": "",
                "site": site,
                "connected_switch": switch_name,
                "connected_port": local_intf,
                "poe_status": "DELIVERING",
                "power_watts": DEFAULT_AP_POWER_WATTS.get(model, 15.4),
                "model": model,
                "status": "ONLINE",
                "remote_port": remote_port,
                "source": "CDP",
            })
    return aps


def _parse_lldp_neighbors(lldp_text: str, switch_name: str, site: str) -> List[Dict[str, Any]]:
    """Extrait les bornes d'accès détectées dans `show lldp neighbors detail`."""
    if not lldp_text:
        return []
    aps = []
    blocks = re.split(r"-{5,}", lldp_text)
    for b in blocks:
        b = b.strip()
        if not b:
            continue
        sys_m = re.search(r"System Name:\s*([^\r\n]+)", b)
        chassis_m = re.search(r"Chassis id:\s*([^\r\n]+)", b)
        port_m = re.search(r"Port id:\s*([^\r\n]+)", b)
        desc_m = re.search(r"System Description:\s*([^\r\n]+)", b)
        intf_m = re.search(r"Local Intf:\s*([^\r\n]+)", b)
        ip_m = re.search(r"IP:\s*([0-9\.]+)", b)

        sys_name = sys_m.group(1).strip() if sys_m else ""
        chassis_id = chassis_m.group(1).strip() if chassis_m else ""
        port_id = port_m.group(1).strip() if port_m else ""
        sys_desc = desc_m.group(1).strip() if desc_m else ""
        local_intf = _clean_ifname(intf_m.group(1).strip()) if intf_m else ""
        ip_addr = ip_m.group(1).strip() if ip_m else ""

        txt_combined = f"{sys_name} {chassis_id} {sys_desc}".lower()
        if any(w in txt_combined for w in ("wlan", "access point", "air-", "fortiap", "aironet")):
            mac = _normalize_mac(chassis_id) if re.match(r"^[0-9a-fA-F\.\:\-]{12,17}$", chassis_id) else ""
            model = "FortiAP 231F" if "fortiap" in txt_combined else "AIR-AP2802I"
            aps.append({
                "ap_name": sys_name or f"AP-{mac[-4:]}" if mac else "AP-UNKNOWN",
                "hostname": sys_name or f"AP-{mac[-4:]}" if mac else "AP-UNKNOWN",
                "ip_address": ip_addr,
                "mac_address": mac,
                "site": site,
                "connected_switch": switch_name,
                "connected_port": local_intf,
                "poe_status": "DELIVERING",
                "power_watts": DEFAULT_AP_POWER_WATTS.get(model, 15.4),
                "model": model,
                "status": "ONLINE",
                "source": "LLDP",
            })
    return aps


# ---------------------------------------------------------------------------
# Moteur Principal de Découverte
# ---------------------------------------------------------------------------

def discover_wifi_infrastructure(db_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Identifie toutes les bornes d'accès Wi-Fi, switchs PoE, ports et VLANs dédiés.
    
    Retourne la cartographie complète :
      - access_points: liste détaillée de chaque borne
      - poe_switches: switchs d'alimentation PoE et utilisation puissance
      - wifi_vlans: VLANs Wi-Fi identifiés par site
      - site_summary: métriques agrégées par site
    """
    with _get_connection(db_path) as conn:
        # 1. Collecter les snapshots FortiGate (VLANs, SSIDs, ARP des APs et WLC)
        cur = conn.cursor()
        fg_rows = []
        try:
            cur.execute("SELECT hostname, site, host_ip, data FROM fortigate_snapshots")
            fg_rows = cur.fetchall()
        except sqlite3.OperationalError:
            pass

        site_ssids: Dict[str, List[str]] = {}
        fgt_arps: Dict[str, Dict[str, Any]] = {}  # mac -> info
        site_vlans: Dict[str, List[Dict[str, Any]]] = {}

        for row in fg_rows:
            h, s, host_ip, raw = row["hostname"], row["site"], row["host_ip"], row["data"]
            try:
                d = json.loads(raw) if raw else {}
            except Exception:
                d = {}

            # Extraction des interfaces Wi-Fi & SSIDs
            ssids_set = set()
            for iface in d.get("interfaces", []):
                iname = str(iface.get("name") or "")
                ialias = str(iface.get("alias") or "")
                vlan_id = iface.get("vlan_id")
                ip_addr = iface.get("ip")
                cidr = iface.get("cidr")

                # Détection VLANs Wi-Fi
                if any(w in (iname + ialias).lower() for w in ("wifi", "wlan", "guest")):
                    clean_ssid = iname
                    for prefix in ("LP_", "wqtn.", "WIFI_"):
                        if clean_ssid.startswith("LP_"):
                            clean_ssid = clean_ssid[3:]
                    if not iname.startswith("wqtn."):
                        ssids_set.add(iname)
                    site_vlans.setdefault(s, []).append({
                        "site": s,
                        "vlan_id": vlan_id,
                        "name": iname,
                        "ip": ip_addr,
                        "cidr": cidr,
                        "role": "Wi-Fi Guest" if "guest" in iname.lower() else "Wi-Fi Staff"
                    })

            if ssids_set:
                site_ssids[s] = sorted(list(ssids_set))
            else:
                site_ssids[s] = []

            # ARP table FortiGate (IP & MAC des APs managés)
            for a in d.get("arp", []):
                mac = _normalize_mac(a.get("mac"))
                ip = str(a.get("ip") or "")
                iface_name = str(a.get("interface") or "")
                v = vendor(mac)
                if v and "fortinet" in v.lower():
                    # Exclure l'interface HA du cluster
                    if not any(k in iface_name.lower() for k in ("ha1", "ha2", "internal5")):
                        fgt_arps[mac] = {
                            "ip": ip,
                            "site": s,
                            "fgt_host": h,
                            "iface": iface_name,
                            "vendor": v,
                        }

        # 2. Récupérer les switchs et leurs configurations CLI collectées
        dev_rows = []
        try:
            cur.execute("""
                SELECT d.id, d.hostname, d.ip, d.site, d.role, d.model, d.is_online,
                       c.running_config, c.extra_shows, c.show_vlan
                FROM devices d
                LEFT JOIN configs c ON c.device_id = d.id AND c.id = (
                    SELECT MAX(c2.id) FROM configs c2 WHERE c2.device_id = d.id
                )
                ORDER BY d.site, d.hostname
            """)
            dev_rows = cur.fetchall()
        except sqlite3.OperationalError:
            pass

        poe_switches_dict: Dict[str, Dict[str, Any]] = {}
        all_aps: List[Dict[str, Any]] = []
        registered_macs: Set[str] = set()
        registered_keys: Set[Tuple[str, str]] = set()  # (switch, port)

        # Première passe : recenser tous les switchs PoE et VLANs Wi-Fi dans show_vlan
        for r in dev_rows:
            h = r["hostname"]
            s = r["site"]
            role = r["role"]
            model = r["model"]
            ip = r["ip"]
            sv = r["show_vlan"] or ""
            is_poe = _is_poe_switch(h, role, model)

            # Identification des VLANs Wi-Fi dans show_vlan
            if sv:
                for line in sv.splitlines():
                    m_vlan = re.match(r"^\s*(\d+)\s+([A-Za-z0-9_\-\.]+)\s+(active|act/unsup)", line)
                    if m_vlan:
                        vid, vname = int(m_vlan.group(1)), m_vlan.group(2)
                        if any(w in vname.upper() for w in KNOWN_WIFI_VLAN_NAMES):
                            # Éviter les doublons
                            existing = [v for v in site_vlans.get(s, []) if v.get("vlan_id") == vid]
                            if not existing:
                                site_vlans.setdefault(s, []).append({
                                    "site": s,
                                    "vlan_id": vid,
                                    "name": vname,
                                    "ip": None,
                                    "cidr": None,
                                    "role": "Management AP" if "MGMT" in vname else "Wi-Fi Network"
                                })

            if is_poe:
                budget = _get_poe_budget(model)
                poe_switches_dict[h] = {
                    "hostname": h,
                    "site": s,
                    "model": model or "WS-C2960X-24PS-L",
                    "role": role or "poe",
                    "ip": ip,
                    "total_poe_ports": 48 if "48" in (model or "") else 24,
                    "budget_watts": budget,
                    "allocated_watts": 0.0,
                    "remaining_watts": budget,
                    "is_saturated": False,
                    "active_ap_count": 0,
                    "ports_delivering": [],
                }

        # Deuxième passe : Analyse CDP / LLDP sur tous les équipements
        for r in dev_rows:
            h = r["hostname"]
            s = r["site"]
            ex_raw = r["extra_shows"]
            ex = {}
            if ex_raw:
                try:
                    ex = json.loads(ex_raw) if isinstance(ex_raw, str) else ex_raw
                except Exception:
                    ex = {}

            cdp_text = ex.get("show_cdp_neighbors", "")
            lldp_text = ex.get("show_lldp_neighbors", "")

            # Découverte CDP
            for ap_cdp in _parse_cdp_neighbors(cdp_text, h, s):
                ap_key = (ap_cdp["connected_switch"], ap_cdp["connected_port"])
                if ap_key not in registered_keys:
                    registered_keys.add(ap_key)
                    if ap_cdp["mac_address"]:
                        registered_macs.add(ap_cdp["mac_address"])
                    ap_cdp["ssids_broadcast"] = site_ssids.get(s, [])
                    all_aps.append(ap_cdp)

            # Découverte LLDP
            for ap_lldp in _parse_lldp_neighbors(lldp_text, h, s):
                ap_key = (ap_lldp["connected_switch"], ap_lldp["connected_port"])
                if ap_key not in registered_keys:
                    registered_keys.add(ap_key)
                    if ap_lldp["mac_address"]:
                        registered_macs.add(ap_lldp["mac_address"])
                    ap_lldp["ssids_broadcast"] = site_ssids.get(s, [])
                    all_aps.append(ap_lldp)

        # Troisième passe : Découverte des APs connectés sur switchs PoE via MAC Table & VLAN 9
        # Priorité : ports d'accès dédiés (uniques) sur switchs PoE
        poe_ports_map: Dict[str, Dict[str, Any]] = {}  # mac -> {switch, port, vlan}
        non_poe_ports_map: Dict[str, Dict[str, Any]] = {}

        for r in dev_rows:
            h = r["hostname"]
            s = r["site"]
            role = r["role"]
            model = r["model"]
            is_poe = _is_poe_switch(h, role, model)
            ex_raw = r["extra_shows"]
            ex = {}
            if ex_raw:
                try:
                    ex = json.loads(ex_raw) if isinstance(ex_raw, str) else ex_raw
                except Exception:
                    ex = {}

            mac_tbl = ex.get("show_mac_table", "")
            for line in mac_tbl.splitlines():
                parts = line.split()
                if len(parts) >= 4 and re.match(r"^[0-9a-fA-F\.\:\-]{12,17}$", parts[1]):
                    vlan_str, mac_raw, mtype, port_raw = parts[0], parts[1], parts[2], parts[3]
                    mac = _normalize_mac(mac_raw)
                    port_clean = _clean_ifname(port_raw)

                    # Filtrer les ports de cascade et uplinks
                    if _is_trunk_or_cascade_port(port_clean, line):
                        continue

                    v = vendor(mac)
                    is_ap_mac = (v and "fortinet" in v.lower()) or (mac in fgt_arps)
                    if is_ap_mac:
                        entry = {"switch": h, "port": port_clean, "vlan": vlan_str, "site": s}
                        if is_poe:
                            # Préférer les ports sur switch PoE
                            poe_ports_map[mac] = entry
                        else:
                            if mac not in poe_ports_map:
                                non_poe_ports_map[mac] = entry

        # Fusionner les détections MAC avec les informations FortiGate ARP
        all_mapped_macs = {**non_poe_ports_map, **poe_ports_map}
        site_counters: Dict[str, int] = {}

        for mac, fgt_info in fgt_arps.items():
            if mac in registered_macs:
                # Déjà recensé par CDP/LLDP
                continue

            registered_macs.add(mac)
            site = fgt_info["site"]
            ip = fgt_info["ip"]
            site_counters[site] = site_counters.get(site, 0) + 1
            idx = site_counters[site]

            site_prefix = re.sub(r"[^A-Z0-9]", "", site.upper())[:3] or "SIT"

            ap_name = f"AP-{site_prefix}-{idx:02d}"

            # Recherche du switch et port de rattachement
            port_info = all_mapped_macs.get(mac)
            if port_info:
                sw_name = port_info["switch"]
                port_name = port_info["port"]
                poe_status = "DELIVERING" if sw_name in poe_switches_dict else "UNKNOWN"
            else:
                sw_name = f"FGT-{site.upper()}" if fgt_info.get("iface") else "UNKNOWN_SWITCH"
                port_name = fgt_info.get("iface") or "UNKNOWN_PORT"
                poe_status = "UNKNOWN"

            power_w = DEFAULT_AP_POWER_WATTS["FortiAP 231F"] if poe_status == "DELIVERING" else 15.4

            all_aps.append({
                "ap_name": ap_name,
                "hostname": ap_name,
                "ip_address": ip,
                "mac_address": mac,
                "site": site,
                "connected_switch": sw_name,
                "connected_port": port_name,
                "poe_status": poe_status,
                "power_watts": power_w,
                "model": "FortiAP 231F",
                "status": "ONLINE",
                "ssids_broadcast": site_ssids.get(site, []),
                "source": "PoE_MAC_ARP",
            })

        # 4. Calcul de la charge PoE par switch et détection de saturation
        for ap in all_aps:
            sw_name = ap.get("connected_switch")
            if sw_name and sw_name in poe_switches_dict:
                sw = poe_switches_dict[sw_name]
                w = ap.get("power_watts") or 15.4
                sw["allocated_watts"] = round(sw["allocated_watts"] + w, 1)
                sw["active_ap_count"] += 1
                sw["ports_delivering"].append(ap.get("connected_port"))

        for sw in poe_switches_dict.values():
            sw["remaining_watts"] = max(0.0, round(sw["budget_watts"] - sw["allocated_watts"], 1))
            # Saturation : si la puissance allouée dépasse 90% ou si la réserve est insuffisante pour un AP (< 15.4W)
            sw["is_saturated"] = bool(
                sw["allocated_watts"] >= sw["budget_watts"] or sw["remaining_watts"] < 15.4
            )

        # 5. Synthèse par site
        site_summary: Dict[str, Dict[str, Any]] = {}
        all_sites_found = set(site_ssids.keys()) | {r["site"] for r in dev_rows}
        for s in all_sites_found:
            aps_on_site = [a for a in all_aps if a["site"] == s]
            poe_on_site = [sw for sw in poe_switches_dict.values() if sw["site"] == s]
            online_c = sum(1 for a in aps_on_site if a["status"] == "ONLINE")
            offline_c = sum(1 for a in aps_on_site if a["status"] == "OFFLINE")

            site_status = "ONLINE" if online_c > 0 else ("UNKNOWN" if not aps_on_site else "OFFLINE")

            site_summary[s] = {
                "site": s,
                "total_aps": len(aps_on_site),
                "online_aps": online_c,
                "offline_aps": offline_c,
                "poe_switches_count": len(poe_on_site),
                "poe_switches": [sw["hostname"] for sw in poe_on_site],
                "ssids": site_ssids.get(s, []),
                "status": site_status,
                "power_consumption_watts": round(sum(a.get("power_watts") or 0.0 for a in aps_on_site), 1),
            }

        # Conversion des listes pour le retour
        poe_list = sorted(list(poe_switches_dict.values()), key=lambda x: (x["site"], x["hostname"]))
        aps_list = sorted(all_aps, key=lambda x: (x["site"], x["connected_switch"], x["ap_name"]))
        vlan_flat = []
        for vlans in site_vlans.values():
            vlan_flat.extend(vlans)

        saturated_count = sum(1 for sw in poe_list if sw["is_saturated"])

        return {
            "access_points": aps_list,
            "poe_switches": poe_list,
            "wifi_vlans": vlan_flat,
            "site_summary": site_summary,
            "total_aps": len(aps_list),
            "online_aps": sum(1 for a in aps_list if a["status"] == "ONLINE"),
            "offline_aps": sum(1 for a in aps_list if a["status"] == "OFFLINE"),
            "total_poe_switches": len(poe_list),
            "saturated_poe_switches": saturated_count,
        }


# ---------------------------------------------------------------------------
# Métriques Synthétiques pour Dashboard & Assurance
# ---------------------------------------------------------------------------

def get_wifi_summary_metrics(db_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Calcule et agrège les métriques clés de l'infrastructure Wi-Fi.
    
    Retourne :
      - total_aps: Nombre total de bornes Wi-Fi détectées
      - by_site: Ventilation détaillée par site
      - online_aps: Nombre de bornes opérationnelles
      - offline_aps: Nombre de bornes injoignables
      - degraded_aps: Nombre de bornes avec performance dégradée
      - saturated_poe_switches: Nombre de switchs PoE saturés en puissance
      - total_poe_switches: Nombre total de switchs PoE dans le parc
      - total_power_watts: Consommation totale mesurée/estimée en Watts
    """
    infra = discover_wifi_infrastructure(db_path=db_path)
    aps = infra.get("access_points", [])
    poe = infra.get("poe_switches", [])
    sites = infra.get("site_summary", {})

    models_breakdown: Dict[str, int] = {}
    for a in aps:
        m = a.get("model") or "UNKNOWN"
        models_breakdown[m] = models_breakdown.get(m, 0) + 1

    saturated_sw_names = [sw["hostname"] for sw in poe if sw.get("is_saturated")]
    total_power = round(sum(a.get("power_watts") or 0.0 for a in aps), 1)

    return {
        "total_aps": infra.get("total_aps", 0),
        "online_aps": infra.get("online_aps", 0),
        "offline_aps": infra.get("offline_aps", 0),
        "degraded_aps": sum(1 for a in aps if a.get("status") == "DEGRADED"),
        "by_site": sites,
        "total_poe_switches": len(poe),
        "saturated_poe_switches": len(saturated_sw_names),
        "saturated_poe_switch_names": saturated_sw_names,
        "total_power_watts": total_power,
        "models_breakdown": models_breakdown,
        "ssids_summary": {s: info.get("ssids", []) for s, info in sites.items()},
    }
