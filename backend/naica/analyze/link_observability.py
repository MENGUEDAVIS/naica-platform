"""
NAICA Link Observability & Predictive Saturation Engine (déterministe, lecture seule).

Plan 1 (Network Truth) & Plan 2 (Infrastructure Assurance) :
  1. Prédiction et prévision de la saturation des interfaces :
     - Taux d'utilisation de la bande passante (5-minute input/output rate vs BW)
     - Saturation critique (>= 85%) ou avertissement (>= 65%)
     - Saturation des files d'attente (OutDiscards / drops delta)
  2. Prédiction de dégradation physique / matérielle (avant coupure totale) :
     - Accumulation d'erreurs FCS / CRC (SFP défaillant, jarretière optique ou câble défectueux)
     - Erreurs d'alignement et de réception (Rcv-Err, Align-Err)
     - Collisions tardives (Late-Col) / duplex mismatch
  3. Observabilité des configurations et cohérence de bout en bout :
     - Asymétrie de vitesse ou de duplex sur un lien inter-switch
     - Goulot d'étranglement backbone (FastEthernet 100M utilisé en uplink alors que 1G est disponible)
     - Switch pirate / non inventorié vu en CDP (ex. SwitchC4BFD1)
     - Angle mort topologique (`no cdp run` sur un switch avec liaisons inter-switch)
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from naica.database import db
from naica.parsers import device_id_short, normalize_ifname


def parse_interfaces_text(show_interfaces: str) -> Dict[str, Dict[str, Any]]:
    """Parse la sortie de `show interfaces` Cisco IOS en métriques normalisées par port."""
    if not show_interfaces:
        return {}

    interfaces: Dict[str, Dict[str, Any]] = {}
    blocks = re.split(r"\n(?=[A-Za-z0-9/._-]+ is (?:up|down|administratively down))", show_interfaces)

    for blk in blocks:
        if not blk.strip():
            continue
        first_line = blk.strip().splitlines()[0]
        m_head = re.match(r"^([A-Za-z0-9/._-]+) is (up|down|administratively down),\s+line protocol is (up|down)", first_line)
        if not m_head:
            continue

        raw_name, admin_st, line_st = m_head.groups()
        norm_name = normalize_ifname(raw_name)

        # Bande passante
        m_bw = re.search(r"BW\s+(\d+)\s+Kbit", blk)
        bw_kbps = int(m_bw.group(1)) if m_bw else 0

        # Duplex et vitesse négociée
        m_dup = re.search(r"([A-Za-z0-9-]+-duplex),\s+([A-Za-z0-9/.-]+)", blk)
        duplex = m_dup.group(1).lower() if m_dup else None
        speed = m_dup.group(2) if m_dup else None

        # Taux 5 minutes
        m_in_rate = re.search(r"5 minute input rate\s+(\d+)\s+bits/sec(?:,\s+(\d+)\s+packets/sec)?", blk)
        m_out_rate = re.search(r"5 minute output rate\s+(\d+)\s+bits/sec(?:,\s+(\d+)\s+packets/sec)?", blk)
        in_bps = int(m_in_rate.group(1)) if m_in_rate else 0
        in_pps = int(m_in_rate.group(2)) if (m_in_rate and m_in_rate.group(2)) else 0
        out_bps = int(m_out_rate.group(1)) if m_out_rate else 0
        out_pps = int(m_out_rate.group(2)) if (m_out_rate and m_out_rate.group(2)) else 0

        # Utilisation %
        bw_bps = bw_kbps * 1000
        util_in_pct = round((in_bps / bw_bps * 100.0), 2) if bw_bps > 0 else 0.0
        util_out_pct = round((out_bps / bw_bps * 100.0), 2) if bw_bps > 0 else 0.0

        # Compteurs d'erreurs L1/L2
        m_in_err = re.search(r"(\d+)\s+input errors,\s+(\d+)\s+CRC", blk)
        input_errors = int(m_in_err.group(1)) if m_in_err else 0
        crc_errors = int(m_in_err.group(2)) if m_in_err else 0

        m_out_err = re.search(r"(\d+)\s+output errors,\s+(\d+)\s+collisions", blk)
        output_errors = int(m_out_err.group(1)) if m_out_err else 0
        collisions = int(m_out_err.group(2)) if m_out_err else 0

        m_drops = re.search(r"Total output drops:\s+(\d+)", blk)
        drops = int(m_drops.group(1)) if m_drops else 0

        m_late = re.search(r"(\d+)\s+late collision", blk)
        late_collisions = int(m_late.group(1)) if m_late else 0

        interfaces[norm_name] = {
            "name": norm_name,
            "raw_name": raw_name,
            "admin_status": admin_st,
            "line_protocol": line_st,
            "is_up": (admin_st == "up" and line_st == "up"),
            "bw_kbps": bw_kbps,
            "speed": speed,
            "duplex": duplex,
            "in_bps": in_bps,
            "in_pps": in_pps,
            "out_bps": out_bps,
            "out_pps": out_pps,
            "util_in_pct": util_in_pct,
            "util_out_pct": util_out_pct,
            "max_util_pct": max(util_in_pct, util_out_pct),
            "input_errors": input_errors,
            "crc_errors": crc_errors,
            "output_errors": output_errors,
            "collisions": collisions,
            "late_collisions": late_collisions,
            "drops": drops,
        }

    return interfaces


def parse_interface_errors_text(show_int_errors: str) -> Dict[str, Dict[str, int]]:
    """Parse le tableau `show interfaces ... errors`."""
    if not show_int_errors:
        return {}

    errors: Dict[str, Dict[str, int]] = {}
    lines = show_int_errors.splitlines()
    in_table = False
    has_outdiscards = False

    for line in lines:
        s = line.strip()
        if s.startswith("Port") and "FCS-Err" in s:
            in_table = True
            has_outdiscards = "OutDiscards" in s
            continue
        if s.startswith("Port") and "Single-Col" in s:
            in_table = False
            continue
        if not in_table:
            continue

        m = re.match(r"^((?:Gi|Fa|Te|Po)\S+)\s+(.+)$", s)
        if not m:
            continue

        port_name = normalize_ifname(m.group(1))
        nums = [int(x) for x in re.findall(r"\b\d+\b", m.group(2))]
        if len(nums) < 4:
            continue

        errors[port_name] = {
            "align_err": nums[0],
            "fcs_err": nums[1],
            "xmit_err": nums[2],
            "rcv_err": nums[3],
            "undersize": nums[4] if len(nums) >= 5 else 0,
            "out_discards": nums[5] if (has_outdiscards and len(nums) >= 6) else 0,
        }

    return errors


def get_merged_device_interfaces(latest_config: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Fusionne les métriques `show_interfaces` et les compteurs `show_int_errors`."""
    if not latest_config:
        return {}

    extra = latest_config.get("extra_shows")
    if isinstance(extra, str) and extra.strip():
        try:
            extra = json.loads(extra)
        except Exception:
            extra = {}
    elif not isinstance(extra, dict):
        extra = {}

    show_interfaces = extra.get("show_interfaces", "")
    show_int_errors = extra.get("show_int_errors", "")

    ifaces = parse_interfaces_text(show_interfaces)
    errs = parse_interface_errors_text(show_int_errors)

    for name, err_dict in errs.items():
        if name in ifaces:
            ifaces[name].update(err_dict)
            # Utilise le max entre drops CLI et OutDiscards
            if err_dict.get("out_discards", 0) > ifaces[name]["drops"]:
                ifaces[name]["drops"] = err_dict["out_discards"]
        else:
            ifaces[name] = {
                "name": name,
                "raw_name": name,
                "admin_status": "unknown",
                "line_protocol": "unknown",
                "is_up": True,
                "bw_kbps": 0,
                "speed": None,
                "duplex": None,
                "in_bps": 0,
                "in_pps": 0,
                "out_bps": 0,
                "out_pps": 0,
                "util_in_pct": 0.0,
                "util_out_pct": 0.0,
                "max_util_pct": 0.0,
                "input_errors": 0,
                "crc_errors": err_dict.get("fcs_err", 0),
                "output_errors": err_dict.get("xmit_err", 0),
                "collisions": 0,
                "late_collisions": 0,
                "drops": err_dict.get("out_discards", 0),
                **err_dict,
            }

    return ifaces


# ---------------------------------------------------------------------------
# Moteurs d'analyse & de détection
# ---------------------------------------------------------------------------

def detect_saturation_risks(hostname: str, ifaces: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Détecte les interfaces saturées ou proches de la saturation."""
    alerts = []
    for name, m in ifaces.items():
        if not m.get("is_up") and m.get("admin_status") != "unknown":
            continue

        max_util = m.get("max_util_pct", 0.0)
        drops = m.get("drops", 0)

        # 1. Saturation critique de bande passante (>= 85%)
        if max_util >= 85.0:
            alerts.append({
                "alert_type": "link_saturation_critical",
                "severity": "CRITIQUE",
                "title": f"Lien saturé à {max_util}% sur {hostname} ({name})",
                "description": (
                    f"L'interface {name} a atteint {max_util}% de sa capacité nominale "
                    f"({m.get('speed', 'inconnue')}, in: {m['in_bps']:,} bps, out: {m['out_bps']:,} bps). "
                    "Risque immédiat de pertes de paquets et ralentissement applicatif sévère."
                ),
                "remediation": f"Vérifier le trafic sur {name}, identifier les top-talkers ou upgrader le lien vers 1G/10G.",
            })
        # 2. Saturation approchante (>= 65%)
        elif max_util >= 65.0:
            alerts.append({
                "alert_type": "link_saturation_warning",
                "severity": "HAUTE",
                "title": f"Risque de saturation ({max_util}%) sur {hostname} ({name})",
                "description": (
                    f"L'interface {name} fonctionne à {max_util}% de sa bande passante. "
                    f"Débit observé : in={m['in_bps']:,} bps ({m['util_in_pct']}%), out={m['out_bps']:,} bps ({m['util_out_pct']}%)."
                ),
                "remediation": "Surveiller l'évolution du trafic aux heures de pointe et anticiper l'augmentation de capacité.",
            })

        # 3. Épuisement des buffers de sortie (OutDiscards / Drops massifs)
        if drops >= 500_000:
            sev = "CRITIQUE" if drops >= 5_000_000 else "HAUTE"
            alerts.append({
                "alert_type": "link_buffer_exhaustion",
                "severity": sev,
                "title": f"Perte de paquets par saturation des buffers sur {hostname} ({name})",
                "description": (
                    f"L'interface {name} enregistre {drops:,} paquets jetés en sortie (OutDiscards). "
                    "La mémoire tampon d'émission est saturée (goulot d'étranglement ou microrafales)."
                ),
                "remediation": (
                    f"Vérifier la vitesse du port récepteur de {name} (éviter les goulots 1G -> 100M) "
                    "et vérifier la configuration du QoS / egress queues."
                ),
            })

    return alerts


def detect_physical_degradation(hostname: str, ifaces: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Détecte les signes avant-coureurs de défaillance matérielle (câblage, SFP, optique)."""
    alerts = []
    for name, m in ifaces.items():
        if not m.get("is_up") and m.get("admin_status") != "unknown":
            continue

        crc = m.get("crc_errors", 0) or m.get("fcs_err", 0)
        rcv_err = m.get("rcv_err", 0)
        late_col = m.get("late_collisions", 0)

        # 1. Dégradation du signal physique (CRC / FCS errors)
        if crc >= 50:
            sev = "CRITIQUE" if crc >= 1000 else "HAUTE"
            alerts.append({
                "alert_type": "link_hardware_degradation",
                "severity": sev,
                "title": f"Dégradation physique du lien sur {hostname} ({name}) : {crc:,} erreurs CRC/FCS",
                "description": (
                    f"L'interface {name} accumule {crc:,} erreurs de trames (CRC/FCS). "
                    "Causes probables : câble Ethernet endommagé, jarretière optique sale ou module SFP en fin de vie."
                ),
                "remediation": f"Nettoyer ou remplacer la jarretière/câble de {name}, et vérifier les niveaux optiques du transceiver SFP.",
            })

        # 2. Collisions tardives ou désynchronisation duplex
        if late_col > 0 or (m.get("duplex") == "full-duplex" and m.get("collisions", 0) > 100):
            alerts.append({
                "alert_type": "link_duplex_mismatch",
                "severity": "HAUTE",
                "title": f"Discordance de Duplex (Late Collisions) sur {hostname} ({name})",
                "description": (
                    f"L'interface {name} observe {late_col} collisions tardives et {m.get('collisions', 0)} collisions "
                    f"alors qu'elle est en mode {m.get('duplex')}. Indique qu'une extrémité est en Half-Duplex et l'autre en Full-Duplex."
                ),
                "remediation": f"Forcer 1000/Full ou réactiver l'auto-négociation des deux côtés du lien {name}.",
            })

    return alerts


def detect_config_observability_anomalies(
    device: Dict[str, Any],
    latest_config: Dict[str, Any],
    ifaces: Dict[str, Dict[str, Any]],
    inventory_hostnames: set,
) -> List[Dict[str, Any]]:
    """Détecte les anomalies de configuration et d'observabilité sur les liaisons."""
    alerts = []
    hostname = device.get("hostname", "Inconnu")
    role = (device.get("role") or "").lower()

    running = latest_config.get("running_config") or ""
    extra = latest_config.get("extra_shows")
    if isinstance(extra, str) and extra.strip():
        try:
            extra = json.loads(extra)
        except Exception:
            extra = {}
    elif not isinstance(extra, dict):
        extra = {}

    show_cdp = extra.get("show_cdp_neighbors", "")

    # 1. Angle mort topologique : CDP désactivé globalement
    if re.search(r"^\s*no\s+cdp\s+run\b", running, re.M | re.I):
        alerts.append({
            "alert_type": "cdp_disabled_global",
            "severity": "MOYENNE",
            "title": f"CDP désactivé (`no cdp run`) sur {hostname}",
            "description": (
                f"Le protocole CDP est désactivé sur {hostname}, rendant la découverte "
                "automatique des liaisons et la cartographie topologique aveugles sur cet équipement."
            ),
            "remediation": f"Activer `cdp run` sur {hostname} pour rétablir la visibilité de l'infrastructure.",
        })

    # 2. Uplink sous-dimensionné (FastEthernet 100M utilisé pour interconnecter des switches)
    for name, m in ifaces.items():
        if not m.get("is_up") and m.get("admin_status") != "unknown":
            continue
        speed = m.get("speed") or ""
        # Si un port Fa (100Mb/s) est utilisé comme uplink inter-switch alors qu'il y a du Gi disponible
        if (name.startswith("Fa") or speed == "100Mb/s") and m.get("drops", 0) > 100_000:
            # Vérifie si le switch dispose de ports Gigabit
            has_gi = any(k.startswith("Gi") for k in ifaces.keys())
            if has_gi:
                alerts.append({
                    "alert_type": "link_bottleneck_fastethernet",
                    "severity": "HAUTE",
                    "title": f"Goulot d'étranglement 100M (FastEthernet) sur liaison critique {hostname} ({name})",
                    "description": (
                        f"L'interface {name} est bridée à 100 Mb/s avec {m.get('drops', 0):,} drops, "
                        "alors que des ports GigabitEthernet existent sur l'équipement. "
                        "Ce lien restreint le débit de tout le sous-réseau connecté."
                    ),
                    "remediation": f"Migrer l'interconnexion de {name} vers une interface GigabitEthernet (Gi).",
                })

    # 3. Switch non inventorié / pirate connecté vu en CDP
    if show_cdp:
        blocks = re.split(r"-{5,}", show_cdp)
        for b in blocks:
            dev_m = re.search(r"Device ID:\s*(\S+)", b)
            ip_m = re.search(r"IP(?:v4)? address:\s*(\S+)", b)
            local_m = re.search(r"Interface:\s*(\S+?),", b)
            platform_m = re.search(r"Platform:\s*([^,]+)", b)

            if dev_m:
                nbr_dev = dev_m.group(1).strip()
                nbr_ip = ip_m.group(1).strip() if ip_m else "—"
                local_port = normalize_ifname(local_m.group(1).strip()) if local_m else "—"
                platform = platform_m.group(1).strip() if platform_m else ""

                short_nbr = device_id_short(nbr_dev).lower()
                # Si ce n'est pas un téléphone, ni une borne, et qu'il n'est pas dans l'inventaire
                is_phone = bool(re.search(r"phone|SEP", platform + nbr_dev, re.I))
                is_ap = bool(re.search(r"AIR-|access point|aironet", platform + nbr_dev, re.I))

                if not is_phone and not is_ap:
                    if short_nbr not in inventory_hostnames and nbr_dev.lower() not in inventory_hostnames:
                        alerts.append({
                            "alert_type": "rogue_l2_device_detected",
                            "severity": "HAUTE",
                            "title": f"Équipement non répertorié '{nbr_dev}' connecté sur {hostname} ({local_port})",
                            "description": (
                                f"Un équipement inconnu de l'inventaire ({nbr_dev}, IP: {nbr_ip}, plateforme: {platform}) "
                                f"a été découvert via CDP sur le port {local_port} de {hostname}. "
                                "Il peut s'agir d'un switch sauvage, d'une boucle pirate ou d'un équipement non homologué."
                            ),
                            "remediation": (
                                f"Inspecter le port {local_port} sur {hostname}, déconnecter l'équipement non autorisé "
                                "ou l'intégrer dans l'inventaire NAICA s'il est légitime."
                            ),
                        })

    return alerts


# ---------------------------------------------------------------------------
# Point d'entrée orchestration & API
# ---------------------------------------------------------------------------

def analyze_device_link_observability(device: Dict[str, Any], latest_config: Dict[str, Any], inventory_hostnames: set) -> List[Dict[str, Any]]:
    """Exécute l'ensemble des analyses prédictives et d'observabilité sur un équipement."""
    if not latest_config or not device:
        return []

    hostname = device.get("hostname", "Inconnu")
    role = (device.get("role") or "").lower()
    if role in ("firewall", "server"):
        return []

    ifaces = get_merged_device_interfaces(latest_config)
    if not ifaces:
        return []

    alerts: List[Dict[str, Any]] = []
    alerts.extend(detect_saturation_risks(hostname, ifaces))
    alerts.extend(detect_physical_degradation(hostname, ifaces))
    alerts.extend(detect_config_observability_anomalies(device, latest_config, ifaces, inventory_hostnames))

    return alerts


def run_link_observability_analysis(device_id: Optional[int] = None, site: Optional[str] = None) -> Dict[str, Any]:
    """Exécute l'analyse sur tout le parc, un site ou un équipement spécifique et persiste les alertes."""
    db.init_db()

    all_devices = db.list_devices()
    inventory_hostnames = {
        device_id_short(d["hostname"]).lower() for d in all_devices if d.get("hostname")
    } | {
        d["hostname"].lower() for d in all_devices if d.get("hostname")
    }

    if device_id is not None:
        target_dev = db.get_device(device_id)
        targets = [target_dev] if target_dev else []
    elif site:
        targets = [d for d in all_devices if (d.get("site") or "").lower() == site.lower()]
    else:
        targets = all_devices

    checked = 0
    raised = 0
    alerts_by_type: Dict[str, int] = {}

    for d in targets:
        latest = db.get_latest_config(d["id"])
        if not latest:
            continue
        checked += 1
        alerts = analyze_device_link_observability(d, latest, inventory_hostnames)
        for al in alerts:
            db.insert_alert(device_id=d["id"], **al)
            raised += 1
            atype = al.get("alert_type", "other")
            alerts_by_type[atype] = alerts_by_type.get(atype, 0) + 1

    return {
        "devices_checked": checked,
        "alerts_raised": raised,
        "alerts_by_type": alerts_by_type,
    }


def get_site_link_observability_report(site: Optional[str] = None) -> Dict[str, Any]:
    """Génère une vue de synthèse des interfaces, du trafic et des anomalies pour le frontend/reporting."""
    db.init_db()
    devices = db.list_devices(site=site) if site else db.list_devices()

    total_interfaces = 0
    active_interfaces = 0
    saturated_interfaces = 0
    degraded_interfaces = 0
    top_utilized_interfaces: List[Dict[str, Any]] = []
    top_error_interfaces: List[Dict[str, Any]] = []

    for d in devices:
        latest = db.get_latest_config(d["id"])
        if not latest:
            continue

        ifaces = get_merged_device_interfaces(latest)
        for name, m in ifaces.items():
            total_interfaces += 1
            if m.get("is_up"):
                active_interfaces += 1

            max_util = m.get("max_util_pct", 0.0)
            crc = m.get("crc_errors", 0) or m.get("fcs_err", 0)
            drops = m.get("drops", 0)

            if max_util >= 65.0 or drops >= 500_000:
                saturated_interfaces += 1

            if crc >= 50 or m.get("late_collisions", 0) > 0:
                degraded_interfaces += 1

            if max_util > 5.0 or drops > 1000:
                top_utilized_interfaces.append({
                    "hostname": d["hostname"],
                    "site": d.get("site"),
                    "interface": name,
                    "speed": m.get("speed"),
                    "max_util_pct": max_util,
                    "in_bps": m.get("in_bps", 0),
                    "out_bps": m.get("out_bps", 0),
                    "drops": drops,
                })

            if crc > 0 or m.get("rcv_err", 0) > 0 or m.get("late_collisions", 0) > 0:
                top_error_interfaces.append({
                    "hostname": d["hostname"],
                    "site": d.get("site"),
                    "interface": name,
                    "crc_errors": crc,
                    "rcv_errors": m.get("rcv_err", 0),
                    "late_collisions": m.get("late_collisions", 0),
                })

    top_utilized_interfaces.sort(key=lambda x: (x["max_util_pct"], x["drops"]), reverse=True)
    top_error_interfaces.sort(key=lambda x: x["crc_errors"], reverse=True)

    return {
        "site": site or "Tous les sites",
        "total_interfaces": total_interfaces,
        "active_interfaces": active_interfaces,
        "saturated_interfaces": saturated_interfaces,
        "degraded_interfaces": degraded_interfaces,
        "top_utilized": top_utilized_interfaces[:20],
        "top_errors": top_error_interfaces[:20],
    }
