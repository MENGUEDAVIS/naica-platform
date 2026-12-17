"""
NAICA L2 / Spanning-Tree & Interface Health Analyzer (déterministe, lecture seule).

Exploite les sorties CLI collectées dans `configs` (`running_config`, `extra_shows`)
pour détecter les anomalies L2 critiques même lorsque SNMP est désactivé sur les cœurs :
  - `spanning-tree uplinkfast` sur un switch cœur (`role=core`)
  - Switch d'accès / PoE élu Root Bridge Spanning-Tree (`show_stp_root`)
  - Port-Channel cœur bloqué par STP (`Altn BLK` dans `show_stp_active`)
  - Tempête de changements de topologie STP (`show_stp_tcn`, >= 1000 TCN)
  - Erreurs physiques (`FCS-Err`, `Rcv-Err`) et saturation (`OutDiscards`) dans `show_int_errors`
"""

import json
import re
from typing import Any, Dict, List, Optional

from naica.database import db


def _parse_extra(latest: Dict[str, Any]) -> Dict[str, str]:
    raw = latest.get("extra_shows")
    if isinstance(raw, dict):
        return {str(k): str(v or "") for k, v in raw.items()}
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return {str(k): str(v or "") for k, v in parsed.items()}
        except Exception:
            pass
    return {}


def _check_uplinkfast_on_core(role: str, running_config: str) -> Optional[Dict[str, Any]]:
    if role != "core" or not running_config:
        return None
    if re.search(r"^\s*spanning-tree\s+uplinkfast\b", running_config, re.M | re.I):
        return {
            "alert_type": "stp_uplinkfast_core",
            "severity": "CRITIQUE",
            "title": "spanning-tree uplinkfast actif sur un switch cœur",
            "description": (
                "La commande `spanning-tree uplinkfast` force la priorité STP à 49152 "
                "et ajoute +3000 au coût des ports, faisant perdre le rôle de Root Bridge au cœur."
            ),
            "remediation": (
                "Retirer `no spanning-tree uplinkfast` et configurer une priorité STP explicite "
                "(ex: `spanning-tree vlan 1-4094 priority 4096` sur le cœur primaire, `8192` sur le secondaire)."
            ),
        }
    return None


def _check_non_core_root_bridge(role: str, show_stp_root: str) -> Optional[Dict[str, Any]]:
    if role not in ("access", "poe") or not show_stp_root:
        return None
    root_vlans: List[str] = []
    for line in show_stp_root.splitlines():
        parts = line.split()
        # Format IOS: VLAN0001  32769 0008.32b7.6500   0   2  20  15
        if len(parts) >= 4 and parts[0].upper().startswith("VLAN") and parts[3] == "0":
            root_vlans.append(parts[0])
    if not root_vlans:
        return None
    return {
        "alert_type": "stp_root_mismatch",
        "severity": "CRITIQUE",
        "title": f"Switch {role} élu Root Bridge STP sur {len(root_vlans)} VLAN(s)",
        "description": (
            f"Cet équipement d'accès/PoE a un coût racine de 0 sur {', '.join(root_vlans[:5])}"
            f"{'…' if len(root_vlans) > 5 else ''}, ce qui détourne le trafic L2 hors des cœurs."
        ),
        "remediation": (
            "Configurer une priorité STP inférieure (ex. 4096 / 8192) sur les switches cœur "
            "et vérifier qu'aucun cœur n'a `spanning-tree uplinkfast`."
        ),
    }


def _check_blocked_core_portchannel(role: str, show_stp_active: str) -> Optional[Dict[str, Any]]:
    if role != "core" or not show_stp_active:
        return None
    blocked = sorted(set(re.findall(r"^(Po\d+|Port-channel\d+)\s+(?:Altn\s+)?BLK\b", show_stp_active, re.M | re.I)))
    if not blocked:
        return None
    return {
        "alert_type": "stp_port_blocked",
        "severity": "HAUTE",
        "title": f"Lien inter-cœur {', '.join(blocked)} bloqué par Spanning-Tree",
        "description": (
            f"L'interface {', '.join(blocked)} est en état `BLK` sur ce cœur, "
            "ce qui peut forcer le trafic à contourner par des liens d'accès."
        ),
        "remediation": "Vérifier le Root Bridge STP du site et les priorités/coûts entre les cœurs.",
    }


def _check_tcn_storm(show_stp_tcn: str) -> Optional[Dict[str, Any]]:
    if not show_stp_tcn:
        return None
    counts = [int(m) for m in re.findall(r"Number of topology changes\s+(\d+)", show_stp_tcn, re.I)]
    if not counts:
        return None
    max_tcn = max(counts)
    if max_tcn < 1000:
        return None
    sev = "CRITIQUE" if max_tcn >= 10000 else "HAUTE"
    return {
        "alert_type": "stp_tcn_storm",
        "severity": sev,
        "title": f"Instabilité Spanning-Tree : {max_tcn} changements de topologie (TCN)",
        "description": (
            f"Jusqu'à {max_tcn} changements de topologie STP détectés sur au moins un VLAN, "
            "provoquant des flushes MAC répétés et une dégradation réseau."
        ),
        "remediation": (
            "Identifier le port source des TCN (`show spanning-tree detail`), activer `portfast` + "
            "`bpduguard` sur les ports d'accès et uniformiser le mode `rapid-pvst`."
        ),
    }


def _check_cli_interface_errors(show_int_errors: str) -> Optional[Dict[str, Any]]:
    if not show_int_errors:
        return None
    lines = show_int_errors.splitlines()
    in_first_table = False
    has_outdiscards = False
    offenders: List[str] = []
    max_drops = 0

    for line in lines:
        s = line.strip()
        if s.startswith("Port") and "FCS-Err" in s:
            in_first_table = True
            has_outdiscards = "OutDiscards" in s
            continue
        if s.startswith("Port") and "Single-Col" in s:
            in_first_table = False
            continue
        if not in_first_table:
            continue
        m = re.match(r"^((?:Gi|Fa|Te|Po)\S+)\s+(.+)$", s)
        if not m:
            continue
        port = m.group(1)
        nums = [int(x) for x in re.findall(r"\b\d+\b", m.group(2))]
        if len(nums) < 4:
            continue
        fcs_err = nums[1]
        rcv_err = nums[3]
        out_discards = nums[5] if (has_outdiscards and len(nums) >= 6) else 0

        reasons = []
        if out_discards >= 1_000_000:
            reasons.append(f"OutDiscards={out_discards:,}")
            max_drops = max(max_drops, out_discards)
        if fcs_err >= 100:
            reasons.append(f"FCS-Err={fcs_err:,}")
        if rcv_err >= 500:
            reasons.append(f"Rcv-Err={rcv_err:,}")
        if reasons:
            offenders.append(f"{port} ({', '.join(reasons)})")

    if not offenders:
        return None
    sev = "CRITIQUE" if max_drops >= 10_000_000 else "HAUTE"
    preview = "; ".join(offenders[:5]) + (f" (+{len(offenders) - 5} autre(s))" if len(offenders) > 5 else "")
    return {
        "alert_type": "interface_errors_cli",
        "severity": sev,
        "title": f"Erreurs / saturation détectées sur {len(offenders)} port(s)",
        "description": preview,
        "remediation": (
            "Vérifier la capacité du lien (100M vs 1G), le câblage/SFP et le routage L2 "
            "sur les ports en congestion ou en erreur FCS/Rcv."
        ),
    }


def analyze_device_l2_health(device: Dict[str, Any], latest_config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Évalue la santé L2/STP/erreurs d'un équipement à partir de sa dernière collecte."""
    if not latest_config:
        return []
    role = (device.get("role") or "").strip().lower()
    if role in ("firewall", "server"):
        return []

    running = latest_config.get("running_config") or ""
    extra = _parse_extra(latest_config)
    show_stp_root = extra.get("show_stp_root") or ""
    show_stp_active = extra.get("show_stp_active") or latest_config.get("show_stp") or ""
    show_stp_tcn = extra.get("show_stp_tcn") or ""
    show_int_errors = extra.get("show_int_errors") or ""

    alerts: List[Dict[str, Any]] = []
    for candidate in (
        _check_uplinkfast_on_core(role, running),
        _check_non_core_root_bridge(role, show_stp_root),
        _check_blocked_core_portchannel(role, show_stp_active),
        _check_tcn_storm(show_stp_tcn),
        _check_cli_interface_errors(show_int_errors),
    ):
        if candidate is not None:
            alerts.append(candidate)
    return alerts


def run_l2_health_analysis(device_id: Optional[int] = None, site: Optional[str] = None) -> Dict[str, Any]:
    """Analyse la santé L2/STP/erreurs sur un équipement, un site ou tout le parc."""
    db.init_db()
    if device_id is not None:
        dev = db.get_device(device_id)
        devices = [dev] if dev else []
    elif site:
        devices = db.list_devices(site=site)
    else:
        devices = db.list_devices()

    checked = 0
    raised = 0
    for d in devices:
        latest = db.get_latest_config(d["id"])
        if not latest:
            continue
        checked += 1
        for alert in analyze_device_l2_health(d, latest):
            db.insert_alert(device_id=d["id"], **alert)
            raised += 1
    return {"devices_checked": checked, "alerts_raised": raised}
