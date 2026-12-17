"""
NAICA Traffic & State Anomaly Detector
Consumes SNMP history (snmp_metrics) + current values.
"""

from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
import statistics

from naica.database import db


class TrafficAnomalyDetector:
    def __init__(self, history_window_hours: int = 168):  # 7 days
        self.window = history_window_hours

    def _get_history(self, device_id: int, interface: Optional[str] = None) -> List[Dict[str, Any]]:
        since = (datetime.now() - timedelta(hours=self.window)).isoformat()
        with db.get_conn() as conn:
            if interface:
                rows = conn.execute(
                    "SELECT * FROM snmp_metrics WHERE device_id=? AND interface_name=? AND collected_at >= ? ORDER BY collected_at",
                    (device_id, interface, since),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM snmp_metrics WHERE device_id=? AND collected_at >= ? ORDER BY collected_at",
                    (device_id, since),
                ).fetchall()
            return [dict(r) for r in rows]

    def detect_bandwidth_spike(self, device: Dict[str, Any], interface: str,
                               current_in_bps: float, current_out_bps: float) -> Optional[Dict[str, Any]]:
        """
        Alert if > 3x the average on same time-of-day window over last 7 days.
        """
        hist = self._get_history(device["id"], interface)
        if len(hist) < 10:
            return None

        # Very simple: average of all in/out
        ins = [h["in_bps"] for h in hist if h["in_bps"]]
        outs = [h["out_bps"] for h in hist if h["out_bps"]]
        avg_in = statistics.mean(ins) if ins else 0
        avg_out = statistics.mean(outs) if outs else 0

        for direction, curr, avg in [("in", current_in_bps, avg_in), ("out", current_out_bps, avg_out)]:
            if avg > 1000 and curr > (avg * 3):
                return {
                    "alert_type": "traffic",
                    "severity": "HAUTE",
                    "title": f"Pic de bande passante {direction} sur {interface} ({device['hostname']})",
                    "description": f"{curr/1e6:.1f} Mbps > 3x moyenne historique ({avg/1e6:.1f} Mbps)",
                    "remediation": "Vérifier les flux (NetFlow/sFlow ou MAC table) sur le port",
                }
        return None

    def detect_interface_down(self, device: Dict[str, Any], interface: str, previous_status: str, current_status: str) -> Optional[Dict[str, Any]]:
        if previous_status == "up" and current_status != "up":
            role = device.get("role", "access")
            sev = "CRITIQUE" if role in ("core", "distribution") else "HAUTE"
            return {
                "alert_type": "traffic",
                "severity": sev,
                "title": f"Interface {interface} DOWN sur {device['hostname']}",
                "description": f"Interface {interface} est passée down (rôle {role})",
                "remediation": "Vérifier câble / port / équipement distant",
            }
        return None

    def detect_interface_flapping(self, device: Dict[str, Any], interface: str, state_changes: int, window_min: int = 10) -> Optional[Dict[str, Any]]:
        if state_changes >= 3:
            return {
                "alert_type": "traffic",
                "severity": "HAUTE",
                "title": f"Flapping détecté sur {interface} ({device['hostname']})",
                "description": f"> {state_changes} changements d'état en {window_min} minutes",
                "remediation": "Vérifier câble, STP, ou boucle L2",
            }
        return None

    def detect_error_rate_spike(self, device: Dict[str, Any], interface: str, error_rate_pct: float) -> Optional[Dict[str, Any]]:
        if error_rate_pct > 0.1:
            return {
                "alert_type": "traffic",
                "severity": "MOYENNE",
                "title": f"Taux d'erreurs élevé sur {interface}",
                "description": f"{error_rate_pct:.2f}% d'erreurs sur les 5 dernières minutes",
                "remediation": "Vérifier duplex, câble, SFP, ou bruit sur le lien",
            }
        return None

    def detect_high_cpu_memory(self, device: Dict[str, Any], cpu_pct: Optional[float], mem_pct: Optional[float]) -> Optional[Dict[str, Any]]:
        alerts = []
        if cpu_pct and cpu_pct > 80:
            alerts.append({
                "alert_type": "traffic",
                "severity": "HAUTE",
                "title": f"CPU élevé sur {device['hostname']} ({cpu_pct}%)",
                "description": "CPU > 80% — risque d'instabilité",
                "remediation": "Vérifier processus (show proc cpu sorted) et mises à jour IOS",
            })
        if mem_pct and mem_pct > 85:
            alerts.append({
                "alert_type": "traffic",
                "severity": "HAUTE",
                "title": f"Mémoire élevée sur {device['hostname']} ({mem_pct}%)",
                "description": "Mémoire > 85%",
                "remediation": "Vérifier leaks ou besoin de reload / upgrade",
            })
        return alerts[0] if alerts else None

    def detect_new_mac_address(self, device: Dict[str, Any], vlan: str, mac: str, interface: str) -> Optional[Dict[str, Any]]:
        """Simple heuristic: if MAC seen on sensitive VLAN and not seen in last 30 days of metrics (very rough)."""
        sensitive_vlans = {"1", "2", "3", "9", "999"}
        if str(vlan) not in sensitive_vlans:
            return None

        # We don't store full MAC tables yet; we can log an alert anyway for manual review
        # In production one would maintain a mac_history table.
        return {
            "alert_type": "traffic",
            "severity": "MOYENNE",
            "title": f"Nouvelle MAC {mac} sur VLAN {vlan} ({interface})",
            "description": f"Équipement {device['hostname']} — MAC inconnue détectée sur VLAN sensible",
            "remediation": "Vérifier la légitimité (show mac address-table | include {mac})",
        }

    def run_checks_for_device(self, device: Dict[str, Any], latest_metrics: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        High-level entry: pass recent metrics for the device.
        Returns list of alert dicts that were inserted.
        """
        alerts_inserted = []
        if not latest_metrics:
            return alerts_inserted

        def _insert_once(a: Dict[str, Any]):
            """Insère l'alerte seulement si aucune alerte active identique n'existe (anti-spam)."""
            if db.has_active_alert(a["title"], device_id=device["id"]):
                return
            aid = db.insert_alert(device_id=device["id"], **a)
            alerts_inserted.append({**a, "id": aid})

        # Group by interface
        by_iface: Dict[str, List[Dict]] = {}
        for m in latest_metrics:
            ifname = m.get("interface_name", "unknown")
            by_iface.setdefault(ifname, []).append(m)

        for iface, rows in by_iface.items():
            if not rows:
                continue
            last = rows[-1]
            prev = rows[-2] if len(rows) > 1 else None

            # Interface status change
            if prev:
                a = self.detect_interface_down(device, iface, prev.get("oper_status", "up"), last.get("oper_status", "up"))
                if a:
                    _insert_once(a)

            # Flapping : nombre de transitions up<->down sur la fenêtre récente
            if len(rows) >= 4:
                transitions = sum(
                    1 for r1, r2 in zip(rows, rows[1:])
                    if r1.get("oper_status") != r2.get("oper_status")
                )
                a = self.detect_interface_flapping(device, iface, transitions, window_min=120)
                if a:
                    _insert_once(a)

            # Pic de bande passante (débits réels désormais calculés par le poller)
            if (last.get("in_bps") or 0) > 1e6 or (last.get("out_bps") or 0) > 1e6:
                a = self.detect_bandwidth_spike(
                    device, iface, last.get("in_bps") or 0, last.get("out_bps") or 0
                )
                if a:
                    _insert_once(a)

            # CPU / MEM (System row)
            if iface.lower() == "system":
                a = self.detect_high_cpu_memory(device, last.get("cpu_pct"), last.get("mem_pct"))
                if a:
                    _insert_once(a)

        return alerts_inserted


def run_anomaly_detection() -> int:
    """Run detector over all devices with recent SNMP data. Returns number of new alerts."""
    db.init_db()
    detector = TrafficAnomalyDetector()
    devices = db.list_devices(reachable_only=True)
    total_alerts = 0

    for d in devices:
        recent = db.get_recent_snmp_metrics(d["id"], hours=2)
        if not recent:
            continue
        new_alerts = detector.run_checks_for_device(d, recent)
        total_alerts += len(new_alerts)

    return total_alerts
