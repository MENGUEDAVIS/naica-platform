"""
NAICA Ping Checker — Détection de connectivité IP (UP / DOWN).

Permet de discriminer :
  - Équipement EN LIGNE (répond au ping ICMP : UP)
  - Équipement HORS LIGNE (ne répond pas au ping : DOWN)

Combiné à l'état de collecte / console (SSH / Telnet) :
  - is_online=True  & is_reachable=True  -> online_reachable  (En ligne & Joignable)
  - is_online=True  & is_reachable=False -> online_unreachable (En ligne & Injoignable)
  - is_online=False                      -> offline            (Hors ligne)
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import threading
from typing import Dict, List, Any, Optional

from naica.analyze.wan_monitor import _ping
from naica.database import db

# Règle anti-bruit : une perte de paquets ICMP n'alerte qu'après 3 cycles consécutifs
# de perte (>= 15 %), pour éliminer les micro-pics ponctuels sur un seul ping.
ICMP_LOSS_CONSECUTIVE_CYCLES = 3
_ICMP_LOSS_STREAK: Dict[str, int] = {}
_ICMP_LOSS_LOCK = threading.Lock()


def reset_icmp_loss_streaks() -> None:
    """Réinitialise les compteurs de cycles de perte ICMP (utile pour les tests)."""
    with _ICMP_LOSS_LOCK:
        _ICMP_LOSS_STREAK.clear()


def record_icmp_loss_cycle(hostname: str, *, is_online: bool, loss_pct: float, threshold_pct: float = 15.0) -> int:
    """Met à jour et retourne le nombre de cycles consécutifs avec perte ICMP >= seuil."""
    with _ICMP_LOSS_LOCK:
        if is_online and loss_pct >= threshold_pct:
            streak = _ICMP_LOSS_STREAK.get(hostname, 0) + 1
            _ICMP_LOSS_STREAK[hostname] = streak
            return streak
        _ICMP_LOSS_STREAK.pop(hostname, None)
        return 0


def ping_ip(ip: str, count: int = 2, timeout_ms: int = 800) -> Dict[str, Any]:
    """Ping une adresse IP et renvoie le statut UP/DOWN, latence et perte."""
    clean = (ip or "").strip()
    if not clean or clean in ("—", "-", "none", "null"):
        return {"up": False, "latency_ms": None, "loss_pct": 100.0}
    return _ping(clean, count=count, timeout_ms=timeout_ms)


def ping_device(hostname: str) -> Dict[str, Any]:
    """Ping un équipement par son nom d'hôte et met à jour son état en base."""
    dev = db.get_device_by_hostname(hostname)
    if not dev:
        return {"hostname": hostname, "error": "Équipement introuvable", "is_online": False}

    ip = dev.get("ip") or ""
    res = ping_ip(ip, count=2, timeout_ms=800)
    is_online = bool(res.get("up"))
    latency_ms = res.get("latency_ms")

    db.set_device_ping_result(hostname, is_online, latency_ms)

    # État console
    is_reachable = bool(dev.get("is_reachable"))
    if not is_online:
        status_label = "offline"
    elif is_reachable:
        status_label = "online_reachable"
    else:
        status_label = "online_unreachable"

    return {
        "ok": True,
        "hostname": hostname,
        "ip": ip,
        "site": dev.get("site"),
        "is_online": is_online,
        "is_reachable": is_reachable,
        "status_label": status_label,
        "latency_ms": latency_ms,
        "loss_pct": res.get("loss_pct", 100.0),
    }


def _record_transitions(devices: List[Dict[str, Any]], results: List[Dict[str, Any]]) -> None:
    """Journalise les CHANGEMENTS d'état (best effort : un échec du journal ne doit jamais casser le ping)."""
    try:
        from naica.persistence.repositories.state_history import StateHistoryRepository
        by_host = {d["hostname"]: d for d in devices}
        obs = []
        for r in results:
            d = by_host.get(r["hostname"])
            if not d:
                continue
            prev = d.get("is_online")
            obs.append({"device_id": d["id"], "hostname": r["hostname"], "site": d.get("site"),
                        "is_online": r["is_online"], "previous_online": None if prev is None else bool(prev),
                        "latency_ms": r.get("latency_ms")})
        StateHistoryRepository().record_transitions(obs)
    except Exception as exc:
        print(f"[ping] journal d'état non écrit : {exc}")


def ping_all_devices(site: Optional[str] = None, max_workers: int = 16) -> Dict[str, Any]:
    """Pinge tous les équipements (ou ceux d'un site) en parallèle."""
    devices = db.list_devices(site=site)
    if not devices:
        return {
            "total": 0, "online": 0, "offline": 0,
            "online_reachable": 0, "online_unreachable": 0,
            "results": [], "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

    def _worker(d: Dict[str, Any]) -> Dict[str, Any]:
        hostname = d["hostname"]
        ip = d.get("ip") or ""
        res = ping_ip(ip, count=4, timeout_ms=800)
        is_online = bool(res.get("up"))
        latency_ms = res.get("latency_ms")
        loss_pct = res.get("loss_pct", 100.0)

        db.set_device_ping_result(hostname, is_online, lat_ms := latency_ms)
        streak = record_icmp_loss_cycle(hostname, is_online=is_online, loss_pct=loss_pct)
        if streak >= ICMP_LOSS_CONSECUTIVE_CYCLES and d.get("id") and d.get("role") != "retired":
            try:
                sev = "CRITIQUE" if loss_pct >= 50.0 else "HAUTE"
                db.insert_alert(
                    device_id=d["id"],
                    alert_type="icmp_packet_loss",
                    severity=sev,
                    title=f"Pertes de paquets ICMP ({loss_pct:.0f} %) sur {hostname}",
                    description=(
                        f"Latence moyenne {lat_ms if lat_ms is not None else '?'} ms avec {loss_pct:.0f} % de perte "
                        f"(confirmé sur {streak} cycles consécutifs)."
                    ),
                    remediation="Vérifier la congestion des liens, les erreurs physiques (FCS/CRC) et le Spanning-Tree.",
                )
            except Exception:
                pass

        is_reachable = bool(d.get("is_reachable"))
        if not is_online:
            status = "offline"
        elif is_reachable:
            status = "online_reachable"
        else:
            status = "online_unreachable"

        return {
            "hostname": hostname,
            "ip": ip,
            "site": d.get("site"),
            "is_online": is_online,
            "is_reachable": is_reachable,
            "status": status,
            "latency_ms": latency_ms,
            "loss_pct": loss_pct,
        }

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(pool.map(_worker, devices))

    _record_transitions(devices, results)

    total = len(results)
    online = sum(1 for r in results if r["is_online"])
    offline = total - online
    with_loss = sum(1 for r in results if r["is_online"] and (r.get("loss_pct") or 0) > 0)
    online_reachable = sum(1 for r in results if r["status"] == "online_reachable")
    online_unreachable = sum(1 for r in results if r["status"] == "online_unreachable")

    return {
        "total": total,
        "online": online,
        "offline": offline,
        "with_loss": with_loss,
        "online_reachable": online_reachable,
        "online_unreachable": online_unreachable,
        "results": results,
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
