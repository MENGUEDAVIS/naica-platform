"""
NAICA — Module 3 : Capacity Planning (30/90 jours) & Reporting SLA Opérateurs (MTN / Orange / Camtel).

Conforme aux règles NAICA :
- Lecture seule sur SQLite (aucune écriture lors des requêtes d'analyse).
- Déterministe, aucune métrique inventée : ce qui n'est pas mesuré reste explicitement `UNKNOWN`.
- Réutilisation des parsers existants (`naica.parsers.parse_int_status`, `naica.analyze.dhcp_ip_tracker`,
  `naica.analyze.wifi_engine`).
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from naica.database import db
from naica.parsers import parse_int_status


# ---------------------------------------------------------------------------
# Seuils & constantes
# ---------------------------------------------------------------------------

RISK_CRITICAL_PCT = 90.0
RISK_WARNING_PCT = 75.0
DEFAULT_SLA_TARGET_PCT = 99.5
DEFAULT_SLA_DAYS = 30

# Préfixes d'interfaces physiques de commutation (exclut Po, Vl, Lo, Tu, Null)
_PHYSICAL_PORT_RE = re.compile(r"^(Gi|Fa|Te|Tw|Fo|Hu|Et|Eth|Ap)", re.IGNORECASE)


def _risk_level(pct: Optional[float]) -> str:
    """Classifie un taux d'occupation (%) en CRITICAL / WARNING / OK / UNKNOWN."""
    if pct is None:
        return "UNKNOWN"
    if pct >= RISK_CRITICAL_PCT:
        return "CRITICAL"
    if pct >= RISK_WARNING_PCT:
        return "WARNING"
    return "OK"


def _parse_extra_shows(raw: Any) -> Dict[str, str]:
    """Décode configs.extra_shows (JSON str ou dict)."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


# ---------------------------------------------------------------------------
# 1. Parsing PoE (`show power inline`) — mesure réelle uniquement
# ---------------------------------------------------------------------------

def parse_power_inline(text: str) -> Optional[Dict[str, Any]]:
    """Parse la sortie Cisco `show power inline` (résumé module).

    Exemple typique :
        Module   Available     Used     Remaining
                  (Watts)     (Watts)    (Watts)
        ------   ---------   --------   ---------
        1           370.0      124.5       245.5

    Retourne None si aucune donnée de budget PoE n'est présente (jamais de valeurs inventées).
    """
    if not text or not isinstance(text, str):
        return None

    total_available = 0.0
    total_used = 0.0
    total_remaining = 0.0
    modules_found = 0

    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        # Ligne module : "<mod>  <available>  <used>  <remaining>"
        m = re.match(
            r"^(?:\d+|Switch\s*\d+)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s*$",
            s,
            re.IGNORECASE,
        )
        if m:
            avail = float(m.group(1))
            used = float(m.group(2))
            rem = float(m.group(3))
            # Vérification de cohérence basique (avail > 0)
            if avail > 0:
                total_available += avail
                total_used += used
                total_remaining += rem
                modules_found += 1

    if modules_found > 0 and total_available > 0:
        util_pct = round((total_used / total_available) * 100.0, 1)
        return {
            "budget_watts": round(total_available, 1),
            "used_watts": round(total_used, 1),
            "remaining_watts": round(total_remaining, 1),
            "utilization_pct": util_pct,
            "modules_count": modules_found,
            "source": "show_power_inline",
            "evidence_state": "MEASURED",
        }

    return None


# ---------------------------------------------------------------------------
# 2. Capacité : Ports Switchs, PoE, DHCP, CPU/RAM SNMP
# ---------------------------------------------------------------------------

def _collect_port_capacity(
    devices: List[Dict[str, Any]],
    latest_cfgs: Dict[int, Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Calcule l'occupation des ports d'accès par switch et par site depuis `show_int_status`."""
    device_rows: List[Dict[str, Any]] = []
    by_site: Dict[str, Dict[str, Any]] = {}

    for dev in devices:
        dev_id = dev["id"]
        hostname = dev.get("hostname") or f"dev-{dev_id}"
        site = dev.get("site") or "Inconnu"
        role = (dev.get("role") or "").lower()
        model = dev.get("model") or ""

        # Ignorer les équipements non-switch (pare-feu, serveurs)
        if any(k in role for k in ("firewall", "server")):
            continue

        cfg = latest_cfgs.get(dev_id) or {}
        extra = _parse_extra_shows(cfg.get("extra_shows"))
        show_status = (
            extra.get("show_int_status")
            or extra.get("show_interfaces_status")
            or ""
        )
        parsed = parse_int_status(show_status) if show_status else []

        # Conserver les ports physiques uniquement (exclut Po*, Vl*, Lo*)
        phys_ports = [p for p in parsed if _PHYSICAL_PORT_RE.match(p.get("port") or "")]
        if not phys_ports and parsed:
            # Si format de port non standard, garder l'ensemble hors Po/Vl
            phys_ports = [
                p for p in parsed
                if not (p.get("port") or "").lower().startswith(("po", "vl", "lo"))
            ]

        total_ports = len(phys_ports)
        if total_ports > 0:
            connected = sum(1 for p in phys_ports if p.get("status") == "connected")
            disabled = sum(1 for p in phys_ports if p.get("status") in ("disabled", "err-disabled"))
            free = total_ports - connected
            occ_pct = round((connected / total_ports) * 100.0, 1)
            risk = _risk_level(occ_pct)
            evidence_state = "MEASURED"
        else:
            connected = 0
            disabled = 0
            free = 0
            occ_pct = None
            risk = "UNKNOWN"
            evidence_state = "UNKNOWN"

        entry = {
            "device_id": dev_id,
            "hostname": hostname,
            "site": site,
            "role": dev.get("role") or "switch",
            "model": model or "—",
            "total_ports": total_ports,
            "connected_ports": connected,
            "free_ports": free,
            "disabled_ports": disabled,
            "occupancy_pct": occ_pct,
            "risk_level": risk,
            "evidence_state": evidence_state,
            "collected_at": cfg.get("collected_at"),
        }
        device_rows.append(entry)

        agg = by_site.setdefault(site, {
            "site": site,
            "switches_total": 0,
            "switches_measured": 0,
            "total_ports": 0,
            "connected_ports": 0,
            "free_ports": 0,
            "disabled_ports": 0,
            "critical_switches": 0,
            "warning_switches": 0,
        })
        agg["switches_total"] += 1
        if total_ports > 0:
            agg["switches_measured"] += 1
            agg["total_ports"] += total_ports
            agg["connected_ports"] += connected
            agg["free_ports"] += free
            agg["disabled_ports"] += disabled
            if risk == "CRITICAL":
                agg["critical_switches"] += 1
            elif risk == "WARNING":
                agg["warning_switches"] += 1

    # Finalisation pourcentages et risques par site
    for agg in by_site.values():
        if agg["total_ports"] > 0:
            pct = round((agg["connected_ports"] / agg["total_ports"]) * 100.0, 1)
            agg["occupancy_pct"] = pct
            agg["risk_level"] = _risk_level(pct)
            agg["evidence_state"] = "MEASURED"
        else:
            agg["occupancy_pct"] = None
            agg["risk_level"] = "UNKNOWN"
            agg["evidence_state"] = "UNKNOWN"

    device_rows.sort(
        key=lambda r: (
            0 if r["risk_level"] == "CRITICAL" else 1 if r["risk_level"] == "WARNING" else 2 if r["risk_level"] == "OK" else 3,
            -(r["occupancy_pct"] if r["occupancy_pct"] is not None else -1.0),
            r["site"],
            r["hostname"],
        )
    )
    return device_rows, by_site


def _collect_poe_capacity(
    devices: List[Dict[str, Any]],
    latest_cfgs: Dict[int, Dict[str, Any]],
    site_filter: Optional[str] = None,
) -> Dict[str, Dict[str, Any]]:
    """Calcule l'utilisation du budget PoE par site.

    Priorité 1 : mesure CLI directe `show_power_inline` dans `configs.extra_shows`.
    Priorité 2 : estimation via `naica.analyze.wifi_engine.discover_wifi_infrastructure()` si disponible.
    Sinon : `UNKNOWN` (jamais de valeurs inventées).
    """
    poe_by_site: Dict[str, Dict[str, Any]] = {}

    # 1. Parsing CLI réel `show_power_inline`
    for dev in devices:
        site = dev.get("site") or "Inconnu"
        cfg = latest_cfgs.get(dev["id"]) or {}
        extra = _parse_extra_shows(cfg.get("extra_shows"))
        raw_poe = extra.get("show_power_inline") or extra.get("show_power_inline_summary") or ""
        parsed = parse_power_inline(raw_poe)
        if parsed:
            agg = poe_by_site.setdefault(site, {
                "site": site,
                "poe_switches_measured": 0,
                "budget_watts": 0.0,
                "used_watts": 0.0,
                "remaining_watts": 0.0,
                "source": "show_power_inline",
                "evidence_state": "MEASURED",
            })
            agg["poe_switches_measured"] += 1
            agg["budget_watts"] = round(agg["budget_watts"] + parsed["budget_watts"], 1)
            agg["used_watts"] = round(agg["used_watts"] + parsed["used_watts"], 1)
            agg["remaining_watts"] = round(agg["remaining_watts"] + parsed["remaining_watts"], 1)

    # 2. Fallback gracieux sur wifi_engine pour les sites sans show_power_inline
    try:
        from naica.analyze.wifi_engine import discover_wifi_infrastructure
        wifi = discover_wifi_infrastructure()
        poe_switches = wifi.get("poe_switches") or []
        wifi_by_site: Dict[str, List[Dict[str, Any]]] = {}
        for sw in poe_switches:
            s = sw.get("site") or "Inconnu"
            if site_filter and s.lower() != site_filter.lower():
                continue
            wifi_by_site.setdefault(s, []).append(sw)

        for s, sw_list in wifi_by_site.items():
            if s in poe_by_site:
                continue  # La mesure CLI prime toujours
            # N'utiliser l'estimation wifi_engine que si des APs PoE actifs ont été détectés
            allocated = sum(float(sw.get("allocated_watts") or 0.0) for sw in sw_list)
            budget = sum(float(sw.get("budget_watts") or 0.0) for sw in sw_list)
            if budget > 0 and allocated > 0:
                poe_by_site[s] = {
                    "site": s,
                    "poe_switches_measured": len(sw_list),
                    "budget_watts": round(budget, 1),
                    "used_watts": round(allocated, 1),
                    "remaining_watts": round(max(0.0, budget - allocated), 1),
                    "source": "wifi_engine_estimate",
                    "evidence_state": "ESTIMATED",
                }
    except Exception:
        pass

    # Finalisation pourcentages et risques
    for agg in poe_by_site.values():
        b = agg.get("budget_watts") or 0.0
        u = agg.get("used_watts") or 0.0
        if b > 0:
            pct = round((u / b) * 100.0, 1)
            agg["utilization_pct"] = pct
            agg["risk_level"] = _risk_level(pct)
        else:
            agg["utilization_pct"] = None
            agg["risk_level"] = "UNKNOWN"

    return poe_by_site


def _collect_dhcp_capacity(site_filter: Optional[str] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Calcule l'utilisation des pools DHCP par scope et par site (en lecture seule).

    Réutilise `extract_dhcp_scopes()` et `_match_scope()` de `naica.analyze.dhcp_ip_tracker`
    avec `build_ipam()` sans écriture SQLite.
    """
    scopes_out: List[Dict[str, Any]] = []
    by_site: Dict[str, Dict[str, Any]] = {}

    try:
        from naica.analyze.dhcp_ip_tracker import extract_dhcp_scopes, _match_scope
        from naica.analyze.ipam import build_ipam

        scopes = extract_dhcp_scopes()
        if site_filter:
            scopes = [s for s in scopes if (s.get("site") or "").lower() == site_filter.lower()]

        if not scopes:
            return [], {}

        ipam_data = build_ipam()
        hosts = ipam_data.get("hosts") or []

        scope_counts: Dict[str, int] = {sc["id"]: 0 for sc in scopes}
        for h in hosts:
            ip = h.get("ip")
            if not ip:
                continue
            matched_sc, lease_type = _match_scope(ip, scopes)
            if matched_sc and lease_type == "DYNAMIC" and matched_sc["id"] in scope_counts:
                scope_counts[matched_sc["id"]] += 1

        for sc in scopes:
            site = sc.get("site") or "Inconnu"
            cap = int(sc.get("total_dynamic_capacity") or 0)
            used = int(scope_counts.get(sc["id"], 0))
            if cap > 0:
                util_pct: Optional[float] = round((used / cap) * 100.0, 1)
                free = max(0, cap - used)
                risk = _risk_level(util_pct)
                ev = "MEASURED"
            else:
                util_pct = None
                free = None
                risk = "UNKNOWN"
                ev = "UNKNOWN"

            entry = {
                "id": sc["id"],
                "site": site,
                "server_hostname": sc.get("server_hostname") or "—",
                "interface": sc.get("interface") or "—",
                "subnet": sc.get("subnet") or "—",
                "total_capacity": cap,
                "active_leases": used,
                "free_ips": free,
                "utilization_pct": util_pct,
                "risk_level": risk,
                "evidence_state": ev,
                "source": sc.get("source") or "unknown",
            }
            scopes_out.append(entry)

            agg = by_site.setdefault(site, {
                "site": site,
                "scopes_count": 0,
                "total_capacity": 0,
                "active_leases": 0,
                "critical_scopes": 0,
                "warning_scopes": 0,
            })
            agg["scopes_count"] += 1
            if cap > 0:
                agg["total_capacity"] += cap
                agg["active_leases"] += used
                if risk == "CRITICAL":
                    agg["critical_scopes"] += 1
                elif risk == "WARNING":
                    agg["warning_scopes"] += 1

        for agg in by_site.values():
            if agg["total_capacity"] > 0:
                pct = round((agg["active_leases"] / agg["total_capacity"]) * 100.0, 1)
                agg["utilization_pct"] = pct
                agg["free_ips"] = max(0, agg["total_capacity"] - agg["active_leases"])
                agg["risk_level"] = _risk_level(pct)
                agg["evidence_state"] = "MEASURED"
            else:
                agg["utilization_pct"] = None
                agg["free_ips"] = None
                agg["risk_level"] = "UNKNOWN"
                agg["evidence_state"] = "UNKNOWN"

        scopes_out.sort(
            key=lambda s: (
                0 if s["risk_level"] == "CRITICAL" else 1 if s["risk_level"] == "WARNING" else 2 if s["risk_level"] == "OK" else 3,
                -(s["utilization_pct"] if s["utilization_pct"] is not None else -1.0),
                s["site"],
            )
        )
    except Exception:
        return [], {}

    return scopes_out, by_site


def _collect_snmp_cpu_ram(site_filter: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Agrège les métriques CPU et RAM depuis `snmp_metrics` par site (lecture seule)."""
    by_site: Dict[str, Dict[str, Any]] = {}
    cutoff = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")

    try:
        with db.get_conn() as conn:
            params: List[Any] = [cutoff]
            site_clause = ""
            if site_filter:
                site_clause = "AND LOWER(d.site) = LOWER(?)"
                params.append(site_filter)

            rows = conn.execute(
                f"""
                SELECT d.site AS site,
                       COUNT(m.id) AS sample_count,
                       AVG(m.cpu_pct) AS cpu_avg,
                       MAX(m.cpu_pct) AS cpu_max,
                       AVG(m.mem_pct) AS mem_avg,
                       MAX(m.mem_pct) AS mem_max,
                       MAX(m.collected_at) AS latest_at
                FROM snmp_metrics m
                JOIN devices d ON d.id = m.device_id
                WHERE m.collected_at >= ?
                  AND (m.cpu_pct IS NOT NULL OR m.mem_pct IS NOT NULL)
                  {site_clause}
                GROUP BY d.site
                """,
                tuple(params),
            ).fetchall()

            for r in rows:
                site = r["site"] or "Inconnu"
                cpu_avg = round(float(r["cpu_avg"]), 1) if r["cpu_avg"] is not None else None
                cpu_max = round(float(r["cpu_max"]), 1) if r["cpu_max"] is not None else None
                mem_avg = round(float(r["mem_avg"]), 1) if r["mem_avg"] is not None else None
                mem_max = round(float(r["mem_max"]), 1) if r["mem_max"] is not None else None
                peak = max(v for v in (cpu_max, mem_max) if v is not None) if (cpu_max is not None or mem_max is not None) else None
                by_site[site] = {
                    "site": site,
                    "sample_count": int(r["sample_count"] or 0),
                    "cpu_avg_pct": cpu_avg,
                    "cpu_max_pct": cpu_max,
                    "mem_avg_pct": mem_avg,
                    "mem_max_pct": mem_max,
                    "risk_level": _risk_level(peak),
                    "evidence_state": "MEASURED" if peak is not None else "UNKNOWN",
                    "latest_collected_at": r["latest_at"],
                }
    except sqlite3.OperationalError:
        return {}
    except Exception:
        return {}

    return by_site


def _forecast_horizon_recommendation(
    port_pct: Optional[float],
    poe_pct: Optional[float],
    dhcp_pct: Optional[float],
    snmp_peak: Optional[float],
) -> Dict[str, Any]:
    """Synthétise le risque capacitaire à horizon 30j et 90j sans inventer de taux de croissance."""
    measured = [v for v in (port_pct, poe_pct, dhcp_pct, snmp_peak) if v is not None]
    if not measured:
        return {
            "horizon_30d": "UNKNOWN",
            "horizon_90d": "UNKNOWN",
            "overall_risk": "UNKNOWN",
            "recommendation": "Collecter `show interfaces status`, `show power inline` et SNMP pour établir une prévision.",
        }

    peak = max(measured)
    if peak >= RISK_CRITICAL_PCT:
        return {
            "horizon_30d": "CRITICAL",
            "horizon_90d": "CRITICAL",
            "overall_risk": "CRITICAL",
            "recommendation": "Action immédiate (< 30j) : saturation >= 90% détectée. Planifier extension matérielle ou rééquilibrage.",
        }
    if peak >= RISK_WARNING_PCT:
        return {
            "horizon_30d": "WARNING",
            "horizon_90d": "CRITICAL",
            "overall_risk": "WARNING",
            "recommendation": "Anticipation 30-90j : seuil d'alerte >= 75% atteint. Préparer budget et commande d'extension.",
        }
    return {
        "horizon_30d": "OK",
        "horizon_90d": "OK",
        "overall_risk": "OK",
        "recommendation": "Capacité nominale : marge suffisante sur l'horizon 30/90 jours.",
    }


def build_capacity_overview(site_filter: Optional[str] = None) -> Dict[str, Any]:
    """Point d'entrée principal : vue consolidée Capacity Planning (Ports, PoE, DHCP, CPU/RAM)."""
    all_devices = db.list_devices()
    if site_filter:
        devices = [d for d in all_devices if (d.get("site") or "").lower() == site_filter.lower()]
    else:
        devices = all_devices

    latest_cfgs_list = db.list_latest_configs(site=site_filter) if site_filter else db.list_latest_configs()
    latest_cfgs = {c["device_id"]: c for c in latest_cfgs_list}

    switch_ports, ports_by_site = _collect_port_capacity(devices, latest_cfgs)
    poe_by_site = _collect_poe_capacity(devices, latest_cfgs, site_filter=site_filter)
    dhcp_scopes, dhcp_by_site = _collect_dhcp_capacity(site_filter=site_filter)
    snmp_by_site = _collect_snmp_cpu_ram(site_filter=site_filter)

    # Ensemble de tous les sites découverts
    all_sites = sorted(
        set(ports_by_site.keys())
        | set(poe_by_site.keys())
        | set(dhcp_by_site.keys())
        | set(snmp_by_site.keys())
        | {(d.get("site") or "Inconnu") for d in devices}
    )

    site_summaries: List[Dict[str, Any]] = []
    for site in all_sites:
        p = ports_by_site.get(site) or {
            "switches_total": 0,
            "switches_measured": 0,
            "total_ports": 0,
            "connected_ports": 0,
            "free_ports": 0,
            "occupancy_pct": None,
            "risk_level": "UNKNOWN",
            "evidence_state": "UNKNOWN",
            "critical_switches": 0,
            "warning_switches": 0,
        }
        poe = poe_by_site.get(site) or {
            "poe_switches_measured": 0,
            "budget_watts": None,
            "used_watts": None,
            "remaining_watts": None,
            "utilization_pct": None,
            "risk_level": "UNKNOWN",
            "source": "none",
            "evidence_state": "UNKNOWN",
        }
        dh = dhcp_by_site.get(site) or {
            "scopes_count": 0,
            "total_capacity": 0,
            "active_leases": 0,
            "free_ips": None,
            "utilization_pct": None,
            "risk_level": "UNKNOWN",
            "evidence_state": "UNKNOWN",
        }
        sn = snmp_by_site.get(site) or {
            "sample_count": 0,
            "cpu_avg_pct": None,
            "cpu_max_pct": None,
            "mem_avg_pct": None,
            "mem_max_pct": None,
            "risk_level": "UNKNOWN",
            "evidence_state": "UNKNOWN",
            "latest_collected_at": None,
        }
        snmp_peak = (
            max(v for v in (sn["cpu_max_pct"], sn["mem_max_pct"]) if v is not None)
            if (sn["cpu_max_pct"] is not None or sn["mem_max_pct"] is not None)
            else None
        )
        forecast = _forecast_horizon_recommendation(
            p["occupancy_pct"], poe["utilization_pct"], dh["utilization_pct"], snmp_peak
        )

        site_summaries.append({
            "site": site,
            "ports": {
                "switches_total": p["switches_total"],
                "switches_measured": p["switches_measured"],
                "total_ports": p["total_ports"],
                "connected_ports": p["connected_ports"],
                "free_ports": p["free_ports"],
                "occupancy_pct": p["occupancy_pct"],
                "risk_level": p["risk_level"],
                "evidence_state": p["evidence_state"],
                "critical_switches": p.get("critical_switches", 0),
                "warning_switches": p.get("warning_switches", 0),
            },
            "poe": {
                "poe_switches_measured": poe["poe_switches_measured"],
                "budget_watts": poe["budget_watts"],
                "used_watts": poe["used_watts"],
                "remaining_watts": poe["remaining_watts"],
                "utilization_pct": poe["utilization_pct"],
                "risk_level": poe["risk_level"],
                "source": poe["source"],
                "evidence_state": poe["evidence_state"],
            },
            "dhcp": {
                "scopes_count": dh["scopes_count"],
                "total_capacity": dh["total_capacity"],
                "active_leases": dh["active_leases"],
                "free_ips": dh["free_ips"],
                "utilization_pct": dh["utilization_pct"],
                "risk_level": dh["risk_level"],
                "evidence_state": dh["evidence_state"],
            },
            "snmp": {
                "sample_count": sn["sample_count"],
                "cpu_avg_pct": sn["cpu_avg_pct"],
                "cpu_max_pct": sn["cpu_max_pct"],
                "mem_avg_pct": sn["mem_avg_pct"],
                "mem_max_pct": sn["mem_max_pct"],
                "risk_level": sn["risk_level"],
                "evidence_state": sn["evidence_state"],
                "latest_collected_at": sn["latest_collected_at"],
            },
            "forecast": forecast,
        })

    # KPIs globaux
    total_ports = sum(s["total_ports"] for s in switch_ports)
    connected_ports = sum(s["connected_ports"] for s in switch_ports)
    free_ports = sum(s["free_ports"] for s in switch_ports)
    global_port_occ = round((connected_ports / total_ports) * 100.0, 1) if total_ports > 0 else None

    critical_switches = sum(1 for s in switch_ports if s["risk_level"] == "CRITICAL")
    warning_switches = sum(1 for s in switch_ports if s["risk_level"] == "WARNING")
    measured_switches = sum(1 for s in switch_ports if s["evidence_state"] == "MEASURED")

    critical_dhcp = sum(1 for sc in dhcp_scopes if sc["risk_level"] == "CRITICAL")
    warning_dhcp = sum(1 for sc in dhcp_scopes if sc["risk_level"] == "WARNING")

    poe_measured_sites = sum(1 for s in site_summaries if s["poe"]["evidence_state"] != "UNKNOWN")
    poe_at_risk_sites = sum(1 for s in site_summaries if s["poe"]["risk_level"] in ("CRITICAL", "WARNING"))

    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "site_filter": site_filter,
        "thresholds": {
            "warning_pct": RISK_WARNING_PCT,
            "critical_pct": RISK_CRITICAL_PCT,
        },
        "summary": {
            "total_sites": len(site_summaries),
            "total_switches": len(switch_ports),
            "measured_switches": measured_switches,
            "total_ports": total_ports,
            "connected_ports": connected_ports,
            "free_ports": free_ports,
            "global_port_occupancy_pct": global_port_occ,
            "critical_switches": critical_switches,
            "warning_switches": warning_switches,
            "poe_measured_sites": poe_measured_sites,
            "poe_at_risk_sites": poe_at_risk_sites,
            "total_dhcp_scopes": len(dhcp_scopes),
            "critical_dhcp_scopes": critical_dhcp,
            "warning_dhcp_scopes": warning_dhcp,
        },
        "sites": site_summaries,
        "switch_ports": switch_ports,
        "dhcp_scopes": dhcp_scopes,
    }


# ---------------------------------------------------------------------------
# 3. Calculateur SLA Mensuel Opérateurs (MTN / Orange / Camtel)
# ---------------------------------------------------------------------------

def _normalize_probe_status(status: Optional[str], up: Any = None) -> str:
    """Normalise le statut d'une sonde `wan_probes` en ok / degraded / down."""
    s = (status or "").strip().lower()
    if s in ("ok", "up", "online", "healthy"):
        return "ok"
    if s in ("degraded", "warn", "warning", "high_latency"):
        return "degraded"
    if s in ("down", "offline", "timeout", "unreachable", "failed"):
        return "down"
    if up is not None:
        return "ok" if bool(up) else "down"
    return "down"


def _evidence_state_for_probes(total: int) -> str:
    if total >= 10:
        return "AUTHORITATIVE"
    if total >= 1:
        return "LIMITED"
    return "UNKNOWN"


def build_operator_sla(
    days: int = DEFAULT_SLA_DAYS,
    sla_target_pct: float = DEFAULT_SLA_TARGET_PCT,
) -> Dict[str, Any]:
    """Calcule la conformité SLA mensuelle par couple `(site, operator)` depuis `wan_probes`.

    Métriques par lien :
    - total_probes, ok_probes, degraded_probes, down_probes
    - availability_pct = (ok + degraded) / total * 100
    - strict_availability_pct = ok / total * 100
    - estimated_downtime_minutes = (down / total) * (days * 1440)
    - avg_latency_ms, avg_loss_pct
    - sla_target_pct, sla_gap_pct, sla_met (bool), evidence_state (AUTHORITATIVE | LIMITED | UNKNOWN)
    """
    days = max(1, int(days))
    target = float(sla_target_pct)
    now = datetime.now()
    cutoff = (now - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    window_minutes = float(days * 24 * 60)

    # Regrouper les sondes par (site, operator)
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}

    try:
        with db.get_conn() as conn:
            # Récupérer d'abord les liens déclarés (si la table wan_links existe) afin de signaler UNKNOWN si 0 sonde
            try:
                link_rows = conn.execute(
                    "SELECT site, operator FROM wan_links WHERE enabled = 1"
                ).fetchall()
                for lr in link_rows:
                    key = (lr["site"] or "Inconnu", lr["operator"] or "Inconnu")
                    grouped.setdefault(key, {
                        "total": 0,
                        "ok": 0,
                        "degraded": 0,
                        "down": 0,
                        "latencies": [],
                        "losses": [],
                        "first_probed_at": None,
                        "last_probed_at": None,
                    })
            except sqlite3.OperationalError:
                pass

            rows = conn.execute(
                """
                SELECT site, operator, status, latency_ms, loss_pct, probed_at, up
                FROM wan_probes
                WHERE probed_at >= ?
                ORDER BY probed_at ASC
                """,
                (cutoff,),
            ).fetchall()

            for r in rows:
                site = r["site"] or "Inconnu"
                operator = r["operator"] or "Inconnu"
                key = (site, operator)
                bucket = grouped.setdefault(key, {
                    "total": 0,
                    "ok": 0,
                    "degraded": 0,
                    "down": 0,
                    "latencies": [],
                    "losses": [],
                    "first_probed_at": None,
                    "last_probed_at": None,
                })
                st = _normalize_probe_status(r["status"], r["up"])
                bucket["total"] += 1
                bucket[st] += 1

                if r["latency_ms"] is not None:
                    try:
                        bucket["latencies"].append(float(r["latency_ms"]))
                    except (ValueError, TypeError):
                        pass
                if r["loss_pct"] is not None:
                    try:
                        bucket["losses"].append(float(r["loss_pct"]))
                    except (ValueError, TypeError):
                        pass

                p_at = r["probed_at"]
                if p_at:
                    if bucket["first_probed_at"] is None or p_at < bucket["first_probed_at"]:
                        bucket["first_probed_at"] = p_at
                    if bucket["last_probed_at"] is None or p_at > bucket["last_probed_at"]:
                        bucket["last_probed_at"] = p_at
    except sqlite3.OperationalError:
        grouped = {}

    links: List[Dict[str, Any]] = []
    op_rollup: Dict[str, Dict[str, Any]] = {}

    for (site, operator), b in sorted(grouped.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        total = b["total"]
        ok_c = b["ok"]
        deg_c = b["degraded"]
        down_c = b["down"]
        evidence = _evidence_state_for_probes(total)

        if total > 0:
            avail_pct: Optional[float] = round(((ok_c + deg_c) / total) * 100.0, 3)
            strict_pct: Optional[float] = round((ok_c / total) * 100.0, 3)
            downtime_min: Optional[float] = round((down_c / total) * window_minutes, 1)
            sla_gap: Optional[float] = round(avail_pct - target, 3)
            sla_met = bool(avail_pct >= target)
        else:
            avail_pct = None
            strict_pct = None
            downtime_min = None
            sla_gap = None
            sla_met = False

        avg_lat = round(sum(b["latencies"]) / len(b["latencies"]), 1) if b["latencies"] else None
        avg_loss = round(sum(b["losses"]) / len(b["losses"]), 2) if b["losses"] else None

        link_item = {
            "site": site,
            "operator": operator,
            "total_probes": total,
            "ok_probes": ok_c,
            "degraded_probes": deg_c,
            "down_probes": down_c,
            "availability_pct": avail_pct,
            "strict_availability_pct": strict_pct,
            "estimated_downtime_minutes": downtime_min,
            "avg_latency_ms": avg_lat,
            "avg_loss_pct": avg_loss,
            "sla_target_pct": target,
            "sla_gap_pct": sla_gap,
            "sla_met": sla_met,
            "evidence_state": evidence,
            "first_probed_at": b["first_probed_at"],
            "last_probed_at": b["last_probed_at"],
        }
        links.append(link_item)

        # Agrégation par opérateur
        op_agg = op_rollup.setdefault(operator, {
            "operator": operator,
            "links_total": 0,
            "links_measured": 0,
            "links_breached": 0,
            "links_compliant": 0,
            "total_probes": 0,
            "ok_probes": 0,
            "degraded_probes": 0,
            "down_probes": 0,
            "latencies": [],
            "losses": [],
            "estimated_downtime_minutes": 0.0,
        })
        op_agg["links_total"] += 1
        op_agg["total_probes"] += total
        op_agg["ok_probes"] += ok_c
        op_agg["degraded_probes"] += deg_c
        op_agg["down_probes"] += down_c
        op_agg["latencies"].extend(b["latencies"])
        op_agg["losses"].extend(b["losses"])
        if total > 0:
            op_agg["links_measured"] += 1
            op_agg["estimated_downtime_minutes"] = round(
                op_agg["estimated_downtime_minutes"] + (downtime_min or 0.0), 1
            )
            if sla_met:
                op_agg["links_compliant"] += 1
            else:
                op_agg["links_breached"] += 1

    operators_summary: List[Dict[str, Any]] = []
    for op_name, agg in sorted(op_rollup.items()):
        tot = agg["total_probes"]
        if tot > 0:
            av = round(((agg["ok_probes"] + agg["degraded_probes"]) / tot) * 100.0, 3)
            st_av = round((agg["ok_probes"] / tot) * 100.0, 3)
            met = bool(av >= target)
        else:
            av = None
            st_av = None
            met = False
        operators_summary.append({
            "operator": op_name,
            "links_total": agg["links_total"],
            "links_measured": agg["links_measured"],
            "links_compliant": agg["links_compliant"],
            "links_breached": agg["links_breached"],
            "total_probes": tot,
            "availability_pct": av,
            "strict_availability_pct": st_av,
            "estimated_downtime_minutes": agg["estimated_downtime_minutes"] if tot > 0 else None,
            "avg_latency_ms": round(sum(agg["latencies"]) / len(agg["latencies"]), 1) if agg["latencies"] else None,
            "avg_loss_pct": round(sum(agg["losses"]) / len(agg["losses"]), 2) if agg["losses"] else None,
            "sla_target_pct": target,
            "sla_met": met,
            "evidence_state": _evidence_state_for_probes(tot),
        })

    # Tri : breaches mesurées d'abord, puis availability croissante
    links.sort(
        key=lambda l: (
            0 if (l["total_probes"] > 0 and not l["sla_met"]) else 1 if l["total_probes"] > 0 else 2,
            l["availability_pct"] if l["availability_pct"] is not None else 999.0,
            l["operator"],
            l["site"],
        )
    )

    measured_links = [l for l in links if l["total_probes"] > 0]
    breached_links = [l for l in measured_links if not l["sla_met"]]
    compliant_links = [l for l in measured_links if l["sla_met"]]
    global_avail = (
        round(sum(l["availability_pct"] for l in measured_links if l["availability_pct"] is not None) / len(measured_links), 3)
        if measured_links else None
    )
    total_downtime = round(sum(l["estimated_downtime_minutes"] or 0.0 for l in measured_links), 1)

    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "period_days": days,
        "window_start": cutoff,
        "window_end": now.strftime("%Y-%m-%d %H:%M:%S"),
        "sla_target_pct": target,
        "summary": {
            "total_links": len(links),
            "measured_links": len(measured_links),
            "compliant_links": len(compliant_links),
            "breached_links": len(breached_links),
            "unknown_links": len(links) - len(measured_links),
            "global_availability_pct": global_avail,
            "total_estimated_downtime_minutes": total_downtime,
        },
        "operators": operators_summary,
        "links": links,
    }


# ---------------------------------------------------------------------------
# 4. Générateur de Rapport Markdown de Réclamation SLA (MTN / Orange / Camtel)
# ---------------------------------------------------------------------------

def generate_sla_claim_report(
    days: int = DEFAULT_SLA_DAYS,
    sla_target_pct: float = DEFAULT_SLA_TARGET_PCT,
    operator: Optional[str] = None,
) -> Dict[str, Any]:
    """Génère un rapport Markdown structuré prêt à être envoyé à l'opérateur (MTN / Orange / Camtel)
    pour réclamation de pénalités SLA ou revue mensuelle de qualité de service."""
    sla_data = build_operator_sla(days=days, sla_target_pct=sla_target_pct)
    all_links = sla_data["links"]
    if operator:
        op_l = operator.strip().lower()
        links = [l for l in all_links if op_l in (l["operator"] or "").lower()]
    else:
        links = all_links

    measured = [l for l in links if l["total_probes"] > 0]
    breaches = [l for l in measured if not l["sla_met"]]
    target_label = operator.strip() if operator else "Tous Opérateurs (MTN / Orange / Camtel)"
    gen_at = sla_data["generated_at"]

    md: List[str] = [
        f"# Rapport Mensuel de Conformité & Réclamation SLA — {target_label}",
        "",
        f"- **Date de génération** : {gen_at}",
        f"- **Période analysée** : {sla_data['window_start']} → {sla_data['window_end']} ({days} jours)",
        f"- **Objectif SLA contractuel** : **{sla_target_pct:.2f}%**",
        f"- **Liens évalués** : {len(measured)} mesurés / {len(links)} configurés",
        f"- **Liens en violation SLA (Breach)** : **{len(breaches)}**",
        "",
        "---",
        "",
    ]

    if breaches:
        md.append("## 1. Synthèse des Violations Contractuelles (Réclamation Pénalités)")
        md.append("")
        md.append(
            "| Site | Opérateur | Disponibilité | SLA Cible | Écart | Indisponibilité Est. | Sondes DOWN / Total | Latence Moy. | Perte Moy. | Preuve |"
        )
        md.append(
            "|------|-----------|--------------:|----------:|------:|---------------------:|--------------------:|-------------:|-----------:|--------|"
        )
        for b in breaches:
            av_s = f"{b['availability_pct']:.2f}%" if b["availability_pct"] is not None else "UNKNOWN"
            gap_s = f"{b['sla_gap_pct']:+.2f}%" if b["sla_gap_pct"] is not None else "—"
            dt_s = f"{b['estimated_downtime_minutes']:.1f} min" if b["estimated_downtime_minutes"] is not None else "—"
            lat_s = f"{b['avg_latency_ms']:.1f} ms" if b["avg_latency_ms"] is not None else "—"
            loss_s = f"{b['avg_loss_pct']:.2f}%" if b["avg_loss_pct"] is not None else "—"
            md.append(
                f"| {b['site']} | {b['operator']} | **{av_s}** | {sla_target_pct:.2f}% | {gap_s} | {dt_s} | "
                f"{b['down_probes']} / {b['total_probes']} | {lat_s} | {loss_s} | {b['evidence_state']} |"
            )
        md.append("")
        md.append(
            "> **Demande formelle** : Conformément aux clauses SLA en vigueur, nous sollicitons l'ouverture d'un dossier "
            "de réclamation (avoir / crédit de service) ainsi qu'un rapport d'incident (RFO) détaillant les causes "
            "racines des coupures constatées sur les liaisons listées ci-dessus."
        )
        md.append("")
    else:
        md.append("## 1. Synthèse des Violations Contractuelles")
        md.append("")
        if measured:
            md.append(
                f"Aucune violation SLA détectée sur la période ({days} jours) par rapport au seuil de **{sla_target_pct:.2f}%**."
            )
        else:
            md.append(
                "Aucune sonde WAN disponible sur la période demandée (`UNKNOWN`). Impossible d'établir une violation SLA."
            )
        md.append("")

    md.append("## 2. Détail Complet par Liaison")
    md.append("")
    if links:
        md.append(
            "| Site | Opérateur | Statut SLA | Disponibilité | Dispo. Stricte (OK) | OK / Dégradé / DOWN | Latence Moy. | Perte Moy. | Preuve |"
        )
        md.append(
            "|------|-----------|------------|--------------:|--------------------:|--------------------:|-------------:|-----------:|--------|"
        )
        for l in links:
            if l["total_probes"] == 0:
                st_label = "UNKNOWN"
                av_s = "UNKNOWN"
                str_s = "UNKNOWN"
            else:
                st_label = "CONFORME" if l["sla_met"] else "BREACH"
                av_s = f"{l['availability_pct']:.2f}%"
                str_s = f"{l['strict_availability_pct']:.2f}%"
            lat_s = f"{l['avg_latency_ms']:.1f} ms" if l["avg_latency_ms"] is not None else "—"
            loss_s = f"{l['avg_loss_pct']:.2f}%" if l["avg_loss_pct"] is not None else "—"
            md.append(
                f"| {l['site']} | {l['operator']} | {st_label} | {av_s} | {str_s} | "
                f"{l['ok_probes']} / {l['degraded_probes']} / {l['down_probes']} | {lat_s} | {loss_s} | {l['evidence_state']} |"
            )
    else:
        md.append("_Aucune liaison trouvée pour le filtre sélectionné._")

    md.append("")
    md.append("---")
    md.append("_Rapport généré automatiquement par NAICA (Network AI Compliance & Assurance) à partir des sondes WAN horodatées._")

    return {
        "generated_at": gen_at,
        "period_days": days,
        "sla_target_pct": float(sla_target_pct),
        "operator_filter": operator,
        "links_evaluated": len(measured),
        "breaches_count": len(breaches),
        "breached_links": breaches,
        "markdown": "\n".join(md),
    }
