"""
NAICA — Exporteur Prometheus (/metrics).

Expose les métriques clés de NAICA au format texte Prometheus. Prometheus (ajouté à
la stack Docker) scrute cet endpoint et **stocke la série temporelle** — c'est la TSDB
qui décharge SQLite pour les métriques à haute cadence (78 équipements × la minute).
Grafana lit ensuite Prometheus pour des graphes ultra-réactifs.

Métriques exposées :
  naica_device_up{hostname,site,role}
  naica_compliance_score{hostname,site}
  naica_device_cpu_pct{hostname} / naica_device_mem_pct{hostname}
  naica_wan_latency_ms{site} / naica_wan_loss_pct{site} / naica_wan_jitter_ms{site}
  naica_findings_total{severity} / naica_cve_critical_total / naica_devices_unreachable ...
"""

from typing import List, Dict, Any

from naica.database import db
from naica.status import classify_reachability


def _esc(v: Any) -> str:
    return (
        str(v or "")
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "")
    )


def _line(name: str, labels: Dict[str, Any], value) -> str:
    if labels:
        lbl = ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items())
        return f"{name}{{{lbl}}} {value}"
    return f"{name} {value}"


def _latest_system_metrics() -> Dict[int, Dict[str, Any]]:
    """Dernier CPU/mémoire connu par équipement (une requête)."""
    out: Dict[int, Dict[str, Any]] = {}
    with db.get_conn() as conn:
        rows = conn.execute(
            """
            SELECT m.device_id, m.cpu_pct, m.mem_pct
            FROM snmp_metrics m
            JOIN (SELECT device_id, MAX(id) mid FROM snmp_metrics
                  WHERE LOWER(interface_name)='system' GROUP BY device_id) x
              ON m.id = x.mid
            """
        ).fetchall()
    for r in rows:
        out[r["device_id"]] = {"cpu": r["cpu_pct"], "mem": r["mem_pct"]}
    return out


def build_metrics() -> str:
    lines: List[str] = []

    def emit(help_txt: str, name: str, mtype: str, samples: List[str]):
        lines.append(f"# HELP {name} {help_txt}")
        lines.append(f"# TYPE {name} {mtype}")
        lines.extend(samples)

    devices = db.list_devices()
    sysm = _latest_system_metrics()

    # Disponibilité
    # Inconnu ≠ 0 : un équipement jamais mesuré n'émet aucun échantillon (absent, pas « down »),
    # et naica_device_state_unknown le signale explicitement.
    emit("Équipement joignable (1) ou non (0) — absent si jamais mesuré", "naica_device_up", "gauge",
         [_line("naica_device_up", {"hostname": d["hostname"], "site": d.get("site"), "role": d.get("role")},
                1 if classify_reachability(d)[1] else 0)
          for d in devices if classify_reachability(d)[1] is not None])
    emit("Équipement dont la joignabilité n'a jamais été mesurée (1)", "naica_device_state_unknown", "gauge",
         [_line("naica_device_state_unknown", {"hostname": d["hostname"], "site": d.get("site"), "role": d.get("role")}, 1)
          for d in devices if classify_reachability(d)[1] is None])

    # Score de conformité
    score_samples = []
    for d in devices:
        sc = db.get_latest_score(d["id"])
        if sc:
            score_samples.append(_line("naica_compliance_score",
                                       {"hostname": d["hostname"], "site": d.get("site")}, sc["score"]))
    emit("Score de conformité par équipement (0-100)", "naica_compliance_score", "gauge", score_samples)

    # CPU / mémoire (dernier poll SNMP)
    cpu_s, mem_s = [], []
    for d in devices:
        m = sysm.get(d["id"])
        if not m:
            continue
        if m.get("cpu") is not None:
            cpu_s.append(_line("naica_device_cpu_pct", {"hostname": d["hostname"]}, m["cpu"]))
        if m.get("mem") is not None:
            mem_s.append(_line("naica_device_mem_pct", {"hostname": d["hostname"]}, m["mem"]))
    emit("Utilisation CPU (%)", "naica_device_cpu_pct", "gauge", cpu_s)
    emit("Utilisation mémoire (%)", "naica_device_mem_pct", "gauge", mem_s)

    # Météo WAN — par lien (site + opérateur)
    try:
        from naica.analyze.wan_monitor import latest_weather
        wan = latest_weather().get("sites", [])
        lat, loss, jit, up = [], [], [], []
        for site in wan:
            for l in site.get("links", []):
                lbl = {"site": site["site"], "operator": l.get("operator")}
                if l.get("latency_ms") is not None:
                    lat.append(_line("naica_wan_latency_ms", lbl, l["latency_ms"]))
                loss.append(_line("naica_wan_loss_pct", lbl, l.get("loss_pct", 0)))
                jit.append(_line("naica_wan_jitter_ms", lbl, l.get("jitter_ms", 0)))
                up.append(_line("naica_wan_link_up", lbl, 1 if l.get("up") else 0))
        emit("Latence WAN par lien opérateur (ms)", "naica_wan_latency_ms", "gauge", lat)
        emit("Perte de paquets WAN (%)", "naica_wan_loss_pct", "gauge", loss)
        emit("Gigue WAN (ms)", "naica_wan_jitter_ms", "gauge", jit)
        emit("Lien WAN opérateur joignable (1/0)", "naica_wan_link_up", "gauge", up)
    except Exception:
        pass

    # Agrégats globaux
    s = db.get_global_stats()
    emit("Nombre de non-conformités actives par sévérité", "naica_findings_total", "gauge", [
        _line("naica_findings_total", {"severity": "CRITIQUE"}, s["critical_findings"]),
        _line("naica_findings_total", {"severity": "HAUTE"}, s["high_findings"]),
    ])
    emit("CVE critiques actives (CVSS >= 9)", "naica_cve_critical_total", "gauge",
         [_line("naica_cve_critical_total", {}, s["cve_critical"])])
    emit("Équipements à joignabilité inconnue (jamais mesurés)", "naica_devices_unknown", "gauge",
         [_line("naica_devices_unknown", {}, s["unknown"])])
    emit("Équipements injoignables", "naica_devices_unreachable", "gauge",
         [_line("naica_devices_unreachable", {}, s["unreachable"])])
    emit("Alertes actives", "naica_alerts_active", "gauge",
         [_line("naica_alerts_active", {}, s["active_alerts"])])
    # Aucune évaluation récente : pas d'échantillon (jamais un 0 qui ressemblerait à une mesure).
    emit("Score de conformité moyen (7 j)", "naica_compliance_avg", "gauge",
         [_line("naica_compliance_avg", {}, s["avg_score"])] if s.get("avg_score_known", True) else [])

    return "\n".join(lines) + "\n"
