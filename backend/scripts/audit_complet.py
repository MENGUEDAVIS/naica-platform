"""
Audit complet du réseau CFAO Mobility — collecte fraîche + tous les moteurs NAICA.

Enchaîne, dans l'ordre, tout ce que NAICA sait faire, puis exporte un dossier
autonome destiné au rédacteur du rapport (LaTeX ou autre) :

  1. Joignabilité des 77 équipements sur leur port de service (Telnet 23,
     API FortiOS, ping pour les serveurs) — les switches filtrent souvent ICMP
  2. Collecte des configurations Cisco (Telnet, via pivot pour certains sites,
     lecture seule : « show … »)
  3. Conformité CIS / ANSSI (règles déterministes, sans LLM)
  4. Vulnérabilités CVE (Cisco PSIRT openVuln)
  5. Métriques SNMP + détection d'anomalies de trafic
  6. Politiques FortiGate (API FortiOS, un pare-feu par site)
  7. Météo des liens WAN (health-checks SD-WAN)
  8. Analyses à froid : cycle de vie, IPAM, baselines par type, corrélation
     d'incidents, topologie, audit global (écarts systémiques)
  9. Rapport d'activité mensuel HTML

Sortie : data/audit/<AAAA-MM-JJ_HHMM>/ — JSON complets, CSV prêts pour
pgfplotstable / csvsimple, 00_SYNTHESE.md, journal.log, meta.json.

Chaque phase est isolée : un échec est consigné dans meta.json et n'interrompt
pas les suivantes. Les phases réseau sont désactivables individuellement.

    python scripts/audit_complet.py                 # audit complet
    python scripts/audit_complet.py --sans-collecte # rejoue analyses + exports
    python scripts/audit_complet.py --site Yaounde  # un seul site
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
import socket
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

# Le script vit dans backend/scripts/ ; les imports supposent cwd = backend/
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.loader import get_all_devices, load_settings  # noqa: E402
from naica.database import db, init_db  # noqa: E402

# Windows : la console est en cp1252, les hostnames/descriptions contiennent des accents
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

AUDIT_ROOT = Path("data/audit")
GENERATOR = "NAICA v2.7 — scripts/audit_complet.py"
ORGANIZATION = "CFAO Mobility Cameroun — DSI"


# ----------------------------------------------------------------------------
# Journalisation
# ----------------------------------------------------------------------------

class Journal:
    """Écrit à la fois sur la console et dans journal.log (horodaté)."""

    def __init__(self, path: Path, append: bool = False):
        self.path = path
        self.fh = path.open("a" if append else "w", encoding="utf-8")

    def __call__(self, msg: str) -> None:
        line = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        self.fh.write(line + "\n")
        self.fh.flush()

    def close(self) -> None:
        self.fh.close()


# ----------------------------------------------------------------------------
# Exécution d'une phase avec mesure + isolation des erreurs
# ----------------------------------------------------------------------------

class Audit:
    def __init__(self, out_dir: Path, log: Journal, site: Optional[str] = None):
        self.out = out_dir
        self.log = log
        self.site = site
        self.meta: Dict[str, Any] = {
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "generator": GENERATOR,
            "organization": ORGANIZATION,
            "site_filter": site,
            "phases": {},
        }
        self.results: Dict[str, Any] = {}

    def phase(self, key: str, label: str, fn: Callable[[], Any], skip: bool = False) -> Any:
        if skip:
            prev = self.meta["phases"].get(key)
            if prev and prev.get("status") == "ok":
                self.log(f"── {label} : ignorée (option) — résultat du passage précédent conservé")
                self.meta["phases"][key] = {**prev, "reused": True}
            else:
                self.log(f"── {label} : ignorée (option)")
                self.meta["phases"][key] = {"status": "skipped"}
            return None
        self.log(f"── {label}")
        t0 = time.time()
        try:
            res = fn()
            dt = round(time.time() - t0, 1)
            self.meta["phases"][key] = {"status": "ok", "seconds": dt}
            self.log(f"   ✓ {label} — {dt}s")
            self.results[key] = res
            return res
        except Exception as e:  # noqa: BLE001 — on veut continuer quoi qu'il arrive
            dt = round(time.time() - t0, 1)
            self.meta["phases"][key] = {"status": "error", "seconds": dt, "error": f"{type(e).__name__}: {e}"}
            self.log(f"   ✗ {label} — {type(e).__name__}: {e}")
            return None

    # ---- écriture des fichiers ----

    def write_json(self, name: str, data: Any) -> None:
        (self.out / name).write_text(
            json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
        )

    def write_csv(self, name: str, rows: List[Dict[str, Any]], columns: List[str]) -> None:
        # utf-8-sig : Excel ouvre correctement les accents ; LaTeX csvsimple lit l'UTF-8
        with (self.out / name).open("w", encoding="utf-8-sig", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore", delimiter=";")
            w.writeheader()
            for r in rows:
                w.writerow({c: _cell(r.get(c)) for c in columns})


def _cell(v: Any) -> Any:
    """Aplati listes/dicts pour un CSV lisible ; None → vide."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "oui" if v else "non"
    if isinstance(v, (list, tuple)):
        return " | ".join(str(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, ensure_ascii=False)
    return v


# ----------------------------------------------------------------------------
# Phases
# ----------------------------------------------------------------------------

def _ping(ip: str) -> bool:
    try:
        r = subprocess.run(["ping", "-n", "1", "-w", "1500", ip], capture_output=True, text=True, timeout=6)
        return "TTL=" in r.stdout
    except Exception:
        return False


def _tcp(ip: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _service_port(d: Dict[str, Any]) -> Optional[int]:
    """Port réellement utilisé par NAICA pour parler à l'équipement (None → ping seul)."""
    role = (d.get("role") or "").lower()
    proto = (d.get("protocol") or "").lower()
    if role == "firewall":
        return int(load_settings().raw().get("fortigate", {}).get("port", 11443))
    if proto == "telnet":
        return 23
    if proto == "ssh":
        return 22
    return None


def phase_joignabilite(a: Audit) -> Dict[str, Any]:
    """Teste le port de service (Telnet 23 / SSH 22 / API FortiOS), pas seulement ICMP.

    Les switches Cisco filtrent souvent ICMP ; le ping seul sous-estime la disponibilité.
    Un équipement derrière un pivot n'est pas testable en direct : on teste son pivot.
    """
    devices = get_all_devices()
    if a.site:
        devices = [d for d in devices if (d.get("site") or "").lower() == a.site.lower()]

    def _one(d: Dict[str, Any]) -> Dict[str, Any]:
        port = _service_port(d)
        jump = d.get("jump_host") if d.get("requires_jump") else None
        row = {"hostname": d.get("hostname"), "ip": d.get("ip"), "site": d.get("site"),
               "role": d.get("role"), "protocol": d.get("protocol"), "port": port,
               "via_pivot": jump.get("hostname") if isinstance(jump, dict) else None}
        row["icmp"] = _ping(d["ip"])
        if jump and isinstance(jump, dict) and jump.get("ip"):
            # Testable seulement à travers le pivot : on vérifie que le pivot est atteignable
            jport = 23 if (jump.get("protocol") or "telnet") == "telnet" else 22
            row["service"] = _tcp(jump["ip"], jport)
            row["mesure"] = f"pivot {jump.get('hostname')}:{jport}"
        elif port:
            row["service"] = _tcp(d["ip"], port)
            row["mesure"] = f"tcp/{port}"
        else:
            row["service"] = row["icmp"]
            row["mesure"] = "icmp"
        row["joignable"] = row["service"]
        return row

    with ThreadPoolExecutor(max_workers=16) as ex:
        rows = list(ex.map(_one, devices))
    down = [r for r in rows if not r["joignable"]]
    icmp_only_down = [r for r in rows if r["joignable"] and not r["icmp"]]
    by_site: Dict[str, Dict[str, int]] = {}
    for r in rows:
        s = by_site.setdefault(r["site"], {"total": 0, "joignables": 0, "icmp": 0})
        s["total"] += 1
        s["joignables"] += int(r["joignable"])
        s["icmp"] += int(r["icmp"])
    a.log(f"   {len(rows) - len(down)}/{len(rows)} joignables sur leur port de service "
          f"({len(icmp_only_down)} filtrent ICMP) ; hors ligne : "
          + (", ".join(f"{r['hostname']} ({r['site']}, {r['mesure']})" for r in down) or "aucun"))
    return {"devices": rows, "by_site": by_site, "down": down, "icmp_filtered": icmp_only_down}


def phase_collecte(a: Audit) -> Dict[str, Any]:
    from naica.collect.config_collector import ConfigCollector
    coll = ConfigCollector(log_callback=lambda m: a.log(f"   · {m}"))
    results = coll.collect_all(site=a.site)
    ok = [r for r in results if r.get("success")]
    ko = [r for r in results if not r.get("success") and not r.get("skipped")]
    # Le collecteur ne journalise pas les configs inchangées (checksum identique) : on le fait ici,
    # sinon le journal laisse croire qu'elles n'ont pas été collectées.
    unchanged = [r["hostname"] for r in ok if r.get("config_id") is None]
    for h in sorted(unchanged):
        a.log(f"   · [COLLECT] ≡ {h} collectée, configuration inchangée")
    a.log(f"   configs : {len(ok)} réussies (dont {len(unchanged)} inchangées), {len(ko)} échecs, "
          f"{sum(1 for r in results if r.get('skipped'))} ignorées (non Cisco)")
    a.meta["collected_hostnames"] = sorted(r["hostname"] for r in ok)
    return {"success": len(ok), "failed": [{"hostname": r.get("hostname"), "error": r.get("error")} for r in ko]}


def phase_cis(a: Audit) -> Dict[str, Any]:
    from naica.analyze.cis_engine import run_full_analysis
    res = run_full_analysis(site=a.site, enrich_llm=False, log_callback=lambda m: a.log(f"   · {m}"))
    return {"analyzed": len(res or [])}


def phase_cve(a: Audit) -> Dict[str, Any]:
    from naica.analyze.cve_engine import run_cve_analysis
    n = run_cve_analysis(fleet=True, log_callback=lambda m: a.log(f"   · {m}"))
    return {"new_cves": n}


def phase_snmp(a: Audit) -> Dict[str, Any]:
    from naica.collect.snmp_poller import poll_all
    from naica.analyze.traffic_anomaly import run_anomaly_detection
    n = poll_all(site=a.site)
    anomalies = run_anomaly_detection()
    a.log(f"   {n} métriques, {anomalies} anomalie(s) de trafic")
    return {"metrics": n, "anomalies": anomalies}


def phase_fortigate(a: Audit) -> Dict[str, Any]:
    from naica.collect.fortigate_api import fetch_and_analyze
    from naica.analyze.fortigate import diff_findings
    fws = [d for d in get_all_devices() if (d.get("role") or "") == "firewall" and d.get("ip")]
    if a.site:
        fws = [d for d in fws if (d.get("site") or "").lower() == a.site.lower()]
    out: List[Dict[str, Any]] = []
    for d in fws:
        site = d.get("site") or d.get("hostname")
        try:
            report = fetch_and_analyze(d["ip"], read_only=True)
            prev = db.get_last_fortigate_scan(site)
            scan_id = db.insert_fortigate_scan(site, f"API {d['ip']}", report)
            delta = {"new": [], "resolved": []}
            if prev:
                try:
                    delta = diff_findings(json.loads(prev.get("findings") or "[]"), report.get("findings", []))
                except Exception:
                    pass
            counts = report.get("counts") or {}
            out.append({
                "site": site, "hostname": d.get("hostname"), "ip": d["ip"], "ok": True,
                "scan_id": scan_id, "policy_count": report.get("policy_count"),
                "counts": counts, "findings": report.get("findings", []),
                "delta_new": len(delta.get("new", [])), "delta_resolved": len(delta.get("resolved", [])),
            })
            a.log(f"   · {site:12s} {report.get('policy_count')} politiques, "
                  f"{len(report.get('findings', []))} constat(s) — {counts}")
        except Exception as e:  # noqa: BLE001
            out.append({"site": site, "hostname": d.get("hostname"), "ip": d["ip"], "ok": False, "error": str(e)})
            a.log(f"   · {site:12s} ÉCHEC : {e}")
    return {"scans": out, "ok": sum(1 for s in out if s["ok"]), "failed": sum(1 for s in out if not s["ok"])}


def phase_wan(a: Audit) -> Dict[str, Any]:
    from naica.analyze.wan_monitor import probe_sites, latest_weather
    probe_sites(count=4)
    return latest_weather()


def phase_fortigate_depuis_base(a: Audit) -> Dict[str, Any]:
    """Sans interroger les pare-feu : relit le dernier scan enregistré par site."""
    fws = [d for d in get_all_devices() if (d.get("role") or "") == "firewall" and d.get("ip")]
    if a.site:
        fws = [d for d in fws if (d.get("site") or "").lower() == a.site.lower()]
    out: List[Dict[str, Any]] = []
    for d in fws:
        site = d.get("site") or d.get("hostname")
        prev = db.get_last_fortigate_scan(site)
        if not prev:
            out.append({"site": site, "hostname": d.get("hostname"), "ip": d["ip"], "ok": False,
                        "error": "aucun scan en base"})
            continue
        try:
            findings = json.loads(prev.get("findings") or "[]")
            counts = json.loads(prev.get("counts") or "{}")
        except Exception:
            findings, counts = [], {}
        out.append({"site": site, "hostname": d.get("hostname"), "ip": d["ip"], "ok": True,
                    "scan_id": prev.get("id"), "scanned_at": prev.get("scanned_at"),
                    "policy_count": prev.get("policy_count"), "counts": counts, "findings": findings,
                    "delta_new": 0, "delta_resolved": 0, "source": "base (dernier scan)"})
    a.log(f"   {sum(1 for s in out if s['ok'])}/{len(out)} pare-feu relus depuis la base")
    return {"scans": out, "ok": sum(1 for s in out if s["ok"]), "failed": sum(1 for s in out if not s["ok"])}


def phase_wan_depuis_base(a: Audit) -> Dict[str, Any]:
    from naica.analyze.wan_monitor import latest_weather
    return latest_weather()


def phase_lifecycle(a: Audit) -> Dict[str, Any]:
    from naica.analyze.lifecycle import build_renewal_plan
    return build_renewal_plan()


def phase_ipam(a: Audit) -> Dict[str, Any]:
    from naica.analyze.ipam import build_ipam
    return build_ipam()


def phase_baselines(a: Audit) -> Dict[str, Any]:
    from naica.analyze.baselines import build_type_baselines
    return build_type_baselines()


def phase_incidents(a: Audit) -> Dict[str, Any]:
    from naica.analyze.incident_correlation import correlate_incidents
    return correlate_incidents()


def phase_topologie(a: Audit) -> Dict[str, Any]:
    from naica.topology import build_topology
    return build_topology()


def phase_audit_global(a: Audit) -> Dict[str, Any]:
    from naica.rag.audit import build_audit_context, deterministic_audit
    ctx = build_audit_context()
    return {"context": ctx, "markdown": deterministic_audit(ctx)}


def phase_rapport_activite(a: Audit) -> Dict[str, Any]:
    from naica.reports.weekly_activity import build_activity_report, save_activity_report
    path = save_activity_report(period="monthly", fmt="html", include_llm_summary=False)
    data = build_activity_report(period="monthly", include_llm_summary=False)
    dest = a.out / "rapport_activite_mensuel.html"
    shutil.copyfile(path, dest)
    return {"file": dest.name, "kpis": data["kpis"], "priorities": data["priorities"]}


# ----------------------------------------------------------------------------
# Exports
# ----------------------------------------------------------------------------

def export_all(a: Audit) -> Dict[str, Any]:
    """Écrit JSON + CSV pour chaque domaine et retourne les chiffres clés."""
    R = a.results
    devices = db.list_devices()
    if a.site:
        devices = [d for d in devices if (d.get("site") or "").lower() == a.site.lower()]
    scores = {d["id"]: db.get_latest_score(d["id"]) for d in devices}
    ids = {d["id"] for d in devices}

    # --- Inventaire ---
    life_items = {i["hostname"]: i for i in (R.get("lifecycle") or {}).get("items", [])}
    inv = []
    for d in devices:
        sc = scores.get(d["id"]) or {}
        li = life_items.get(d["hostname"], {})
        inv.append({
            **d,
            "score": sc.get("score"),
            "age_years": li.get("age_years"),
            "software_status": li.get("software_status"),
            "renewal_priority": li.get("priority") or li.get("renewal_priority") or li.get("categorie"),
        })
    a.write_json("inventaire.json", inv)
    a.write_csv("inventaire.csv", inv, [
        "hostname", "ip", "site", "role", "model", "ios_version", "serial", "is_reachable",
        "score", "age_years", "software_status", "renewal_priority", "last_seen",
    ])

    # --- Conformité CIS ---
    findings = [f for f in db.list_active_findings() if f.get("device_id") in ids]
    dev_by_id = {d["id"]: d for d in devices}
    for f in findings:
        d = dev_by_id.get(f["device_id"], {})
        f["hostname"] = d.get("hostname")
        f["site"] = d.get("site")
    site_scores = db.get_latest_scores_by_site()
    ctx = (R.get("audit_global") or {}).get("context") or {}
    a.write_json("conformite_cis.json", {
        "site_scores": site_scores,
        "systemic": ctx.get("systemic", []),
        "findings": findings,
    })
    a.write_csv("conformite_findings.csv", findings, [
        "hostname", "site", "rule_id", "rule_name", "severity", "description", "remediation_cmd", "detected_at",
    ])
    a.write_csv("conformite_ecarts_systemiques.csv", ctx.get("systemic", []), [
        "rule_id", "rule_name", "severity", "count", "pct", "remediation_cmd",
    ])
    a.write_csv("conformite_scores_sites.csv",
                [{"site": s, "score": sc} for s, sc in sorted(site_scores.items())], ["site", "score"])

    # --- CVE ---
    cves = [c for c in db.list_active_cves(min_cvss=0) if c.get("device_id") in ids]
    for c in cves:
        c["site"] = dev_by_id.get(c["device_id"], {}).get("site")
    a.write_json("vulnerabilites_cve.json", {
        "by_version": ctx.get("versions", []), "top_cve": ctx.get("top_cve", []), "findings": cves,
    })
    a.write_csv("vulnerabilites_cve.csv", cves, [
        "hostname", "site", "ios_version", "cve_id", "cvss_score", "cvss_vector", "description", "advisory_url",
    ])
    a.write_csv("vulnerabilites_par_version.csv", ctx.get("versions", []), ["version", "cve", "devices", "max_cvss"])

    # --- Cycle de vie ---
    life = R.get("lifecycle") or {}
    a.write_json("cycle_de_vie.json", life)
    if life.get("items"):
        cols = list(life["items"][0].keys())
        a.write_csv("cycle_de_vie.csv", life["items"], cols)

    # --- Baselines ---
    base = R.get("baselines") or {}
    a.write_json("baselines.json", base)
    if base.get("conformity"):
        a.write_csv("baselines_conformite.csv", base["conformity"],
                    ["hostname", "site", "role", "applicable", "failed", "conformity", "failed_rules"])

    # --- IPAM ---
    ipam = R.get("ipam") or {}
    a.write_json("ipam.json", ipam)
    if ipam.get("hosts"):
        a.write_csv("ipam_hosts.csv", ipam["hosts"],
                    ["ip", "mac", "vlan", "device", "port", "port_desc", "vendor_short", "type", "name"])
    if ipam.get("subnets_detail"):
        a.write_csv("ipam_subnets.csv", ipam["subnets_detail"],
                    ["cidr", "used", "capacity", "free", "occupancy", "vlans", "gateway"])

    # --- FortiGate ---
    fg = R.get("fortigate") or {}
    a.write_json("fortigate.json", fg)
    fg_rows = []
    for s in fg.get("scans", []):
        for f in s.get("findings", []):
            fg_rows.append({"site": s["site"], **(f if isinstance(f, dict) else {"finding": f})})
    if fg_rows:
        cols = ["site"] + [k for k in fg_rows[0].keys() if k != "site"]
        a.write_csv("fortigate_constats.csv", fg_rows, cols)

    # --- WAN, incidents, topologie ---
    a.write_json("wan_meteo.json", R.get("wan") or {})
    a.write_json("incidents.json", R.get("incidents") or {})
    a.write_json("topologie.json", R.get("topologie") or {})
    topo = R.get("topologie") or {}
    if topo.get("sites_overview"):
        a.write_csv("topologie_sites.csv", topo["sites_overview"], ["site", "total", "online", "offline", "avg_score"])

    # --- Alertes & dérives ---
    alerts = [x for x in db.list_active_alerts() if x.get("device_id") in ids]
    for x in alerts:
        d = dev_by_id.get(x["device_id"], {})
        x["hostname"], x["site"] = d.get("hostname"), d.get("site")
    a.write_json("alertes.json", alerts)
    a.write_csv("alertes.csv", alerts, ["created_at", "hostname", "site", "alert_type", "severity", "title", "is_acked"])
    diffs = [x for x in db.list_recent_diffs(hours=24 * 90) if x.get("device_id") in ids]
    a.write_json("derives_configuration.json", diffs)
    a.write_csv("derives_configuration.csv", diffs, ["detected_at", "hostname", "site", "severity", "affected_sections"])

    # --- Joignabilité ---
    reach = R.get("joignabilite") or {}
    a.write_json("joignabilite.json", reach)
    if reach.get("devices"):
        a.write_csv("joignabilite.csv", reach["devices"],
                    ["hostname", "ip", "site", "role", "protocol", "mesure", "via_pivot", "joignable", "icmp"])

    # --- Audit global (markdown) ---
    if R.get("audit_global"):
        (a.out / "audit_global.md").write_text(R["audit_global"]["markdown"], encoding="utf-8")

    # --- Configs collectées pendant cet audit (≠ is_reachable, que SNMP met aussi à jour ;
    #     ≠ table configs, qui n'enregistre une ligne que si la configuration a changé) ---
    hosts = set(a.meta.get("collected_hostnames") or [])
    if (a.out / "journal.log").exists():
        # Reprise : le journal du passage précédent fait foi
        text = (a.out / "journal.log").read_text(encoding="utf-8", errors="replace")
        started = set(re.findall(r"\[COLLECT\] Starting (\S+) \(", text))
        failed = set(re.findall(r"\[COLLECT\] [✗] (\S+) failed", text))
        # Réussite = ligne ✓, ligne ≡ (inchangée), ou démarrée sans échec (anciens journaux)
        hosts |= set(re.findall(r"\[COLLECT\] [✓≡] (\S+) collect", text)) | (started - failed)
    a.meta["collected_hostnames"] = sorted(hosts)
    collected_today = {d["id"] for d in devices if d["hostname"] in hosts}
    a.meta["collected_config_ids"] = sorted(collected_today)

    # --- Chiffres clés ---
    stats = db.get_global_stats()
    sev = Counter(f.get("severity") for f in findings)
    return {
        "equipements": len(devices),
        "joignables": sum(1 for d in devices if d.get("is_reachable")),
        "hors_ligne": [d["hostname"] for d in devices if not d.get("is_reachable")],
        "switches": sum(1 for d in devices if (d.get("protocol") or "") in ("telnet", "ssh")),
        "configs_collectees": sum(1 for d in devices if d["id"] in collected_today),
        "configs_non_collectees": [d["hostname"] for d in devices
                                   if (d.get("protocol") or "") in ("telnet", "ssh") and d["id"] not in collected_today],
        "score_moyen": stats.get("avg_score"),
        "site_scores": site_scores,
        "findings_actifs": len(findings),
        "findings_par_severite": dict(sev),
        "ecarts_systemiques": len(ctx.get("systemic", [])),
        "cve_actives": len(cves),
        "cve_critiques": sum(1 for c in cves if (c.get("cvss_score") or 0) >= 9),
        "cve_hautes": sum(1 for c in cves if 7 <= (c.get("cvss_score") or 0) < 9),
        "versions_ios": len(ctx.get("versions", [])),
        "lifecycle": life.get("summary", {}),
        "baselines_conformite_moyenne": base.get("avg_conformity"),
        "ipam": {"hosts": ipam.get("count"), "subnets": len(ipam.get("subnets", {})),
                 "anomalies": (ipam.get("anomalies") or {}).get("total")},
        "fortigate": {"ok": fg.get("ok"), "failed": fg.get("failed"),
                      "constats": sum(len(s.get("findings", [])) for s in fg.get("scans", []))},
        "incidents": (R.get("incidents") or {}).get("summary", {}),
        "alertes_actives": len(alerts),
        "derives_90j": len(diffs),
    }


# ----------------------------------------------------------------------------
# Synthèse Markdown (matière première du rapport)
# ----------------------------------------------------------------------------

def _md_cell(v: Any) -> str:
    """Cellule Markdown : listes jointes par des virgules, '|' échappé (sinon la colonne casse)."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "oui" if v else "non"
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v)
    if isinstance(v, dict):
        return ", ".join(f"{k}={val}" for k, val in v.items())
    return str(v).replace("|", "\\|").replace("\n", " ")


def _md_table(rows: List[Dict[str, Any]], cols: List[str], headers: Optional[List[str]] = None) -> str:
    headers = headers or cols
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    for r in rows:
        out.append("| " + " | ".join(_md_cell(r.get(c)) for c in cols) + " |")
    return "\n".join(out)


def write_synthese(a: Audit, k: Dict[str, Any]) -> None:
    R = a.results
    ctx = (R.get("audit_global") or {}).get("context") or {}
    life = R.get("lifecycle") or {}
    inc = R.get("incidents") or {}
    fg = R.get("fortigate") or {}
    ipam = R.get("ipam") or {}
    base = R.get("baselines") or {}
    reach = R.get("joignabilite") or {}

    L: List[str] = []
    L.append(f"# Audit complet du réseau — {ORGANIZATION}")
    L.append(f"\nGénéré le {a.meta['generated_at']} par {GENERATOR}."
             + (f" Périmètre : site {a.site}." if a.site else " Périmètre : tous les sites."))
    L.append("\nCe document est la **matière première** du rapport d'audit : chaque chiffre provient "
             "des fichiers JSON/CSV du même dossier, cités entre parenthèses. Aucune donnée n'est estimée.\n")

    # 1. Chiffres clés
    L.append("## 1. Chiffres clés\n")
    L.append(_md_table([
        {"i": "Équipements inventoriés", "v": k["equipements"], "s": "inventaire.csv"},
        {"i": "Joignables lors de l'audit (Telnet ou SNMP)", "v": f"{k['joignables']} / {k['equipements']}", "s": "inventaire.csv"},
        {"i": "Configurations collectées pendant cet audit", "v": f"{k.get('configs_collectees')} / {k.get('switches')} switches", "s": "journal.log"},
        {"i": "Score de conformité moyen", "v": f"{k['score_moyen']} / 100", "s": "conformite_scores_sites.csv"},
        {"i": "Non-conformités actives", "v": k["findings_actifs"], "s": "conformite_findings.csv"},
        {"i": "Écarts systémiques (règles récurrentes)", "v": k["ecarts_systemiques"], "s": "conformite_ecarts_systemiques.csv"},
        {"i": "CVE actives", "v": k["cve_actives"], "s": "vulnerabilites_cve.csv"},
        {"i": "CVE critiques (CVSS ≥ 9)", "v": k["cve_critiques"], "s": "vulnerabilites_cve.csv"},
        {"i": "CVE hautes (7 ≤ CVSS < 9)", "v": k["cve_hautes"], "s": "vulnerabilites_cve.csv"},
        {"i": "Versions IOS distinctes vulnérables", "v": k["versions_ios"], "s": "vulnerabilites_par_version.csv"},
        {"i": "Équipements à renouveler en priorité", "v": k["lifecycle"].get("prioritaire"), "s": "cycle_de_vie.csv"},
        {"i": "Équipements en fin de vie logicielle (EoL)", "v": k["lifecycle"].get("eol"), "s": "cycle_de_vie.csv"},
        {"i": "Conformité moyenne aux baselines par type", "v": f"{k['baselines_conformite_moyenne']} %", "s": "baselines_conformite.csv"},
        {"i": "Hôtes IPAM / sous-réseaux / anomalies", "v": f"{k['ipam']['hosts']} / {k['ipam']['subnets']} / {k['ipam']['anomalies']}", "s": "ipam_*.csv"},
        {"i": "FortiGate audités / constats", "v": f"{k['fortigate']['ok']} / {k['fortigate']['constats']}", "s": "fortigate_constats.csv"},
        {"i": "Alertes actives", "v": k["alertes_actives"], "s": "alertes.csv"},
        {"i": "Dérives de configuration (90 j)", "v": k["derives_90j"], "s": "derives_configuration.csv"},
    ], ["i", "v", "s"], ["Indicateur", "Valeur", "Source"]))

    # 2. Disponibilité — quatre mesures qu'il ne faut pas confondre
    L.append("\n## 2. Disponibilité et joignabilité\n")
    L.append("Quatre mesures, de la plus exigeante à la moins fiable :\n")
    L.append("- **Configuration collectée (cet audit)** : le switch a livré sa configuration en Telnet "
             "(via pivot pour certains sites) pendant cet audit. Seuls ceux-là ont une conformité CIS **à jour** ; "
             "pour les autres, la conformité repose sur la dernière configuration en base.")
    L.append("- **Joignable (Telnet ou SNMP)** : l'équipement a répondu à au moins un protocole pendant l'audit. "
             "C'est la disponibilité **de référence** : un switch joignable en SNMP mais pas en Telnet est en vie.")
    L.append("- **Port de service ouvert** : TCP/23, API FortiOS ou pivot atteignable, testé depuis le poste d'audit. "
             "Reflète ce que ce poste peut atteindre, pas forcément ce que le serveur NAICA atteint.")
    L.append("- **Ping** : indicatif seulement ; la plupart des switches Cisco filtrent ICMP.\n")
    collected_ids = set(a.meta.get("collected_config_ids") or [])
    per_site: Dict[str, Dict[str, int]] = {}
    for d in db.list_devices():
        if a.site and (d.get("site") or "").lower() != a.site.lower():
            continue
        s2 = per_site.setdefault(d.get("site"), {"total": 0, "sw": 0, "cfg": 0, "up": 0})
        s2["total"] += 1
        s2["up"] += int(bool(d.get("is_reachable")))
        if (d.get("protocol") or "") in ("telnet", "ssh"):
            s2["sw"] += 1
            s2["cfg"] += int(d["id"] in collected_ids)
    if reach.get("by_site"):
        rows = []
        for s2, v in sorted(reach["by_site"].items()):
            ps = per_site.get(s2, {})
            rows.append({"site": s2, "total": v["total"], "cfg": f"{ps.get('cfg', 0)} / {ps.get('sw', 0)}",
                         "up": ps.get("up", "—"), "svc": v["joignables"], "icmp": v["icmp"]})
        L.append(_md_table(rows, ["site", "total", "cfg", "up", "svc", "icmp"],
                           ["Site", "Équipements", "Config collectée / switches", "Joignables", "Port ouvert", "Ping"]))
    down = [d for d in db.list_devices() if not d.get("is_reachable")
            and (not a.site or (d.get("site") or "").lower() == a.site.lower())]
    if down:
        L.append("\nÉquipements **hors ligne** (aucun protocole n'a répondu) :\n")
        for d in down:
            L.append(f"- **{d['hostname']}** ({d.get('role')}, {d.get('ip')}) — {d.get('site')}"
                     f" — dernier contact : {d.get('last_seen') or 'jamais'}")
    not_collected = [d for d in db.list_devices() if (d.get("protocol") or "") in ("telnet", "ssh")
                     and d["id"] not in collected_ids and d.get("is_reachable")
                     and (not a.site or (d.get("site") or "").lower() == a.site.lower())]
    if not_collected:
        mesure = {r["hostname"]: r for r in reach.get("devices", [])}
        L.append("\nSwitches **en vie mais non collectés** pendant cet audit "
                 "(conformité CIS calculée sur une configuration antérieure) :\n")
        for d in not_collected:
            m = mesure.get(d["hostname"], {})
            if m.get("via_pivot") and m.get("service") is False:
                why = f"pivot {m.get('via_pivot')} filtré depuis le poste d'audit"
            elif m.get("service") is False:
                why = "port Telnet fermé (SSH ouvert ?)"
            else:
                why = "authentification refusée ou délai dépassé"
            L.append(f"- **{d['hostname']}** ({d.get('role')}, {d.get('ip')}) — {d.get('site')} — {why}")
    if reach.get("icmp_filtered"):
        L.append(f"\n{len(reach['icmp_filtered'])} équipement(s) joignables sur leur port de service mais "
                 "muets au ping : filtrage ICMP, à ne pas compter comme hors ligne.")
    if inc.get("incidents"):
        L.append("\nIncidents corrélés (incidents.json) :\n")
        for i in inc["incidents"]:
            L.append(f"- {i.get('site')} — {i.get('kind')} [{i.get('severity')}] : {i.get('action')}")

    # 3. Conformité
    L.append("\n## 3. Conformité CIS / ANSSI\n")
    L.append("Score par site (0–100) :\n")
    L.append(_md_table([{"site": s, "score": sc} for s, sc in sorted(k["site_scores"].items(), key=lambda x: x[1])],
                       ["site", "score"], ["Site", "Score"]))
    L.append(f"\nRépartition des {k['findings_actifs']} non-conformités actives par sévérité : "
             + ", ".join(f"{s} = {n}" for s, n in sorted(k["findings_par_severite"].items())))
    L.append("\nÉcarts systémiques — règles en défaut sur la plus grande part du parc (top 15) :\n")
    L.append(_md_table(ctx.get("systemic", [])[:15], ["rule_id", "rule_name", "severity", "count", "pct"],
                       ["Règle", "Intitulé", "Sévérité", "Équip.", "% parc"]))
    L.append("\nLe template de durcissement correspondant est dans `audit_global.md` (section 2).")

    # 4. Vulnérabilités
    L.append("\n## 4. Vulnérabilités (Cisco PSIRT)\n")
    L.append("Versions IOS les plus exposées :\n")
    L.append(_md_table(ctx.get("versions", [])[:12], ["version", "cve", "devices", "max_cvss"],
                       ["Version IOS", "CVE", "Équip.", "CVSS max"]))
    L.append("\nCVE les plus critiques (par CVSS puis par nombre d'équipements) :\n")
    L.append(_md_table(ctx.get("top_cve", [])[:10], ["cve_id", "cvss", "devices"], ["CVE", "CVSS", "Équip."]))

    # 5. Cycle de vie
    L.append("\n## 5. Cycle de vie et plan de renouvellement\n")
    s = life.get("summary", {})
    L.append(f"Sur {s.get('total')} équipements : **{s.get('prioritaire')} à renouveler en priorité**, "
             f"{s.get('a_planifier')} à planifier, {s.get('a_surveiller')} à surveiller, "
             f"{s.get('maintien')} à maintenir. {s.get('eol')} en fin de vie logicielle.\n")
    prio = [i for i in life.get("items", []) if str(i.get("priority") or i.get("categorie") or "").lower().startswith("prio")]
    if not prio:
        prio = sorted(life.get("items", []), key=lambda i: -(i.get("renewal_index") or i.get("index") or 0))[:15]
    L.append("Équipements les plus urgents :\n")
    cols = [c for c in ("hostname", "site", "role", "model", "ios_version", "age_years", "software_status") if prio and c in prio[0]]
    L.append(_md_table(prio[:15], cols))
    L.append("\nRépartition par site : voir `cycle_de_vie.json` → `by_site`.")

    # 6. Baselines
    L.append("\n## 6. Écart aux configurations standard par type\n")
    L.append(f"Conformité moyenne aux baselines : **{k['baselines_conformite_moyenne']} %**.\n")
    if base.get("types"):
        L.append(_md_table(base["types"], ["role", "label", "device_count"], ["Type", "Libellé", "Équip."]))
    worst = sorted(base.get("conformity", []), key=lambda c: c.get("conformity") or 0)[:10]
    if worst:
        L.append("\nÉquipements les plus éloignés de leur standard :\n")
        L.append(_md_table(worst, ["hostname", "site", "role", "conformity", "failed_rules"],
                           ["Équipement", "Site", "Type", "Conformité %", "Règles en défaut"]))

    # 7. FortiGate
    L.append("\n## 7. Pare-feu FortiGate\n")
    if fg.get("scans"):
        rows = []
        tot = Counter()
        for sc in fg["scans"]:
            c = sc.get("counts") or {}
            if sc["ok"]:
                tot.update({k: v for k, v in c.items() if isinstance(v, int)})
            rows.append({
                "site": sc["site"], "pol": sc.get("policy_count", "—") if sc["ok"] else "ÉCHEC",
                "accept": c.get("accept", "—"), "deny": c.get("deny", "—"),
                "a2a": c.get("all_to_all", "—"), "tmp": c.get("temporary", "—"),
                "any": c.get("service_any", "—"), "dis": c.get("disabled", "—"),
                "n": len(sc.get("findings", [])) if sc["ok"] else sc.get("error"),
            })
        rows.append({"site": "**Total**", "pol": tot.get("total", 0), "accept": tot.get("accept", 0),
                     "deny": tot.get("deny", 0), "a2a": tot.get("all_to_all", 0), "tmp": tot.get("temporary", 0),
                     "any": tot.get("service_any", 0), "dis": tot.get("disabled", 0),
                     "n": sum(len(sc.get("findings", [])) for sc in fg["scans"] if sc["ok"])})
        L.append(_md_table(rows, ["site", "pol", "accept", "deny", "a2a", "tmp", "any", "dis", "n"],
                           ["Site", "Politiques", "Accept", "Deny", "Any→Any", "Temporaires",
                            "Service any", "Désactivées", "Constats"]))
        L.append("\nLecture : *Any→Any* = source, destination et service tous à « all » ; *Temporaires* = règles "
                 "nommées ou commentées comme provisoires et jamais retirées ; *Service any* = tout port autorisé. "
                 "Détail par règle dans `fortigate_constats.csv`.")
    else:
        L.append("Phase non exécutée ou en échec — voir meta.json.")

    # 8. WAN
    L.append("\n## 8. Liens WAN\n")
    wan = R.get("wan") or {}
    if wan.get("summary"):
        L.append("État au moment de l'audit : " + _md_cell(wan["summary"]) + "\n")
    flat = []
    for site in (wan.get("sites") or []):
        for lk in site.get("links") or []:
            flat.append({"site": site.get("site"), "op": lk.get("operator"), "src": lk.get("probe_source"),
                         "lat": lk.get("latency_ms"), "jit": lk.get("jitter_ms"), "loss": lk.get("loss_pct"),
                         "st": lk.get("status"), "fo": lk.get("failover")})
    if flat:
        L.append(_md_table(flat, ["site", "op", "src", "lat", "jit", "loss", "st", "fo"],
                           ["Site", "Opérateur", "Source", "Latence ms", "Gigue ms", "Perte %", "État", "Failover"]))
        st = Counter(x["st"] for x in flat)
        L.append(f"\n{len(flat)} liens mesurés : " + ", ".join(f"{k2} = {v}" for k2, v in sorted(st.items()))
                 + ". Mesures issues des health-checks SD-WAN des FortiGate (source de vérité underlay).")
    if wan.get("sdwan_warning"):
        L.append(f"\n> {_md_cell(wan['sdwan_warning'])}")
    L.append("\nSéries et détails : `wan_meteo.json`.")

    # 9. IPAM
    L.append("\n## 9. Adressage et endpoints (IPAM)\n")
    if ipam.get("subnets_detail"):
        L.append(_md_table(ipam["subnets_detail"], ["cidr", "used", "capacity", "occupancy", "gateway"],
                           ["Sous-réseau", "Utilisées", "Capacité", "Occupation %", "Passerelle"]))
    if ipam.get("types"):
        L.append("\nTypes d'endpoints détectés : " + ", ".join(f"{t} = {n}" for t, n in sorted(ipam["types"].items(), key=lambda x: -x[1])))
    an = ipam.get("anomalies") or {}
    if an:
        L.append(f"\nAnomalies : {len(an.get('duplicate_ips', []))} IP dupliquées, "
                 f"{len(an.get('mac_multi_port', []))} MAC vues sur plusieurs ports, "
                 f"{len(an.get('subnets_no_gateway', []))} sous-réseaux sans passerelle, "
                 f"{len(an.get('subnets_multi_vlan', []))} sous-réseaux sur plusieurs VLAN.")

    # 10. Exécution
    L.append("\n## 10. Conditions d'exécution de l'audit\n")
    L.append(_md_table([{"p": p, "s": v.get("status"), "t": v.get("seconds", ""), "e": v.get("error", "")}
                        for p, v in a.meta["phases"].items()],
                       ["p", "s", "t", "e"], ["Phase", "Statut", "Durée (s)", "Erreur"]))
    L.append("\nUne phase en erreur signifie que les données correspondantes proviennent de la "
             "dernière exécution réussie en base, pas de cet audit.")

    (a.out / "00_SYNTHESE.md").write_text("\n".join(L) + "\n", encoding="utf-8")


def write_lisezmoi(a: Audit) -> None:
    """Mode d'emploi du dossier pour la personne qui rédige le rapport."""
    txt = f"""# Dossier d'audit NAICA — {a.meta['generated_at']}

Ce dossier contient **toutes les données brutes** de l'audit du réseau {ORGANIZATION}.
Il est autonome : rien n'exige l'accès à NAICA ou au réseau pour rédiger le rapport.

## Par où commencer

1. `00_SYNTHESE.md` — lecture obligatoire. Chiffres clés, constats par domaine, et pour chaque
   chiffre le fichier source. Les sections suivent l'ordre conseillé pour le rapport.
2. `audit_global.md` — écarts systémiques + **template de durcissement IOS** (section 2) prêt
   à citer en annexe.
3. `meta.json` — conditions d'exécution : quelles phases ont tourné, durées, erreurs. À citer
   dans la section « Méthodologie ».
4. `journal.log` — trace complète, horodatée, pour répondre à « comment ce chiffre a-t-il été
   obtenu ? ».

## Les fichiers de données

Chaque domaine existe en deux formats : `.json` (complet, imbriqué) et `.csv` (plat, `;` comme
séparateur, UTF-8 avec BOM — s'ouvre dans Excel et se lit avec `csvsimple` / `pgfplotstable`).

| Domaine | CSV (pour tableaux LaTeX) | JSON (complet) |
|---|---|---|
| Inventaire + score + âge | `inventaire.csv` | `inventaire.json` |
| Disponibilité mesurée | `joignabilite.csv` | `joignabilite.json` |
| Conformité CIS / ANSSI | `conformite_findings.csv`, `conformite_ecarts_systemiques.csv`, `conformite_scores_sites.csv` | `conformite_cis.json` |
| Vulnérabilités (PSIRT) | `vulnerabilites_cve.csv`, `vulnerabilites_par_version.csv` | `vulnerabilites_cve.json` |
| Cycle de vie / renouvellement | `cycle_de_vie.csv` | `cycle_de_vie.json` |
| Écart aux baselines par type | `baselines_conformite.csv` | `baselines.json` (contient les templates par type) |
| Pare-feu FortiGate | `fortigate_constats.csv` | `fortigate.json` |
| Liens WAN | — | `wan_meteo.json` |
| IPAM / endpoints | `ipam_hosts.csv`, `ipam_subnets.csv` | `ipam.json` |
| Topologie | `topologie_sites.csv` | `topologie.json` (nœuds + liens CDP/LLDP) |
| Incidents corrélés | — | `incidents.json` |
| Alertes actives | `alertes.csv` | `alertes.json` |
| Dérives de configuration (90 j) | `derives_configuration.csv` | `derives_configuration.json` |
| Rapport d'activité mensuel | — | `rapport_activite_mensuel.html` |

## Précautions de lecture

- **Disponibilité** : lire la section 2 de la synthèse avant d'écrire quoi que ce soit sur les
  équipements « hors ligne ». Quatre mesures coexistent et ne disent pas la même chose.
- **Conformité CIS** : à jour pour les switches dont la configuration a été collectée pendant
  cet audit (`meta.json` → `collected_hostnames`) ; calculée sur la dernière configuration
  connue pour les autres. La synthèse liste lesquels.
- **CVE** : « active » = publiée par Cisco PSIRT pour la version IOS exacte de l'équipement et
  non marquée résolue. Le nombre de CVE ne dit rien de l'exploitabilité réelle ; le CVSS oui.
- **FortiGate** : les compteurs (*any→any*, *temporaires*, *service any*) sont des indicateurs
  de rigueur de la politique, pas des failles prouvées. Chaque règle concernée est nommée dans
  `fortigate_constats.csv`.
- Aucun chiffre de ce dossier n'est estimé ou extrapolé : tout vient de la base NAICA ou des
  équipements interrogés pendant l'audit.

Généré par {GENERATOR}.
"""
    (a.out / "LISEZMOI.md").write_text(txt, encoding="utf-8")


# ----------------------------------------------------------------------------
# Programme principal
# ----------------------------------------------------------------------------

def main() -> int:
    p = argparse.ArgumentParser(description="Audit complet du réseau via NAICA")
    p.add_argument("--site", help="Limiter à un site (ex. Yaounde)")
    p.add_argument("--sortie", help="Dossier de sortie (défaut : data/audit/<horodatage>)")
    p.add_argument("--sans-collecte", action="store_true", help="Ne pas collecter les configs (Telnet)")
    p.add_argument("--sans-cve", action="store_true", help="Ne pas interroger Cisco PSIRT")
    p.add_argument("--sans-snmp", action="store_true", help="Ne pas interroger SNMP")
    p.add_argument("--sans-forti", action="store_true", help="Ne pas interroger les FortiGate")
    p.add_argument("--sans-wan", action="store_true", help="Ne pas sonder les liens WAN")
    args = p.parse_args()

    init_db()
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M")
    out = Path(args.sortie) if args.sortie else AUDIT_ROOT / stamp
    out.mkdir(parents=True, exist_ok=True)
    previous: Dict[str, Any] = {}
    if (out / "meta.json").exists():
        try:
            previous = json.loads((out / "meta.json").read_text(encoding="utf-8"))
        except Exception:
            previous = {}
    log = Journal(out / "journal.log", append=bool(previous))
    a = Audit(out, log, site=args.site)
    if previous.get("phases"):
        # Une phase ignorée aujourd'hui garde le statut (et la durée) du passage précédent
        a.meta["previous_run"] = previous.get("generated_at")
        a.meta["phases"] = dict(previous["phases"])
        a.meta["collected_hostnames"] = previous.get("collected_hostnames") or []

    log(f"=== AUDIT COMPLET NAICA — {a.meta['generated_at']} → {out} ===")
    t0 = time.time()

    # Phases réseau (dans l'ordre de dépendance)
    a.phase("joignabilite", "1/13 Joignabilité (port de service)", lambda: phase_joignabilite(a))
    a.phase("collecte", "2/13 Collecte des configurations (Telnet / pivot)", lambda: phase_collecte(a), skip=args.sans_collecte)
    a.phase("cis", "3/13 Conformité CIS / ANSSI", lambda: phase_cis(a))
    a.phase("cve", "4/13 Vulnérabilités CVE (Cisco PSIRT)", lambda: phase_cve(a), skip=args.sans_cve)
    a.phase("snmp", "5/13 Métriques SNMP + anomalies", lambda: phase_snmp(a), skip=args.sans_snmp)
    if args.sans_forti:
        a.phase("fortigate", "6/13 Politiques FortiGate (relecture base)", lambda: phase_fortigate_depuis_base(a))
    else:
        a.phase("fortigate", "6/13 Politiques FortiGate", lambda: phase_fortigate(a))
    if args.sans_wan:
        a.phase("wan", "7/13 Météo des liens WAN (relecture base)", lambda: phase_wan_depuis_base(a))
    else:
        a.phase("wan", "7/13 Météo des liens WAN", lambda: phase_wan(a))

    # Analyses à froid (base de données uniquement)
    a.phase("lifecycle", "8/13 Cycle de vie", lambda: phase_lifecycle(a))
    a.phase("ipam", "9/13 IPAM", lambda: phase_ipam(a))
    a.phase("baselines", "10/13 Baselines par type", lambda: phase_baselines(a))
    a.phase("incidents", "11/13 Corrélation d'incidents", lambda: phase_incidents(a))
    a.phase("topologie", "12/13 Topologie", lambda: phase_topologie(a))
    a.phase("audit_global", "13/13 Audit global (écarts systémiques)", lambda: phase_audit_global(a))
    a.phase("rapport_activite", "Rapport d'activité mensuel", lambda: phase_rapport_activite(a))

    # Exports
    k = a.phase("export", "Exports JSON / CSV", lambda: export_all(a)) or {}
    a.meta["key_figures"] = k
    a.phase("synthese", "Synthèse Markdown", lambda: write_synthese(a, k))
    a.phase("lisezmoi", "Guide du dossier", lambda: write_lisezmoi(a))

    a.meta["total_seconds"] = round(time.time() - t0, 1)
    a.write_json("meta.json", a.meta)

    errors = [p for p, v in a.meta["phases"].items() if v.get("status") == "error"]
    log(f"=== Terminé en {a.meta['total_seconds']}s — {len(errors)} phase(s) en erreur"
        + (f" : {', '.join(errors)}" if errors else "") + " ===")
    log(f"Dossier : {out.resolve()}")
    log.close()
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
