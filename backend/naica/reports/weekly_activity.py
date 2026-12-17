"""
Rapports d'activité NAICA (journalier / hebdomadaire / mensuel).
Synthèse opérationnelle pour la DSI — pas un rapport d'audit formel.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config.loader import load_settings
from naica.database import db
from naica.ai_meta import ai_metadata
from naica.status import classify_reachability

REAL_SITES: List[str] = []

REPORTS_DIR = Path("data/reports")

# period_key → (days, titre, libellé court, préfixe fichier)
PERIODS: Dict[str, Tuple[int, str, str, str]] = {
    "daily":   (1,  "Rapport journalier NAICA",   "Journalier",   "journalier"),
    "weekly":  (7,  "Rapport hebdomadaire NAICA", "Hebdomadaire", "hebdo"),
    "monthly": (30, "Rapport mensuel NAICA",      "Mensuel",      "mensuel"),
}

# Formulation employée dans les textes du rapport (« … détectée(s) cette semaine »)
PERIOD_PHRASES: Dict[str, str] = {
    "daily": "sur les dernières 24 h",
    "weekly": "cette semaine",
    "monthly": "ce mois",
}

PERIOD_ALIASES: Dict[str, str] = {
    "day": "daily", "jour": "daily", "journalier": "daily", "quotidien": "daily",
    "week": "weekly", "semaine": "weekly", "hebdo": "weekly", "hebdomadaire": "weekly",
    "month": "monthly", "mois": "monthly", "mensuel": "monthly",
}


def normalize_period(period: str = "weekly") -> str:
    """Normalise un libellé de période (fr/en, court/long) en clé daily|weekly|monthly."""
    key = (period or "weekly").strip().lower()
    key = PERIOD_ALIASES.get(key, key)
    return key if key in PERIODS else "weekly"


def period_settings(period_key: str) -> Dict[str, Any]:
    """Config `reports.<period>` avec repli sur `reports.weekly` puis sur les défauts."""
    key = normalize_period(period_key)
    reports_cfg = load_settings().raw().get("reports", {}) or {}
    base = reports_cfg.get("weekly", {}) or {}
    own = reports_cfg.get(key, {}) or {}
    cfg = {**base, **own}
    return {
        # period_days ne s'hérite pas de weekly : 7 j n'a pas de sens pour daily/monthly
        "period_days": own.get("period_days", PERIODS[key][0]),
        "include_llm_summary": cfg.get("include_llm_summary", True),
        "output_dir": cfg.get("output_dir", str(REPORTS_DIR)),
        "enabled": cfg.get("enabled", True),
    }


def reports_dir(period_key: str = "weekly") -> Path:
    """Répertoire de sortie des rapports (configurable via reports.<period>.output_dir)."""
    try:
        return Path(period_settings(period_key)["output_dir"])
    except Exception:
        return REPORTS_DIR


def resolve_period(period: str = "weekly", days: Optional[int] = None) -> Tuple[str, int, str, str, str]:
    """Retourne (period_key, days, title, label, file_slug).

    Le nombre de jours vient de l'argument `days`, sinon de `reports.<period>.period_days`,
    sinon du défaut de la période (1 / 7 / 30).
    """
    key = normalize_period(period)
    d, title, label, slug = PERIODS[key]
    if days is not None and days > 0:
        d = int(days)
    else:
        try:
            cfg_days = int(period_settings(key)["period_days"])
            if cfg_days > 0:
                d = cfg_days
        except Exception:
            pass
    return key, d, title, label, slug


def _period_bounds(days: int = 7, period_key: str = "weekly") -> Dict[str, Any]:
    end = datetime.now()
    start = end - timedelta(days=days)
    iso = end.isocalendar()
    return {
        "start": start.strftime("%Y-%m-%d"),
        "end": end.strftime("%Y-%m-%d"),
        "start_dt": start.strftime("%Y-%m-%d %H:%M"),
        "end_dt": end.strftime("%Y-%m-%d %H:%M"),
        "days": days,
        "period_key": period_key,
        "week_number": iso[1],
        "month_number": end.month,
        "year": end.year,
        "label": PERIODS.get(period_key, PERIODS["weekly"])[2],
        "phrase": PERIOD_PHRASES.get(period_key, "sur la période"),
    }


def _parse_ui_activity_log(days: int = 7) -> Dict[str, Any]:
    """Lit logs/ui_actions.log pour l'activité opérateurs."""
    log_path = Path(load_settings().raw().get("naica", {}).get("log_dir", "logs")) / "ui_actions.log"
    if not log_path.exists():
        return {"events": [], "summary": {}, "total": 0}

    cutoff = datetime.now() - timedelta(days=days)
    events: List[Dict[str, str]] = []
    counter: Counter = Counter()

    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if " | " not in line:
            continue
        ts_str, action = line.split(" | ", 1)
        try:
            ts = datetime.fromisoformat(ts_str.strip())
        except ValueError:
            continue
        if ts < cutoff:
            continue
        events.append({"at": ts.strftime("%Y-%m-%d %H:%M"), "action": action.strip()})
        key = action.split()[0] if action else "OTHER"
        if action.startswith("COLLECT"):
            key = "COLLECT"
        elif action.startswith("ASSISTANT"):
            key = "ASSISTANT"
        elif action.startswith("EXEC"):
            key = "EXEC"
        elif action.startswith("LOGIN"):
            key = "LOGIN"
        elif action.startswith("ACK"):
            key = "ACK"
        elif action.startswith("SETTINGS"):
            key = "SETTINGS"
        counter[key] += 1

    events.sort(key=lambda e: e["at"], reverse=True)
    return {
        "events": events[:40],
        "summary": dict(counter),
        "total": len(events),
    }


def _host_list(rows: List[Dict], limit: int = 5) -> str:
    hosts = [d.get("hostname") or "?" for d in rows[:limit]]
    extra = f" (+{len(rows) - limit})" if len(rows) > limit else ""
    return ", ".join(hosts) + extra


def _split_availability(devices: List[Dict[str, Any]]) -> Tuple[List[Dict], List[Dict], int]:
    """Ping KO = hors ligne. Ping OK et console KO = en ligne, console fermée.

    Tri-état : un équipement jamais mesuré n'est compté dans aucune des trois séries.
    Les scores sont lus en une requête.
    """
    scores = db.latest_scores_by_device()
    offline: List[Dict[str, Any]] = []
    console: List[Dict[str, Any]] = []
    joignables = 0
    for d in devices:
        is_online, is_reachable, status = classify_reachability(d)
        sc = scores.get(d["id"])
        row = {**d, "score": sc["score"] if sc else None, "status": status}
        if is_online is False:
            offline.append(row)
        elif is_online is True and is_reachable is False:
            console.append(row)
        elif is_online is True and is_reachable is True:
            joignables += 1
        # sinon : inconnu — ni compté « joignable » ni signalé en panne
    offline.sort(key=lambda x: x.get("hostname") or "")
    console.sort(key=lambda x: x.get("hostname") or "")
    return offline, console, joignables


def _priorities(new_findings: List[Dict], drifts: List[Dict],
                offline: List[Dict], console: List[Dict],
                period_label: str = "cette période") -> List[str]:
    """Actions recommandées déterministes (pas d'invention LLM)."""
    actions = []
    crit = [f for f in new_findings if f.get("severity") == "CRITIQUE"]
    if crit:
        by_rule = Counter(f["rule_id"] for f in crit)
        top_rule, n = by_rule.most_common(1)[0]
        actions.append(
            f"Traiter en priorité {n} non-conformité(s) CRITIQUE ({top_rule}) "
            f"détectée(s) {period_label}."
        )
    if drifts:
        hosts = sorted({d.get("hostname") for d in drifts if d.get("hostname")})[:3]
        actions.append(f"Vérifier les dérives de configuration sur : {', '.join(hosts)}.")
    if offline:
        actions.append(
            f"Rétablir le lien de {len(offline)} équipement(s) hors ligne (ping) : {_host_list(offline)}."
        )
    if console:
        actions.append(
            f"Rétablir la console de {len(console)} équipement(s) en ligne mais injoignables : {_host_list(console)}."
        )
    if not actions:
        actions.append("Maintenir le rythme de collecte et surveiller l'évolution des scores par agence.")
    return actions[:5]


def build_activity_report(
    period: str = "weekly",
    days: Optional[int] = None,
    include_llm_summary: bool = True,
) -> Dict[str, Any]:
    """Agrège les données de la période (1 / 7 / 30 jours) pour le rapport professionnel."""
    period_key, n_days, title, label, _slug = resolve_period(period, days)
    period_info = _period_bounds(n_days, period_key)
    period_phrase = PERIOD_PHRASES.get(period_key, "sur la période")
    stats_now = db.get_global_stats()
    site_scores_now = db.get_latest_scores_by_site()

    new_findings = db.get_findings_since(n_days)
    resolved_findings = db.get_findings_since(n_days, resolved_only=True)
    alerts = db.get_alerts_since(n_days)
    cves = db.get_cves_since(n_days)
    drifts = db.list_recent_diffs(hours=n_days * 24)
    collections = db.get_collection_stats_since(n_days)
    score_evolution = db.get_score_evolution_by_site(n_days)
    snmp_polls = db.get_snmp_poll_count_since(n_days)
    edit_jobs = db.get_edit_jobs_since(n_days)
    assistant = db.get_assistant_activity_since(n_days)
    fg_scans = db.get_fortigate_scans_since(n_days)
    alert_by_type = db.count_alerts_by_type_since(n_days)
    ui_activity = _parse_ui_activity_log(n_days)

    devices = db.list_devices()
    offline, console_down, n_joignables = _split_availability(devices)

    alert_severity = Counter(a.get("severity") for a in alerts)
    finding_severity = Counter(f.get("severity") for f in new_findings)

    # Scores par site (dynamique depuis les sites présents en base ou observés)
    known_sites = sorted(set(REAL_SITES) | set(site_scores_now.keys()) | set(score_evolution.keys()))
    site_table = []
    for site in known_sites:
        evo = score_evolution.get(site, {})
        current = site_scores_now.get(site, evo.get("last"))
        site_table.append({
            "site": site,
            "score_current": current,
            "score_start": evo.get("first"),
            "score_end": evo.get("last"),
            "delta": evo.get("delta", 0),
            "avg": evo.get("avg", current or 0),
        })
    site_table.sort(key=lambda x: x.get("score_current") or 0)

    llm_summary = None
    if include_llm_summary:
        try:
            from naica.analyze.llm_analyzer import generate_weekly_summary
            llm_summary = generate_weekly_summary({
                "total_devices": stats_now["total_devices"],
                "avg_score": stats_now["avg_score"],
                "prev_score": round(
                    sum(s.get("score_start") or s.get("score_current") or 0 for s in site_table) / max(len(site_table), 1),
                    1,
                ),
                "new_findings": len(new_findings),
                "traffic_alerts": alert_by_type.get("traffic", 0),
                "down_devices": len(offline),
                "console_down": len(console_down),
            })
        except Exception:
            llm_summary = None

    kpis = {
        "equipements": len(devices),
        "joignables": n_joignables,
        "hors_ligne": len(offline),
        "console_fermee": len(console_down),
        # Jamais mesuré : ni joignable ni en panne (tri-état, GAP-001)
        "non_mesures": max(len(devices) - n_joignables - len(offline) - len(console_down), 0),
        "score_moyen": stats_now["avg_score"],
        "findings_critiques_actifs": stats_now["critical_findings"],
        "findings_haute_actifs": stats_now["high_findings"],
        "cve_critiques": stats_now["cve_critical"],
        "nouvelles_nc_semaine": len(new_findings),
        "nc_resolues_semaine": len(resolved_findings),
        "alertes_semaine": len(alerts),
        "derives_semaine": len(drifts),
        "nouvelles_cve_semaine": len(cves),
        "collectes_configs": collections["total_configs"],
        "equipements_collectes": collections["unique_devices"],
        "cycles_snmp": snmp_polls,
        "questions_assistant": assistant["questions"],
    }
    # Alias neutres (le rapport n'est plus seulement hebdomadaire).
    # Les clés *_semaine restent pour compatibilité (mails, tickets GLPI).
    kpis.update({
        "nouvelles_nc_periode": kpis["nouvelles_nc_semaine"],
        "nc_resolues_periode": kpis["nc_resolues_semaine"],
        "alertes_periode": kpis["alertes_semaine"],
        "derives_periode": kpis["derives_semaine"],
        "nouvelles_cve_periode": kpis["nouvelles_cve_semaine"],
    })

    period_info["label"] = label
    return {
        "meta": {
            "title": title,
            "subtitle": f"Activité du système & analyses de conformité — {label}",
            "organization": str(load_settings().raw().get("organization") or "NAICA"),
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "generator": "NAICA v2.7",
            "period": period_info,
            "period_key": period_key,
            "period_label": label,
            "period_phrase": period_phrase,
            "period_days": n_days,
        },
        "kpis": kpis,
        "executive_summary": llm_summary,
        # Métadonnées d'origine : présentes UNIQUEMENT si le texte ci-dessus vient d'un LLM.
        "executive_summary_ai": ai_metadata(llm_used=True) if llm_summary else None,
        "site_scores": site_table,
        "top_findings": db.get_top_findings(limit=10),
        "new_findings_week": new_findings[:25],
        "resolved_findings_week": resolved_findings[:15],
        "alerts_week": alerts[:20],
        "alert_breakdown": {
            "by_type": alert_by_type,
            "by_severity": dict(alert_severity),
        },
        "finding_breakdown": dict(finding_severity),
        "config_drifts": drifts[:15],
        "new_cves": cves[:15],
        "collections": collections,
        "down_devices": offline,
        "console_down_devices": console_down,
        "edit_jobs": edit_jobs[:10],
        "assistant_activity": assistant,
        "fortigate_scans": [
            {
                "site": s.get("site"),
                "scanned_at": s.get("scanned_at"),
                "policy_count": s.get("policy_count"),
                "counts": json.loads(s["counts"]) if s.get("counts") else {},
            }
            for s in fg_scans[:10]
        ],
        "ui_activity": ui_activity,
        "priorities": _priorities(new_findings, drifts, offline, console_down, period_phrase),
        "compliance_intelligence": _compliance_section(n_days),
    }


def _compliance_section(days: int) -> Dict[str, Any]:
    """Rapport de conformité structuré (états PASS/FAIL/UNKNOWN, évolution, exceptions, prochaines actions). Jamais bloquant."""
    try:
        from naica.compliance.report import build_report
        return build_report(days)
    except Exception as e:
        return {"error": str(e)}


def build_weekly_report(days: int = 7, include_llm_summary: bool = True) -> Dict[str, Any]:
    """Compat : rapport hebdo (7 j) — délègue à build_activity_report."""
    return build_activity_report(period="weekly", days=days, include_llm_summary=include_llm_summary)


def _report_basename(data: Dict[str, Any], period_key: str, slug: str) -> str:
    period = data["meta"]["period"]
    stamp = datetime.now().strftime("%Y%m%d")
    if period_key == "daily":
        return f"NAICA_rapport_{slug}_{stamp}"
    if period_key == "monthly":
        return f"NAICA_rapport_{slug}_{period['year']}-{period['month_number']:02d}_{stamp}"
    # weekly
    return f"NAICA_rapport_{slug}_S{period['week_number']:02d}_{stamp}"


def save_activity_report(
    period: str = "weekly",
    fmt: str = "html",
    include_llm_summary: Optional[bool] = None,
    days: Optional[int] = None,
    data: Optional[Dict[str, Any]] = None,
) -> Path:
    """
    Enregistre le rapport dans data/reports/.
    period: daily | weekly | monthly
    fmt: html | pdf

    Si `data` est fourni, il est rendu tel quel : pas de second calcul ni de second appel LLM.
    """
    from naica.reports.renderer import render_weekly_html, render_weekly_pdf

    period_key, _n, _t, _l, slug = resolve_period(period, days)
    if data is None:
        if include_llm_summary is None:
            include_llm_summary = period_settings(period_key)["include_llm_summary"]
        data = build_activity_report(
            period=period_key, days=days, include_llm_summary=include_llm_summary
        )
    else:
        period_key = normalize_period(data.get("meta", {}).get("period_key") or period_key)
        slug = PERIODS[period_key][3]
    out_dir = reports_dir(period_key)
    out_dir.mkdir(parents=True, exist_ok=True)
    base_name = _report_basename(data, period_key, slug)

    html = render_weekly_html(data)
    html_path = out_dir / f"{base_name}.html"
    html_path.write_text(html, encoding="utf-8")

    if fmt == "pdf":
        pdf_path = out_dir / f"{base_name}.pdf"
        pdf_bytes = render_weekly_pdf(html)
        if pdf_bytes:
            pdf_path.write_bytes(pdf_bytes)
            return pdf_path
    return html_path


def save_weekly_report(days: int = 7, fmt: str = "html", include_llm_summary: Optional[bool] = None) -> Path:
    """Compat : enregistre un rapport hebdomadaire."""
    return save_activity_report(period="weekly", fmt=fmt, include_llm_summary=include_llm_summary, days=days)


def period_of_report(name: str) -> str:
    """Déduit la période d'un rapport à partir de son nom de fichier."""
    if "_journalier_" in name:
        return "daily"
    if "_mensuel_" in name:
        return "monthly"
    return "weekly"


def audience_of_report(name: str) -> Optional[str]:
    """Public d'un rapport par audience, déduit du nom de fichier (None pour un rapport d'activité historique)."""
    from naica.reports.audiences import AUDIENCE_SLUGS
    for aud, slug in AUDIENCE_SLUGS.items():
        if f"_{slug}_" in name:
            return aud
    return None


def list_saved_reports(limit: int = 20, period: Optional[str] = None) -> List[Dict[str, Any]]:
    """Liste les rapports déjà générés (journalier / hebdo / mensuel).

    `period` (daily|weekly|monthly) restreint la liste à une seule périodicité.
    """
    wanted = normalize_period(period) if period else None
    dirs, seen = [], set()
    for key in PERIODS:
        d = reports_dir(key)
        if d.exists() and str(d.resolve()) not in seen:
            seen.add(str(d.resolve()))
            dirs.append(d)
    files = [f for d in dirs for f in d.glob("NAICA_rapport_*")]
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    out = []
    for f in files:
        kind = period_of_report(f.name)
        if wanted and kind != wanted:
            continue
        out.append({
            "audience": audience_of_report(f.name),
            "name": f.name,
            "path": str(f),
            "size_kb": round(f.stat().st_size / 1024, 1),
            "modified": datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
            "format": f.suffix.lstrip("."),
            "period": kind,
        })
        if len(out) >= limit:
            break
    return out


def find_report(filename: str) -> Optional[Path]:
    """Localise un rapport généré par son nom, quel que soit le dossier de sortie."""
    for key in PERIODS:
        candidate = reports_dir(key) / filename
        if candidate.exists() and candidate.is_file():
            return candidate
    return None


def report_schedules() -> List[Dict[str, Any]]:
    """Planification automatique des rapports, telle que configurée (pour l'UI)."""
    sch = load_settings().raw().get("schedule", {}) or {}
    days_fr = {
        "monday": "lundi", "tuesday": "mardi", "wednesday": "mercredi",
        "thursday": "jeudi", "friday": "vendredi", "saturday": "samedi", "sunday": "dimanche",
    }
    wday = str(sch.get("weekly_report_day", "monday")).lower()
    mday = int(sch.get("monthly_report_day", 1) or 1)
    return [
        {
            "period": "daily", "label": PERIODS["daily"][2],
            "enabled": bool(sch.get("daily_report_enabled", True)) and period_settings("daily")["enabled"],
            "time": sch.get("daily_report_time", "07:00"),
            "when": f"chaque jour à {sch.get('daily_report_time', '07:00')}",
        },
        {
            "period": "weekly", "label": PERIODS["weekly"][2],
            "enabled": bool(sch.get("weekly_report_enabled", True)) and period_settings("weekly")["enabled"],
            "time": sch.get("weekly_report_time", "08:00"),
            "when": f"chaque {days_fr.get(wday, wday)} à {sch.get('weekly_report_time', '08:00')}",
        },
        {
            "period": "monthly", "label": PERIODS["monthly"][2],
            "enabled": bool(sch.get("monthly_report_enabled", True)) and period_settings("monthly")["enabled"],
            "time": sch.get("monthly_report_time", "08:30"),
            "when": f"le {mday} de chaque mois à {sch.get('monthly_report_time', '08:30')}",
        },
    ]