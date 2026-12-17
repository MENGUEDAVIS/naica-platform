"""
Envoi planifié des rapports par public (RC2 Reporting Scheduling).

Ce module n'implémente AUCUN second moteur de rapport : il appelle `audiences.build_audience_report` et
`audiences.save_audience_report`, c'est-à-dire exactement le pipeline de `POST /reports/generate` et
`GET /reports/preview`. Il ne fait que : lire la configuration, résoudre les destinataires, protéger contre
les doublons, envoyer (infrastructure e-mail existante) et journaliser.

Compatibilité : le rapport d'activité historique (`schedule.*_report_*`, `send_period_report`, ticket GLPI
mensuel) n'est pas touché. Tout est DÉSACTIVÉ par défaut ; rien ne part sans `reports.scheduled_audiences.<public>.enabled: true`
ET des destinataires explicitement configurés. Aucun repli sur les listes historiques, sur l'expéditeur ni sur une adresse codée.

Configuration (settings.yaml) :

  reports:
    scheduled_audience_defaults:          # groupe générique explicite (facultatif)
      recipients: []
    scheduled_audiences:
      operator | it_manager | management | auditor:
        enabled: false                    # défaut : désactivé
        schedule: weekly                  # daily | weekly | monthly (défauts : 2 hebdo, 2 mensuels)
        time: '08:15'                     # facultatif (défaut : heure du rapport historique de la période)
        recipients: []                    # sinon scheduled_audience_defaults.recipients
        sites: []                         # vide = flotte entière
        include_ai: false
        format: pdf                       # pdf | html
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from config.loader import load_settings
from naica.database import db
from naica.reports import audiences as A
from naica.reports.weekly_activity import PERIODS, normalize_period

CONFIG_KEYS = {  # clé de configuration -> public
    "operator": A.OPERATOR, "it_manager": A.IT_MANAGER, "management": A.MANAGEMENT, "auditor": A.AUDITOR,
}
DEFAULT_SCHEDULE = {A.OPERATOR: "weekly", A.IT_MANAGER: "weekly", A.MANAGEMENT: "monthly", A.AUDITOR: "monthly"}

SENT, FAILED, CONFIG_ERROR, SKIPPED_DUPLICATE, DISABLED = "SENT", "FAILED", "CONFIG_ERROR", "SKIPPED_DUPLICATE", "DISABLED"

_EMAIL = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


# ------------------------------------------------------------------ configuration

def _raw() -> Dict[str, Any]:
    return load_settings().raw()


def _valid_recipients(values: Any) -> List[str]:
    out: List[str] = []
    for v in (values or []):
        v = str(v).strip()
        if _EMAIL.match(v) and v not in out:
            out.append(v)
    return out


def audience_schedule_config(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, Any]]:
    """Configuration normalisée, un enregistrement par public. Défaut : tout désactivé."""
    raw = settings if settings is not None else _raw()
    reports = raw.get("reports") or {}
    block = reports.get("scheduled_audiences") or {}
    generic = _valid_recipients((reports.get("scheduled_audience_defaults") or {}).get("recipients"))
    out: Dict[str, Dict[str, Any]] = {}
    for key, aud in CONFIG_KEYS.items():
        c = block.get(key) or {}
        own = _valid_recipients(c.get("recipients"))
        period = str(c.get("schedule") or DEFAULT_SCHEDULE[aud]).strip().lower()
        out[aud] = {
            "audience": aud, "config_key": key,
            "enabled": c.get("enabled") is True,                    # strict : seul `true` active
            "schedule": normalize_period(period) if period in PERIODS else None,
            "schedule_raw": period,
            "time": c.get("time"),
            "recipients": own or generic,
            "recipients_source": "audience" if own else ("generic" if generic else "none"),
            "sites": [str(s) for s in (c.get("sites") or []) if s],
            "include_ai": c.get("include_ai") is True,
            "format": "html" if str(c.get("format") or "pdf").lower() == "html" else "pdf",
        }
    return out


def audience_schedule_status(settings: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Vue pour l'UI : jamais d'adresse, seulement leur nombre et la source."""
    return [{
        "audience": c["audience"], "enabled": c["enabled"], "schedule": c["schedule"] or c["schedule_raw"],
        "recipient_count": len(c["recipients"]), "recipients_source": c["recipients_source"],
        "sites": c["sites"], "include_ai": c["include_ai"], "format": c["format"],
        "configuration_ok": (not c["enabled"]) or bool(c["recipients"] and c["schedule"]),
    } for c in audience_schedule_config(settings).values()]


def plan_audience_jobs(settings: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Tâches à enregistrer dans le planificateur : uniquement les publics activés et valides."""
    raw = settings if settings is not None else _raw()
    sch = raw.get("schedule") or {}
    legacy_time = {"daily": sch.get("daily_report_time", "07:00"), "weekly": sch.get("weekly_report_time", "08:00"),
                   "monthly": sch.get("monthly_report_time", "08:30")}
    jobs = []
    for c in audience_schedule_config(raw).values():
        if not c["enabled"] or not c["schedule"]:
            continue
        try:
            mday = max(1, min(28, int(sch.get("monthly_report_day", 1) or 1)))
        except (TypeError, ValueError):
            mday = 1
        jobs.append({"audience": c["audience"], "period": c["schedule"],
                     "time": str(c["time"] or legacy_time[c["schedule"]]),
                     "weekday": str(sch.get("weekly_report_day", "monday")).lower(), "month_day": mday})
    return jobs


# ------------------------------------------------------------------ état persisté : doublons + piste d'audit

def _ensure_table(conn) -> None:
    conn.execute("""CREATE TABLE IF NOT EXISTS scheduled_report_runs (
        audience TEXT NOT NULL, period_key TEXT NOT NULL, period_stamp TEXT NOT NULL,
        status TEXT NOT NULL, detail TEXT, file TEXT, recipient_count INTEGER DEFAULT 0,
        ai_generated INTEGER DEFAULT 0, created_at DATETIME NOT NULL,
        PRIMARY KEY (audience, period_key, period_stamp, created_at))""")


def period_stamp(period_key: str, now: datetime) -> str:
    """Identifiant déterministe de la période en cours (un envoi réussi par public et par période)."""
    if period_key == "daily":
        return now.strftime("%Y-%m-%d")
    if period_key == "monthly":
        return now.strftime("%Y-%m")
    iso = now.isocalendar()
    return f"{iso[0]}-W{iso[1]:02d}"


def _already_sent(audience: str, period_key: str, stamp: str) -> bool:
    with db.get_conn() as c:
        _ensure_table(c)
        return c.execute("SELECT 1 FROM scheduled_report_runs WHERE audience=? AND period_key=? AND period_stamp=? AND status=?",
                         (audience, period_key, stamp, SENT)).fetchone() is not None


def _record(audience: str, period_key: str, stamp: str, status: str, detail: str = "", file: Optional[str] = None,
            recipient_count: int = 0, ai: bool = False, now: Optional[datetime] = None) -> None:  # noqa: ARG001
    with db.get_conn() as c:
        _ensure_table(c)
        c.execute("INSERT INTO scheduled_report_runs VALUES (?,?,?,?,?,?,?,?,?)",
                  (audience, period_key, stamp, status, detail, file, recipient_count, 1 if ai else 0,
                   datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")))   # horodatage d'audit RÉEL (jamais l'horloge de période)
    print(f"[REPORTS] {audience}/{period_key}/{stamp}: {status}{' — ' + detail if detail else ''}")


def list_runs(limit: int = 50) -> List[Dict[str, Any]]:
    with db.get_conn() as c:
        _ensure_table(c)
        c.row_factory = __import__("sqlite3").Row
        return [dict(r) for r in c.execute("SELECT * FROM scheduled_report_runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()]


# ------------------------------------------------------------------ exécution

def _mail_body(data: Dict[str, Any], cfg: Dict[str, Any], file_name: str, pdf_fallback: bool) -> Tuple[str, str]:
    p = data["provenance"]
    label = data["audience_label"]
    ai = data["ai_summary"]
    subject = f"[NAICA] Rapport {label} — {data['meta']['period_label']} — {p['data_cutoff'][:10]}"
    lines = [
        f"Rapport NAICA « {label} » ({data['meta']['period_label']}).",
        "",
        f"Généré le        : {p['generated_at']}",
        f"Données arrêtées : {p['data_cutoff']}",
        f"Périmètre        : {', '.join(p['scope']['sites']) if p['scope']['sites'] else 'aucun site'} ({'flotte' if p['scope']['kind'] == 'fleet' else 'sites sélectionnés'})",
        f"Preuves          : {p['evidence_freshness']['fresh']} fraîche(s), {p['evidence_freshness']['stale']} obsolète(s), "
        f"{p['evidence_freshness']['unknown']} inconnue(s)",
        "",
        "Synthèse déterministe :",
        *[f"  - {l}" for l in data["summary_lines"]],
        "",
    ]
    if ai.get("ai_generated"):
        lines += [f"{ai['label']}.", "Une synthèse IA figure dans le rapport joint ; elle n'altère aucune valeur ci-dessus.", ""]
    else:
        lines += ["Aucune synthèse IA dans ce rapport.", ""]
    if pdf_fallback:
        lines += ["Génération PDF indisponible : le rapport est joint au format HTML.", ""]
    lines += [f"Pièce jointe : {file_name}",
              "Les statuts de ticket sont des états locaux NAICA ; aucune clôture GLPI n'est impliquée.",
              "-- NAICA"]
    return subject, "\n".join(lines)


def run_audience_report(audience: str, period_key: Optional[str] = None, now: Optional[datetime] = None,
                        llm: Optional[Callable[[str], Optional[str]]] = None,
                        settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Génère et envoie le rapport d'UN public selon sa configuration. Ne lève jamais."""
    from naica.notify import mail_notifier

    aud = A.normalize_audience(audience)
    raw = settings if settings is not None else _raw()
    cfg = audience_schedule_config(raw)[aud]
    clock = now or datetime.now()
    result: Dict[str, Any] = {"audience": aud, "status": None, "detail": "", "file": None}
    pkey = normalize_period(period_key or cfg["schedule"] or "weekly")
    stamp = period_stamp(pkey, clock)
    result.update(period_key=pkey, period_stamp=stamp)
    try:
        if not cfg["enabled"]:
            result.update(status=DISABLED, detail="public désactivé")
            return result
        if not cfg["schedule"]:
            result["status"], result["detail"] = CONFIG_ERROR, f"cadence invalide « {cfg['schedule_raw']} » (daily|weekly|monthly)"
            _record(aud, pkey, stamp, CONFIG_ERROR, result["detail"], now=clock)
            return result
        if not cfg["recipients"]:
            result["status"] = CONFIG_ERROR
            result["detail"] = ("aucun destinataire valide configuré (reports.scheduled_audiences."
                                f"{cfg['config_key']}.recipients ou reports.scheduled_audience_defaults.recipients) — rien n'est envoyé")
            _record(aud, pkey, stamp, CONFIG_ERROR, result["detail"], now=clock)
            return result
        if _already_sent(aud, pkey, stamp):
            result.update(status=SKIPPED_DUPLICATE, detail="déjà envoyé pour cette période")
            print(f"[REPORTS] {aud}/{pkey}/{stamp}: doublon ignoré")
            return result

        # Même pipeline que POST /reports/generate : build_audience_report + save_audience_report.
        data = A.build_audience_report(aud, period=pkey, sites=cfg["sites"] or None, now=None,
                                       include_ai=cfg["include_ai"], llm=llm)
        path = A.save_audience_report(aud, period=pkey, fmt=cfg["format"], data=data)
        pdf_fallback = cfg["format"] == "pdf" and path.suffix != ".pdf"
        subject, body = _mail_body(data, cfg, path.name, pdf_fallback)
        subtype = "pdf" if path.suffix == ".pdf" else "html"
        ok = mail_notifier._send_smtp(subject, body, cfg["recipients"], raw, [(path.name, path.read_bytes(), subtype)])
        ai = bool(data["ai_summary"]["ai_generated"])
        result.update(file=path.name, ai_generated=ai, pdf_fallback=pdf_fallback, recipient_count=len(cfg["recipients"]))
        if ok:
            result["status"] = SENT
            result["detail"] = "PDF indisponible, HTML envoyé" if pdf_fallback else ""
        else:
            result["status"], result["detail"] = FAILED, "échec d'envoi SMTP (rapport archivé, non envoyé)"
        _record(aud, pkey, stamp, result["status"], result["detail"], path.name, len(cfg["recipients"]), ai, clock)
        return result
    except Exception as e:  # noqa: BLE001 - un public en échec ne doit jamais empêcher les autres
        result["status"], result["detail"] = FAILED, f"{type(e).__name__}: {e}"
        try:
            _record(aud, pkey, stamp, FAILED, result["detail"], now=clock)
        except Exception:
            print(f"[REPORTS] {aud}: échec non journalisable ({e})")
        return result


def run_scheduled_audience_reports(period_key: Optional[str] = None, only: Optional[str] = None,
                                   now: Optional[datetime] = None, llm: Optional[Callable] = None,
                                   settings: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Traite tous les publics activés dont la cadence correspond à `period_key` (ou `only`). Isolés les uns des autres."""
    raw = settings if settings is not None else _raw()
    out = []
    for aud, cfg in audience_schedule_config(raw).items():
        if only and A.normalize_audience(only) != aud:
            continue
        if not cfg["enabled"] or (period_key and cfg["schedule"] != normalize_period(period_key)):
            continue
        out.append(run_audience_report(aud, cfg["schedule"], now=now, llm=llm, settings=raw))
    return out
