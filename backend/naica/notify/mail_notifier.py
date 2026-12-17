"""
NAICA Mail Notifier (SMTP + Jinja2 templates)
"""

import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
from email.utils import formataddr, parseaddr
from datetime import datetime
from typing import List, Dict, Optional, Any, Tuple

from jinja2 import Template

from config.loader import load_settings
from naica.database import db


def _recipients(settings: Dict, kind: str = "all") -> List[str]:
    """Liste de destinataires. 'all' = union dédupliquée (tout le monde reçoit tout)."""
    mail = settings.get("notifications", {}).get("mail", {})
    if kind == "all":
        seen, out = set(), []
        for key in ("recipients_critical", "recipients_daily", "recipients_weekly"):
            for r in (mail.get(key) or []):
                if r and r not in seen:
                    seen.add(r)
                    out.append(r)
        return out
    return mail.get(kind) or _recipients(settings, "all")

CRIT_TEMPLATE = """
Objet : [NAICA] {{ severity }} — {{ hostname }} — {{ title }}

Équipement  : {{ hostname }} ({{ ip }})
Site        : {{ site }}
Détecté le  : {{ timestamp }}
Criticité   : {{ severity }}

Constat :
{{ description }}

Commande de remédiation :
{{ remediation }}

Score de conformité actuel : {{ score }}
CVE associées : {{ cves }}

-- NAICA | Network AI & Operations Agent
"""

def _envelope_from(mail_cfg: Dict) -> Tuple[str, str]:
    """En-tête From (nom affiché) et adresse nue pour MAIL FROM.

    Un relais refuse souvent « Nom <adresse> » comme expéditeur d'enveloppe (501).
    """
    raw = str(mail_cfg.get("from_addr") or "").strip()
    if "\n" in raw or "\r" in raw:
        return "", ""
    display, addr = parseaddr(raw)
    if not addr:
        addr = raw
    if "@" not in addr or any(c in addr for c in " \t\r\n"):
        return "", ""
    name = (display or str(mail_cfg.get("from_name") or "NAICA")).replace("\r", "").replace("\n", "")
    return formataddr((name, addr)), addr


def _send_smtp(subject: str, body: str, recipients: List[str], settings: Dict,
               attachments: Optional[List[Tuple[str, bytes, str]]] = None) -> bool:
    from naica import deploy_policy as _dp
    if not _dp.smtp_allowed(settings):
        # Profil de déploiement : aucun effet externe e-mail n'est activé -> aucune socket SMTP n'est ouverte.
        print("[MAIL] Envoi bloqué par le profil de déploiement (deployment.external_effects) — aucun message émis")
        return False
    mail_cfg = settings.get("notifications", {}).get("mail", {})
    header_from, envelope_from = _envelope_from(mail_cfg)
    if not mail_cfg.get("smtp_host") or not recipients or not envelope_from:
        print("[MAIL] SMTP non configuré, expéditeur ou destinataire absent — envoi ignoré")
        return False

    msg = MIMEMultipart("mixed")
    msg["Subject"] = subject
    msg["From"] = header_from
    msg["To"] = ", ".join(recipients)
    msg.attach(MIMEText(body, "plain", "utf-8"))
    for fname, content, subtype in (attachments or []):
        part = MIMEApplication(content, _subtype=subtype)
        part.add_header("Content-Disposition", "attachment", filename=fname)
        msg.attach(part)

    try:
        server = smtplib.SMTP(mail_cfg["smtp_host"], mail_cfg.get("smtp_port", 587))
        if mail_cfg.get("smtp_tls", True):
            server.starttls()
        # username/password if present (resolve VAULT: references)
        user = mail_cfg.get("username")
        pwd = mail_cfg.get("password")
        if pwd and isinstance(pwd, str) and pwd.startswith("VAULT:"):
            try:
                from config.vault import Vault
                pwd = Vault().resolve(pwd)
            except Exception as e:
                print(f"[MAIL] Impossible de résoudre le mot de passe SMTP depuis le vault: {e}")
                pwd = None
        if user and pwd:
            server.login(user, pwd)
        server.sendmail(envelope_from, recipients, msg.as_string())
        server.quit()
        return True
    except Exception as e:
        print(f"[MAIL] Send failed: {e}")
        return False


def send_critical_alert(alert: Dict[str, Any], device: Optional[Dict] = None) -> bool:
    """Courriel d'alerte critique construit sur les champs CANONIQUES de `operational_alerts`
    (`device_hostname`, `site`, `title`, `description`, `operational_priority`…). Le `device_id` historique n'est
    plus requis ; une donnée absente est dite « non renseigné », jamais « ? » ni « N/A »."""
    settings = load_settings().raw()
    recipients = settings.get("notifications", {}).get("mail", {}).get("recipients_critical", [])
    if not recipients:
        recipients = settings.get("notifications", {}).get("mail", {}).get("recipients_daily", [])

    dev = device or {}
    if not dev and alert.get("device_id"):
        dev = db.get_device(alert["device_id"]) or {}
    host = alert.get("device_hostname") or alert.get("hostname") or dev.get("hostname")
    if not dev and host:
        dev = db.get_device_by_hostname(host) or {}
    score_row = db.get_device_score_history(dev.get("id", 0), days=1) if dev.get("id") else []
    score = score_row[-1]["score"] if score_row else "non calculé"
    cves = ", ".join([c["cve_id"] for c in db.list_active_cves(dev.get("id"))][:3]) if dev.get("id") else ""
    sev = alert.get("operational_priority") or alert.get("severity") or "non renseigné"
    nr = "non renseigné"
    body = Template(CRIT_TEMPLATE).render(
        hostname=host or nr,
        ip=dev.get("ip") or nr,
        site=alert.get("site") or dev.get("site") or nr,
        timestamp=alert.get("first_seen") or alert.get("created_at") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        severity=sev,
        title=alert.get("title") or nr,
        description=alert.get("description") or nr,
        remediation=alert.get("remediation") or "Voir la fiche d'alerte NAICA",
        score=score,
        cves=cves or "aucune",
    )

    subject = f"[NAICA] {sev} — {host or alert.get('site') or nr} — {alert.get('title') or nr}"
    ok = _send_smtp(subject, body, recipients, settings)
    if ok and alert.get("id"):
        db.mark_alert_notified(alert["id"], mail=True)
    return ok


def send_daily_report() -> bool:
    """Rapport journalier : le même document d'activité que l'UI, archivé puis envoyé."""
    return bool(send_period_report("daily", attach_pdf=True).get("ok"))


LINE_WEATHER_TEMPLATE = """Météo des liens WAN — NAICA
Généré le {{ generated_at }}

Bilan :
  ☀️ Opérationnels : {{ counts.UP }}
  🌧️ Perturbés     : {{ counts.DEGRADED }}
  ⛈️ En panne      : {{ counts.DOWN }}
{% if problems %}
Liens à surveiller :
{% for l in problems %}  {{ l.emoji }} {{ l.node }} ({{ l.ip }}) — {{ l.label }}
{% endfor %}{% else %}
Tous les liens sont opérationnels.
{% endif %}
{% if ai_summary %}
Synthèse (générée par IA — informative, non autoritaire) :
{{ ai_summary }}
{% endif %}
-- NAICA v2.0 | Météo de ligne
"""


def send_line_weather_mail(report: Dict[str, Any]) -> bool:
    """Send the WAN line-weather report by email."""
    settings = load_settings().raw()
    mail_cfg = settings.get("notifications", {}).get("mail", {})
    recipients = mail_cfg.get("recipients_daily", []) or mail_cfg.get("recipients_critical", [])
    if not recipients:
        return False

    problems = [l for l in report.get("links", []) if l["status"] != "UP"]
    body = Template(LINE_WEATHER_TEMPLATE).render(
        generated_at=report.get("generated_at", ""),
        counts=report.get("counts", {"UP": 0, "DEGRADED": 0, "DOWN": 0}),
        problems=problems,
        ai_summary=report.get("ai_summary"),
    )
    down = report.get("counts", {}).get("DOWN", 0)
    icon = "⛈️" if down else "☀️"
    subject = f"[NAICA] {icon} Météo liens WAN — {down} en panne — {report.get('generated_at','')}"
    return _send_smtp(subject, body, recipients, settings)


WEEKLY_MAIL_TEMPLATE = """
Rapport hebdomadaire NAICA — Semaine {{ week }} ({{ period_start }} → {{ period_end }})

SYNTHÈSE
  Équipements supervisés : {{ equipements }} ({{ joignables }} joignables, {{ hors_ligne }} hors ligne, {{ console_fermee }} console fermée, {{ non_mesures }} non mesurés)
  Score moyen            : {{ score_moyen }}/100
  Nouvelles NC (7j)      : {{ nouvelles_nc }}
  Alertes (7j)           : {{ alertes }}
  Dérives config (7j)    : {{ derives }}
  Collectes config (7j)  : {{ collectes }}

SCORES PAR AGENCE
{% for s in site_scores %}
  {{ s.site }} : {{ s.score_current|default('—', true) }}/100 {% if s.delta %}({{ '+' if s.delta > 0 else '' }}{{ s.delta }}){% endif %}
{% endfor %}

ACTIONS PRIORITAIRES
{% for p in priorities %}
  {{ loop.index }}. {{ p }}
{% endfor %}

{% if executive_summary %}
SYNTHÈSE (générée par IA — informative, non autoritaire)
{{ executive_summary }}
{% endif %}

Le rapport complet (HTML/PDF) est disponible dans NAICA → Rapports.
-- NAICA | Network AI & Operations Agent
"""


PERIOD_MAIL_TEMPLATE = """
{{ title }} — {{ period_start }} → {{ period_end }}

SYNTHÈSE
  Équipements supervisés : {{ equipements }} ({{ joignables }} joignables, {{ hors_ligne }} hors ligne, {{ console_fermee }} console fermée, {{ non_mesures }} non mesurés)
  Score moyen            : {{ score_moyen }}/100
  Nouvelles NC           : {{ nouvelles_nc }}
  Alertes                : {{ alertes }}
  Dérives config         : {{ derives }}
  Collectes config       : {{ collectes }}

SCORES PAR AGENCE
{% for s in site_scores %}
  {{ s.site }} : {{ s.score_current|default('—', true) }}/100 {% if s.delta %}({{ '+' if s.delta > 0 else '' }}{{ s.delta }}){% endif %}
{% endfor %}

ACTIONS PRIORITAIRES
{% for p in priorities %}
  {{ loop.index }}. {{ p }}
{% endfor %}

{% if executive_summary %}
SYNTHÈSE (générée par IA — informative, non autoritaire)
{{ executive_summary }}
{% endif %}

Le rapport complet (HTML/PDF) est disponible dans NAICA → Rapports.
-- NAICA | Network AI & Operations Agent
"""


def _build_period_mail_body(data: Dict[str, Any], title: str) -> str:
    k = data["kpis"]
    p = data["meta"]["period"]
    return Template(PERIOD_MAIL_TEMPLATE).render(
        title=title,
        period_start=p.get("start"),
        period_end=p.get("end"),
        equipements=k["equipements"],
        joignables=k["joignables"],
        hors_ligne=k["hors_ligne"],
        console_fermee=k.get("console_fermee", 0),
        non_mesures=k.get("non_mesures", 0),
        score_moyen=k["score_moyen"],
        nouvelles_nc=k["nouvelles_nc_semaine"],
        alertes=k["alertes_semaine"],
        derives=k["derives_semaine"],
        collectes=k["collectes_configs"],
        site_scores=data["site_scores"],
        priorities=data["priorities"],
        executive_summary=data.get("executive_summary"),
    )


def send_period_report(
    period: str = "weekly",
    attach_pdf: bool = True,
    data: Optional[Dict[str, Any]] = None,
    report_path: Optional[Any] = None,
) -> Dict[str, Any]:
    """Archive le rapport d'activité une fois, puis envoie ce fichier.

    `data` et `report_path` évitent un second calcul quand l'appelant a déjà généré.
    Retourne {ok, path, file, data}. ok est False si le mail ne part pas ;
    path et data restent remplis dès que le fichier existe.
    """
    from pathlib import Path as _Path

    out: Dict[str, Any] = {"ok": False, "path": None, "file": None, "data": data}
    try:
        from naica.reports.weekly_activity import (
            build_activity_report, save_activity_report, resolve_period, period_settings,
        )
        period_key, _d, title, _label, _s = resolve_period(period)
        settings = load_settings().raw()
        mail = settings.get("notifications", {}).get("mail", {})
        kind = {
            "daily": "recipients_daily",
            "weekly": "recipients_weekly",
            "monthly": "recipients_weekly",
        }.get(period_key, "recipients_weekly")
        recipients = mail.get(kind) or _recipients(settings, "all")

        if data is None:
            want_llm = bool(period_settings(period_key).get("include_llm_summary", True))
            data = build_activity_report(period=period_key, include_llm_summary=want_llm)
            out["data"] = data
        if report_path is None:
            report_path = save_activity_report(
                period=period_key,
                fmt="pdf" if attach_pdf else "html",
                data=data,
            )
        report_path = _Path(report_path)
        out["path"] = str(report_path)
        out["file"] = report_path.name

        if not recipients:
            print(f"[MAIL] aucun destinataire ({kind}) — rapport archivé, envoi ignoré")
            return out

        body = _build_period_mail_body(data, title)
        attachments = None
        if report_path.exists():
            subtype = "pdf" if report_path.suffix.lower() == ".pdf" else "html"
            attachments = [(report_path.name, report_path.read_bytes(), subtype)]
        p = data["meta"]["period"]
        if period_key == "daily":
            subject = f"[NAICA] Rapport journalier — {p.get('end')}"
        elif period_key == "monthly":
            subject = f"[NAICA] Rapport mensuel — {p.get('year')}-{p.get('month_number'):02d}"
        else:
            subject = f"[NAICA] Rapport hebdomadaire S{p.get('week_number')} — Activité & analyses"
        out["ok"] = _send_smtp(subject, body, recipients, settings, attachments)
        return out
    except Exception as e:
        print(f"[MAIL] period report ({period}) failed: {e}")
        return out


def send_weekly_report() -> bool:
    return bool(send_period_report("weekly", attach_pdf=True).get("ok"))


def send_monthly_report() -> bool:
    return bool(send_period_report("monthly", attach_pdf=True).get("ok"))


def open_glpi_ticket_for_report(
    period: str = "weekly",
    report_path: Optional[Any] = None,
    data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Ouvre un ticket GLPI en envoyant un e-mail au collector helpdesk (mail→ticket).

    Configuration (settings.yaml) :
      notifications.glpi.enabled: true
      notifications.glpi.ticket_email: <adresse du collecteur>  (ou env NAICA_GLPI_TICKET_EMAIL)
    """
    from pathlib import Path as _Path

    settings = load_settings().raw()
    glpi = (settings.get("notifications") or {}).get("glpi") or {}
    mail_cfg = (settings.get("notifications") or {}).get("mail") or {}

    # Adresse du collecteur GLPI : AUCUN repli de production ni sur l'expéditeur (voir operational/tickets.resolve_recipient)
    from naica.operational.tickets import resolve_recipient, TicketConfigError
    try:
        ticket_to, _src = resolve_recipient(None, settings)
    except TicketConfigError as e:
        return {"ok": False, "error": e.message}
    if not ticket_to:
        return {"ok": False, "error": "Aucun destinataire de ticket configuré (NAICA_GLPI_TICKET_EMAIL, "
                                      "ticketing.recipient ou notifications.glpi.ticket_email)."}
    enabled = glpi.get("enabled", True)
    if not enabled:
        return {"ok": False, "error": "Création de tickets GLPI désactivée (notifications.glpi.enabled)"}

    try:
        from naica.reports.weekly_activity import (
            build_activity_report, save_activity_report, resolve_period,
        )
        period_key, _d, title, label, _s = resolve_period(period)
        if data is None:
            data = build_activity_report(period=period_key, include_llm_summary=False)
        if report_path is None:
            report_path = save_activity_report(period=period_key, fmt="pdf", include_llm_summary=False)
        report_path = _Path(report_path)

        k = data["kpis"]
        p = data["meta"]["period"]
        prios = "\n".join(f"  - {x}" for x in (data.get("priorities") or [])[:5])
        # Corps structuré pour le collector GLPI (catégorie / urgence lisibles)
        body = (
            f"Ticket généré automatiquement par NAICA\n"
            f"Type          : Rapport {label}\n"
            f"Période       : {p.get('start')} → {p.get('end')}\n"
            f"Généré le     : {data['meta'].get('generated_at')}\n"
            f"Organisation  : {settings.get('organization', 'NAICA')} — DSI / Réseau\n\n"
            f"Indicateurs\n"
            f"  Score moyen      : {k.get('score_moyen')}/100\n"
            f"  Équipements      : {k.get('equipements')} "
            f"({k.get('joignables')} joignables, {k.get('hors_ligne')} hors ligne, "
            f"{k.get('console_fermee', 0)} console fermée)\n"
            f"  Nouvelles NC     : {k.get('nouvelles_nc_semaine')}\n"
            f"  Alertes          : {k.get('alertes_semaine')}\n"
            f"  Dérives config   : {k.get('derives_semaine')}\n"
            f"  CVE (période)    : {k.get('nouvelles_cve_semaine')}\n\n"
            f"Actions prioritaires\n{prios or '  (aucune)'}\n\n"
            f"Le rapport détaillé est en pièce jointe.\n"
            f"-- NAICA | {settings.get('organization', 'NAICA')}\n"
        )
        if period_key == "daily":
            subject = f"[NAICA][GLPI] Rapport journalier réseau — {p.get('end')}"
        elif period_key == "monthly":
            subject = (
                f"[NAICA][GLPI] Rapport mensuel réseau — "
                f"{p.get('year')}-{int(p.get('month_number') or 0):02d}"
            )
        else:
            subject = f"[NAICA][GLPI] Rapport hebdomadaire réseau — S{p.get('week_number')}"

        attachments = None
        if report_path.exists():
            subtype = "pdf" if report_path.suffix.lower() == ".pdf" else "html"
            attachments = [(report_path.name, report_path.read_bytes(), subtype)]

        ok = _send_smtp(subject, body, [ticket_to], settings, attachments)
        return {
            "ok": ok,
            "ticket_email": ticket_to,
            "subject": subject,
            "file": report_path.name if report_path.exists() else None,
            "error": None if ok else "Échec d'envoi SMTP vers le helpdesk GLPI",
        }
    except Exception as e:
        print(f"[GLPI] open ticket failed: {e}")
        return {"ok": False, "error": str(e)}


def _markdown_to_pdf(markdown_text: str) -> Optional[bytes]:
    """Convertit un rapport Markdown en PDF (réutilise le rendu xhtml2pdf)."""
    try:
        import markdown as _md
        from naica.reports.renderer import render_weekly_pdf
        body_html = _md.markdown(markdown_text or "", extensions=["tables", "fenced_code", "sane_lists"])
        html = (
            "<html><head><meta charset='utf-8'><style>"
            "body{font-family:Helvetica,Arial,sans-serif;font-size:10pt;color:#1a1a2e;}"
            "h1{font-size:17pt;color:#2b6fd0;border-bottom:2px solid #2b6fd0;}"
            "h2{font-size:13pt;color:#2b6fd0;margin-top:14px;}"
            "table{border-collapse:collapse;width:100%;margin:6px 0;}"
            "th,td{border:1px solid #bbb;padding:3px 6px;font-size:8.5pt;text-align:left;}"
            "th{background:#eef3fb;} pre{background:#f4f6f8;border:1px solid #ddd;padding:7px;font-family:Courier;font-size:8pt;}"
            "</style></head><body>"
            "<p style='color:#888;font-size:8pt;'>NAICA — Network AI &amp; Operations Agent</p>"
            f"{body_html}</body></html>"
        )
        return render_weekly_pdf(html)
    except Exception as e:
        print(f"[MAIL] rendu PDF audit échoué: {e}")
        return None


def send_audit_pdf(title: str, markdown_text: str, ai_generated: bool = False) -> bool:
    """Envoie un rapport d'audit (Markdown) en PDF par e-mail aux destinataires.

    `ai_generated` : le contenu a été rédigé par un LLM — le corps du message le dit explicitement
    (le bandeau figure aussi dans le PDF/texte lui-même)."""
    settings = load_settings().raw()
    recipients = _recipients(settings, "all")
    if not recipients:
        return False
    pdf = _markdown_to_pdf(markdown_text)
    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    from naica.ai_meta import AI_DISCLAIMER
    ai_note = f"{AI_DISCLAIMER}.\n\n" if ai_generated else ""
    body = (f"Bonjour,\n\nVeuillez trouver ci-joint le rapport NAICA « {title} » "
            f"généré le {datetime.now().strftime('%Y-%m-%d %H:%M')}.\n\n{ai_note}"
            f"{'(PDF en pièce jointe.)' if pdf else '(Génération PDF indisponible — rapport ci-dessous.)'}\n\n"
            f"-- NAICA | {settings.get('organization', 'NAICA')}")
    if not pdf:
        body += "\n\n" + (markdown_text or "")[:6000]
    attachments = [(f"NAICA_{title.replace(' ', '_')}_{stamp}.pdf", pdf, "pdf")] if pdf else None
    return _send_smtp(f"[NAICA] {title} — {datetime.now().strftime('%Y-%m-%d')}", body, recipients, settings, attachments)


# `send_line_down_alert` (courriel sur statut brut de sonde) a été RETIRÉ : la notification WAN suit la transition
# canonique (operational/wan.py -> incident -> politique de notification). Voir docs/remediation.
