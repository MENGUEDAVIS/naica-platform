"""
NAICA Microsoft Teams Notifier (Incoming Webhook + Adaptive Cards)
"""

import json
import requests
from typing import Dict, Any, Optional

from config.loader import load_settings
from naica.database import db


def _teams_allowed(settings: Dict[str, Any]) -> bool:
    from naica import deploy_policy
    return deploy_policy.teams_allowed(settings)


def _build_card(alert: Dict[str, Any], device: Optional[Dict] = None) -> Dict[str, Any]:
    dev = device or {}
    if alert.get("device_id") and not dev:
        dev = db.get_device(alert["device_id"]) or {}
    if not dev:  # alerte canonique : l'équipement est identifié par son nom d'hôte
        host = alert.get("device_hostname") or alert.get("hostname")
        dev = (db.get_device_by_hostname(host) if host else None) or ({"hostname": host} if host else {})
    dev = {**dev, "site": dev.get("site") or alert.get("site", "")}

    facts = [
        {"title": "Équipement", "value": f"{dev.get('hostname') or 'non renseigné'}" + (f" ({dev['ip']})" if dev.get('ip') else "")},
        {"title": "Site", "value": dev.get("site", "")},
        {"title": "Problème", "value": alert.get("title", "")},
        {"title": "Score", "value": (f"{alert['score']}/100" if alert.get('score') is not None else "non calculé")},
        {"title": "Heure", "value": str(alert.get("created_at", ""))[:19]},
    ]

    card = {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "type": "AdaptiveCard",
                "body": [
                    {
                        "type": "TextBlock",
                        "text": f"{'🔴' if alert.get('severity')=='CRITIQUE' else '🟠'} NAICA — Alerte {alert.get('severity')}",
                        "weight": "Bolder",
                        "color": "Attention" if alert.get("severity") == "CRITIQUE" else "Warning",
                    },
                    {"type": "FactSet", "facts": facts},
                    {
                        "type": "TextBlock",
                        "text": f"Remédiation : {alert.get('remediation', 'Voir détails')}",
                        "wrap": True,
                    },
                ],
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.2",
            },
        }],
    }
    return card


def send_teams_alert(alert: Dict[str, Any]) -> bool:
    settings = load_settings().raw()
    if not _teams_allowed(settings):
        return False        # profil de déploiement : aucun POST Teams sans activation explicite
    teams_cfg = settings.get("notifications", {}).get("teams", {})
    if not teams_cfg.get("enabled"):
        return False
    url = teams_cfg.get("webhook_url")
    if not url:
        print("[TEAMS] webhook_url not set")
        return False

    min_sev = teams_cfg.get("min_severity", "HAUTE")
    sev_order = {"CRITIQUE": 3, "HAUTE": 2, "MOYENNE": 1}
    if sev_order.get(alert.get("severity"), 0) < sev_order.get(min_sev, 2):
        return False

    card = _build_card(alert)
    try:
        r = requests.post(url, json=card, timeout=10)
        r.raise_for_status()
        if alert.get("id"):
            db.mark_alert_notified(alert["id"], teams=True)
        return True
    except Exception as e:
        print(f"[TEAMS] Send failed: {e}")
        return False


def send_line_weather_card(report: Dict[str, Any]) -> bool:
    """Send the WAN line-weather report as an Adaptive Card."""
    settings = load_settings().raw()
    if not _teams_allowed(settings):
        return False        # profil de déploiement : aucun POST Teams sans activation explicite
    teams_cfg = settings.get("notifications", {}).get("teams", {})
    url = teams_cfg.get("webhook_url")
    if not url or not teams_cfg.get("enabled"):
        return False

    counts = report.get("counts", {})
    body = [
        {"type": "TextBlock", "text": "🌐 NAICA — Météo des liens WAN", "weight": "Bolder", "size": "Medium"},
        {"type": "TextBlock", "text": f"Généré le {report.get('generated_at','')}", "isSubtle": True, "spacing": "None"},
        {"type": "FactSet", "facts": [
            {"title": "☀️ Opérationnels", "value": str(counts.get("UP", 0))},
            {"title": "🌧️ Perturbés", "value": str(counts.get("DEGRADED", 0))},
            {"title": "⛈️ En panne", "value": str(counts.get("DOWN", 0))},
        ]},
    ]

    # Liste des liens problématiques
    problems = [l for l in report.get("links", []) if l["status"] != "UP"]
    if problems:
        lines = "\n".join(f"{l['emoji']} {l['node']} ({l.get('ip','')}) — {l['label']}" for l in problems[:15])
        body.append({"type": "TextBlock", "text": lines, "wrap": True})

    if report.get("ai_summary"):
        body.append({"type": "TextBlock", "text": "**Synthèse générée par IA — informative, non autoritaire :** " + report["ai_summary"], "wrap": True})

    card = {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "type": "AdaptiveCard",
                "body": body,
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.2",
            },
        }],
    }
    try:
        r = requests.post(url, json=card, timeout=10)
        r.raise_for_status()
        return True
    except Exception as e:
        print(f"[TEAMS] Line weather send failed: {e}")
        return False


def send_teams_summary(title: str, lines: list[str]) -> bool:
    """Send a simple text summary (for daily grouped)."""
    settings = load_settings().raw()
    if not _teams_allowed(settings):
        return False        # profil de déploiement : aucun POST Teams sans activation explicite
    teams_cfg = settings.get("notifications", {}).get("teams", {})
    url = teams_cfg.get("webhook_url")
    if not url or not teams_cfg.get("enabled"):
        return False

    text = "\n".join(lines[:20])
    payload = {"text": f"**{title}**\n\n{text}"}
    try:
        requests.post(url, json=payload, timeout=8)
        return True
    except Exception:
        return False
