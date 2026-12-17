"""Notification channel validation status (R4). READ-ONLY: it never sends anything.

Per channel (email, glpi; Teams is out of scope by owner decision) one of:
  NOT_CONFIGURED   the settings do not allow a send (no recipient / webhook / helpdesk address)
  MOCK_OK          configured and a mock delivery was audited (SENT_MOCK); proves routing, NOT transport
  LIVE_OK          a REAL delivery was audited as SENT
  LIVE_FAILED      the last real delivery attempt failed
  NOT_VALIDATED    configured but never exercised
Live delivery requires `deployment.external_effects.notifications_live` (or ticketing_live for GLPI) AND an explicit,
documented validation (docs/operations/notification-live-validation.md). Nothing in this module can trigger it.
"""
from typing import Any, Dict, Optional

# Teams : hors périmètre par décision du propriétaire (pas de webhook, pas de besoin) — retiré du suivi de validation.
CHANNELS = ("email", "glpi")
_AUDIT_CHANNEL = {"email": "mail", "teams": "teams"}


def _configured(channel: str, settings: Dict[str, Any]) -> Dict[str, Any]:
    n = settings.get("notifications") or {}
    if channel == "email":
        mail = n.get("mail") or {}
        recipients = mail.get("recipients_critical") or mail.get("recipients_daily") or []
        ok = bool(recipients) and bool(mail.get("smtp_host"))
        return {"configured": ok, "detail": "destinataires + smtp_host" if ok else "destinataire ou smtp_host manquant"}
    if channel == "teams":
        teams = n.get("teams") or {}
        ok = bool(teams.get("enabled")) and bool(teams.get("webhook_url"))
        return {"configured": ok, "detail": "webhook actif" if ok else "webhook absent ou désactivé"}
    t = settings.get("ticketing") or {}
    ok = bool(t.get("enabled")) and bool(t.get("recipient"))
    return {"configured": ok, "detail": "ticketing activé + destinataire GLPI/helpdesk" if ok else "ticketing désactivé ou destinataire absent"}


def channel_report(conn, settings: Dict[str, Any]) -> Dict[str, Any]:
    from naica import deploy_policy as dp
    from naica.database import db
    names = db.list_tables(conn)
    out: Dict[str, Any] = {}
    for ch in CHANNELS:
        cfg = _configured(ch, settings)
        live_flag = dp.external_effect("ticketing_live" if ch == "glpi" else "notifications_live", settings)
        last: Dict[str, Optional[str]] = {"mock": None, "sent": None, "failed": None}
        if ch in _AUDIT_CHANNEL and "notification_audit_log" in names:
            for status, key in (("SENT_MOCK", "mock"), ("SENT", "sent"), ("FAILED", "failed")):
                row = conn.execute("SELECT MAX(sent_at) FROM notification_audit_log WHERE channel=? AND status=?", (_AUDIT_CHANNEL[ch], status)).fetchone()
                last[key] = row[0] if row else None
        elif ch == "glpi" and "operational_tickets" in names:
            def last_ticket(where):
                row = conn.execute("SELECT MAX(COALESCE(sent_at, updated_at)) FROM operational_tickets WHERE " + where).fetchone()
                return row[0] if row else None
            last["mock"] = last_ticket("delivery_state='SENT' AND delivery_mode='mock'")
            last["sent"] = last_ticket("delivery_state='SENT' AND COALESCE(delivery_mode,'')!='mock'")
            last["failed"] = last_ticket("delivery_state='FAILED' AND COALESCE(delivery_mode,'')!='mock'")
        if not cfg["configured"]:
            status = "NOT_CONFIGURED"
        elif last["failed"] and (not last["sent"] or last["failed"] > last["sent"]):
            status = "LIVE_FAILED"
        elif last["sent"]:
            status = "LIVE_OK"
        elif last["mock"]:
            status = "MOCK_OK"
        else:
            status = "NOT_VALIDATED"
        out[ch] = {"status": status, "configured": cfg["configured"], "config_detail": cfg["detail"], "live_enabled": live_flag,
                   "last_mock_ok": last["mock"], "last_live_ok": last["sent"], "last_live_failure": last["failed"]}
    return {"channels": out, "live_validation": "NOT_VALIDATED" if not any(c["status"] == "LIVE_OK" for c in out.values()) else "PARTIAL",
            "note": "Lecture seule. La validation réelle exige une autorisation explicite (docs/operations/notification-live-validation.md)."}
