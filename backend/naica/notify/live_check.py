"""One-shot LIVE delivery validation (R4). Explicit, single recipient, audited, never changes the running configuration.

What it does: sends ONE clearly labelled test message through the real application path (`mail_notifier._send_smtp`) to ONE
recipient the caller names, then records the outcome in `notification_audit_log` (event_type `LiveValidation`) so the channel
report turns LIVE_OK / LIVE_FAILED from evidence.

Guards (hard refusals):
  - `confirm` must be the literal string CONFIRM_LIVE_SEND (an accident cannot satisfy it);
  - exactly one recipient: a list, or an address with separators, is refused: no broadcast from a validation;
  - the deployment flag is raised on an in-memory COPY of the settings for this one call; settings.yaml and the live
    scheduler / alert pipeline are untouched, so normal alerts stay in mock mode.
`smtp_handshake` and `relay_probe` are non-delivering checks (no DATA is ever sent).
"""
import copy
import re
import smtplib
from datetime import datetime
from email.utils import parseaddr
from typing import Any, Callable, Dict, Optional

CONFIRM = "CONFIRM_LIVE_SEND"
TEST_SUBJECT = "[NAICA TEST] Validation de livraison - aucune action requise"
_SINGLE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


class LiveCheckRefused(Exception):
    pass


def configured_sender(settings: Dict[str, Any]) -> str:
    return parseaddr(((settings.get("notifications") or {}).get("mail") or {}).get("from_addr") or "")[1]


def _mail_cfg(settings: Dict[str, Any]) -> Dict[str, Any]:
    return (settings.get("notifications") or {}).get("mail") or {}


def smtp_handshake(settings: Dict[str, Any], timeout: int = 15) -> Dict[str, Any]:
    """EHLO + NOOP + QUIT. Reachability and capabilities only: no MAIL FROM, nothing delivered."""
    cfg = _mail_cfg(settings)
    out: Dict[str, Any] = {"host": cfg.get("smtp_host"), "port": int(cfg.get("smtp_port") or 25), "reachable": False}
    try:
        s = smtplib.SMTP(out["host"], out["port"], timeout=timeout)
        s.ehlo()
        out.update(reachable=True, starttls="starttls" in s.esmtp_features, auth_advertised="auth" in s.esmtp_features,
                   max_size=s.esmtp_features.get("size"))
        s.noop()
        s.quit()
    except Exception as exc:  # noqa: BLE001
        out["error"] = type(exc).__name__
    return out


def relay_probe(settings: Dict[str, Any], recipient: str, timeout: int = 15) -> Dict[str, Any]:
    """MAIL FROM / RCPT TO / RSET with the configured sender. Tells whether the relay would accept; DATA is never sent."""
    cfg, sender = _mail_cfg(settings), configured_sender(settings)
    out: Dict[str, Any] = {"mail_from": None, "rcpt_to": None, "delivered": False}
    try:
        s = smtplib.SMTP(cfg["smtp_host"], int(cfg.get("smtp_port") or 25), timeout=timeout)
        s.ehlo()
        out["mail_from"] = s.mail(sender)[0]
        if out["mail_from"] == 250:
            out["rcpt_to"] = s.rcpt(recipient)[0]
        s.rset()
        s.quit()
    except Exception as exc:  # noqa: BLE001
        out["error"] = type(exc).__name__
    return out


def send_live_test_mail(settings: Dict[str, Any], *, recipient: Any, confirm: Any,
                        sender: Optional[Callable[..., bool]] = None, audit: Optional[Callable[..., None]] = None,
                        now: Optional[datetime] = None) -> Dict[str, Any]:
    if confirm != CONFIRM:
        raise LiveCheckRefused("confirmation_required")
    if not isinstance(recipient, str) or not _SINGLE.match(recipient.strip()):
        raise LiveCheckRefused("exactly_one_recipient_required")          # lists, separators and display names are refused
    recipient = recipient.strip()
    if sender is None:
        from naica.notify.mail_notifier import _send_smtp as sender       # the REAL application path
    if audit is None:
        from naica.notify.policy_engine import log_notification_audit as audit
    stamp = (now or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    scoped = copy.deepcopy(settings)                                       # in-memory copy: the live flag never reaches settings.yaml
    scoped.setdefault("deployment", {}).setdefault("external_effects", {})["notifications_live"] = True
    body = ("Ceci est un message de VALIDATION envoyé par NAICA le %s pour vérifier la chaîne de livraison e-mail.\n"
            "Aucune action n'est requise. Un seul destinataire a reçu ce message.\n" % stamp)
    try:
        ok = bool(sender(TEST_SUBJECT, body, [recipient], scoped))
        status, error = ("SENT", None) if ok else ("FAILED", "L'envoi a été refusé ou a échoué (voir les journaux du serveur)")
    except Exception as exc:  # noqa: BLE001
        status, error = "FAILED", "Erreur d'envoi (%s)" % type(exc).__name__
    audit("live-validation", "validation", "mail", recipient, TEST_SUBJECT, status, error, now=now, event_type="LiveValidation")
    return {"channel": "email", "status": status, "recipient_count": 1, "error": error, "audited": True}
