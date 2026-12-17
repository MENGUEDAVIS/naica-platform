"""
Moteur de politiques de notification — branché sur les transitions CANONIQUES (RC2 convergence aval).

Entrée : événements outbox `AlertOpened`, `AlertReopened`, `AlertResolved`, `IncidentOpened`, `IncidentUpdated`,
`IncidentResolved` (via la frontière `notification_seam`, abonné par `operational/downstream.py`). Aucune
notification n'est plus émise à partir de l'état brut d'une sonde ni d'une interrogation périodique.

Politique (table `notification_policies`, migrée) : périmètre (`finding_type`, `severity`, `site`, `provider`,
`fleet`), sévérité minimale, canaux, événements concernés (`events_json`), fenêtre de déduplication, heures de silence.
Types WAN : `wan_link` (canonique) ; `wan_state` reste accepté comme alias historique. Les incidents sont mappés sur
leur type de constat (kind `wan_*` -> `wan_link` ; `core_down`/`site_isolated`/… -> `reachability`).
Le filtre `provider` lit le champ STRUCTURÉ `provider` / `providers` (jamais le titre).

Déduplication PERSISTÉE : clé = (entité, événement, canal) dans `notification_audit_log` (statut SENT*) sur la fenêtre
de la politique — survit au redémarrage. Les échecs sont audités (`FAILED`) et déclenchent le retry/backoff du
worker outbox (borné, puis DLQ) ; un canal non configuré est audité `SKIPPED_UNCONFIGURED` sans retry.

Mode de livraison : `mock` UNIQUEMENT par déploiement (env NAICA_NOTIFICATIONS_DELIVERY ou
notifications.delivery_mode) ou paramètre interne de test — jamais par une requête utilisateur.
Sous pytest, aucun envoi réel n'est possible.
"""

import json
import os
import sqlite3
from datetime import datetime, time as dtime
from typing import Any, Dict, List, Optional, Tuple

from config.loader import load_settings
from naica.database import db


class NotificationDeliveryError(Exception):
    """Échec de livraison transitoire : le worker outbox réessaie (backoff) puis place en DLQ."""


WAN_TYPES = ("wan_link", "wan_state")
INCIDENT_EVENTS = ("IncidentOpened", "IncidentUpdated", "IncidentResolved")
ALERT_EVENTS = ("AlertOpened", "AlertReopened", "AlertResolved")

DEFAULT_POLICIES = [
    {
        "id": "pol_wan_critical", "name": "Coupure Liens WAN / Fournisseurs",
        "scope_type": "finding_type", "scope_value": "wan_link", "min_severity": "HAUTE",
        "channels": ["mail", "teams"], "dedup_window_minutes": 30, "allow_quiet_hours_override": True, "active": True,
        "events": ["IncidentOpened", "IncidentResolved"],
    },
    {
        "id": "pol_campus_isolation", "name": "Isolement de Site / Cœur de Réseau",
        "scope_type": "finding_type", "scope_value": "reachability", "min_severity": "CRITICAL",
        "channels": ["mail", "teams"], "dedup_window_minutes": 15, "allow_quiet_hours_override": True, "active": True,
        "events": ["IncidentOpened", "IncidentResolved"],
    },
    {
        "id": "pol_critical_security", "name": "Vulnérabilités & Écarts Critiques",
        "scope_type": "severity", "scope_value": "CRITICAL", "min_severity": "CRITICAL",
        "channels": ["mail"], "dedup_window_minutes": 60, "allow_quiet_hours_override": False, "active": True,
        "events": ["AlertOpened", "AlertReopened"],
    },
]


class NotificationSchemaNotReady(RuntimeError):
    pass


def ensure_notification_tables(conn: sqlite3.Connection) -> None:
    """Readiness assertion only; versioned startup migrations own schema/seeds."""
    required = {
        "notification_policies": {"id", "events_json", "provider", "site"},
        "notification_audit_log": {"id", "event_type", "event_id"},
    }
    from naica.database import db
    for table, columns in required.items():
        actual = db.table_columns(conn, table)
        if not columns.issubset(actual):
            raise NotificationSchemaNotReady("DATABASE_SCHEMA_NOT_READY")


def is_in_quiet_hours(now: Optional[datetime] = None) -> bool:
    """Heures de silence (22h00 -> 06h00)."""
    current_time = (now or datetime.now()).time()
    return dtime(22, 0) <= current_time or current_time <= dtime(6, 0)


def _severity_rank(sev: str) -> int:
    return {"CRITICAL": 4, "CRITIQUE": 4, "HAUTE": 3, "HIGH": 3, "MOYENNE": 2, "MEDIUM": 2,
            "BASSE": 1, "LOW": 1, "INFO": 0}.get((sev or "").upper(), 0)


def _effective_type(obj: Dict[str, Any]) -> str:
    f = str(obj.get("finding_type") or obj.get("kind") or "").lower()
    if f.startswith("wan"):
        return "wan_link"
    if f in ("core_down", "site_isolated", "access_down", "mgt_unreachable", "device_down"):
        return "reachability"
    return f


def _providers_of(obj: Dict[str, Any]) -> List[str]:
    provs = [p for p in (obj.get("providers") or []) if p]
    if obj.get("provider"):
        provs.append(obj["provider"])
    return sorted({str(p).lower() for p in provs if str(p).lower() != "unknown"})


def _is_alert_event(event_type: Optional[str]) -> bool:
    return bool(event_type) and event_type.startswith("Alert")


def evaluate_notification_policy(
    alert_or_incident: Dict[str, Any],
    conn: Optional[sqlite3.Connection] = None,
    now: Optional[datetime] = None,
    event_type: Optional[str] = None,
) -> Tuple[bool, List[str], Optional[str]]:
    """(doit_notifier, canaux restants, raison). Avec `event_type`, seules les politiques qui l'incluent s'appliquent."""
    now_dt = now or datetime.now()
    obj = alert_or_incident
    sev = obj.get("operational_priority") or obj.get("severity") or "MOYENNE"
    f_type = _effective_type(obj)
    site = str(obj.get("site") or "").lower()
    provs = _providers_of(obj)
    entity_id = str(obj.get("id"))

    def _eval(c: sqlite3.Connection):
        ensure_notification_tables(c)
        cur = c.cursor()
        cur.execute("SELECT id, name, scope_type, scope_value, min_severity, channels_json, dedup_window_minutes, "
                    "allow_quiet_hours_override, events_json, provider, site FROM notification_policies WHERE active = 1")
        policies = cur.fetchall()
        matched: Dict[str, int] = {}  # canal -> fenêtre de déduplication (min)
        matched_name = None
        bypass_quiet = False
        for (_pid, p_name, sc_type, sc_val, min_sev, chan_json, dedup_min, allow_override,
             events_json, p_provider, p_site) in policies:
            if _severity_rank(sev) < _severity_rank(min_sev):
                continue
            if event_type and events_json and event_type not in json.loads(events_json):
                continue
            if p_provider and p_provider.lower() not in provs:
                continue
            if p_site and p_site.lower() != site:
                continue
            sv = str(sc_val or "")
            if sc_type == "finding_type":
                eff = "wan_link" if sv.lower() in WAN_TYPES else sv.lower()
                ok = eff == f_type
            elif sc_type == "severity":
                # les alertes WAN / de joignabilité sont notifiées via leur INCIDENT : pas de double courriel
                ok = _severity_rank(sev) >= _severity_rank(sv) and not (
                    _is_alert_event(event_type) and f_type in ("wan_link", "reachability"))
            elif sc_type == "site":
                ok = sv.lower() == site
            elif sc_type == "provider":
                ok = sv.lower() in provs
            elif sc_type == "fleet":
                ok = True
            else:
                ok = False
            if not ok:
                continue
            matched_name = p_name
            bypass_quiet = bypass_quiet or bool(allow_override)
            for ch in json.loads(chan_json):
                matched[ch] = max(matched.get(ch, 0), int(dedup_min or 0))
        if not matched:
            return False, [], "Aucune politique de notification correspondante"

        remaining: List[str] = []
        for ch, win in matched.items():
            cutoff = datetime.fromtimestamp(now_dt.timestamp() - win * 60).strftime("%Y-%m-%d %H:%M:%S")
            q = ("SELECT COUNT(*) FROM notification_audit_log WHERE entity_id = ? AND channel = ? "
                 "AND status LIKE 'SENT%' AND sent_at >= ?")
            args: List[Any] = [entity_id, ch, cutoff]
            if event_type:
                q += " AND event_type = ?"
                args.append(event_type)
            if cur.execute(q, args).fetchone()[0] == 0:
                remaining.append(ch)
        if not remaining:
            return False, [], f"Dédupliqué (déjà notifié dans les {max(matched.values())} min)"
        if is_in_quiet_hours(now_dt) and not bypass_quiet and _severity_rank(sev) < 4:
            return False, [], "Heures de silence actives (notification non-critique différée)"
        return True, sorted(remaining), f"Éligible par politique '{matched_name}'"

    if conn is not None:
        return _eval(conn)
    with db.get_conn() as c:
        return _eval(c)


def log_notification_audit(
    entity_id: str, notification_type: str, channel: str, recipient: str, subject: str, status: str,
    error_message: Optional[str] = None, conn: Optional[sqlite3.Connection] = None, now: Optional[datetime] = None,
    event_type: Optional[str] = None, event_id: Optional[str] = None,
) -> None:
    now_str = (now or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")

    def _do(c: sqlite3.Connection):
        ensure_notification_tables(c)
        c.execute(
            """INSERT INTO notification_audit_log
               (notification_type, entity_id, channel, recipient, subject, status, error_message, sent_at, event_type, event_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (notification_type, entity_id, channel, recipient, subject, status, error_message, now_str, event_type, event_id))
        c.commit()

    if conn is not None:
        _do(conn)
    else:
        with db.get_conn() as c:
            _do(c)


def delivery_mode() -> str:
    """`live` UNIQUEMENT si `deployment.external_effects.notifications_live: true` ET que l'environnement ne force pas
    `mock`. L'absence de variable d'environnement ne suffit jamais à déclencher une notification réelle."""
    from naica import deploy_policy as dp
    raw = load_settings().raw()
    mode = (os.environ.get("NAICA_NOTIFICATIONS_DELIVERY")
            or (raw.get("notifications") or {}).get("delivery_mode") or "live").strip().lower()
    if mode == "mock" or not dp.external_effect("notifications_live", raw):
        return "mock"
    return "live"


_EVENT_FR = {"AlertOpened": "Alerte ouverte", "AlertReopened": "Alerte rouverte", "AlertResolved": "Alerte résolue",
             "IncidentOpened": "Incident ouvert", "IncidentUpdated": "Incident mis à jour",
             "IncidentResolved": "Incident résolu"}


def build_notification(obj: Dict[str, Any], event_type: Optional[str]) -> Tuple[str, str]:
    """Sujet + corps à partir des CHAMPS CANONIQUES (aucun champ historique requis, aucun « ? »/« N/A »)."""
    sev = obj.get("operational_priority") or obj.get("severity") or "MOYENNE"
    site = obj.get("site") or "Flotte"
    ev = _EVENT_FR.get(event_type or "", "Notification")
    kind = "incident" if str(obj.get("id", "")).startswith("INC-") else "alerte"
    subject = f"[NAICA Opérations] {ev} — {sev} — {site} — {obj.get('title') or 'Sans titre'}"
    provs = sorted({p for p in (obj.get("providers") or []) if p} | ({obj["provider"]} if obj.get("provider") else set()))
    lines = [
        f"{ev} ({kind} {obj.get('id')})",
        f"Site              : {site}",
        f"Priorité          : {sev}",
        f"Constat           : {obj.get('title') or 'non renseigné'}",
        f"Détail            : {obj.get('description') or obj.get('correlation_reason') or 'non renseigné'}",
    ]
    if obj.get("device_hostname") or obj.get("primary_device"):
        lines.append(f"Équipement        : {obj.get('device_hostname') or obj.get('primary_device')}")
    if provs:
        lines.append(f"Fournisseur(s)    : {', '.join(provs)}"
                     + (f" (source : {obj['provider_source']})" if obj.get("provider_source") else ""))
    if obj.get("first_seen") or obj.get("created_at"):
        lines.append(f"Première détection: {obj.get('first_seen') or obj.get('created_at')}")
    if obj.get("correlation_state"):
        lines.append(f"Corrélation       : {obj['correlation_state']} (cause racine : "
                     f"{obj.get('root_cause') or 'non confirmée'})")
    lines += ["", "-- NAICA | notification issue d'une transition canonique (aucune cause n'est affirmée sans preuve)"]
    return subject, "\n".join(lines) + "\n"


def _send(channel: str, subject: str, body: str, settings: Dict[str, Any]) -> Tuple[str, str, str]:
    """(statut, destinataire, motif). Statuts : SENT | FAILED | SKIPPED_UNCONFIGURED. Aucun envoi réel sous pytest."""
    if channel == "mail":
        recipients = (settings.get("notifications", {}).get("mail", {}) or {}).get("recipients_critical") or \
                     (settings.get("notifications", {}).get("mail", {}) or {}).get("recipients_daily") or []
        if not recipients:
            return "SKIPPED_UNCONFIGURED", "", "Aucun destinataire (notifications.mail.recipients_critical)"
        if "PYTEST_CURRENT_TEST" in os.environ:
            return "FAILED", ",".join(recipients), "Envoi réel interdit dans l'environnement de test"
        from naica.notify.mail_notifier import _send_smtp
        try:
            ok = _send_smtp(subject, body, list(recipients), settings)
        except Exception as e:  # noqa: BLE001
            return "FAILED", ",".join(recipients), f"Erreur d'envoi ({type(e).__name__})"
        return ("SENT", ",".join(recipients), "") if ok else ("FAILED", ",".join(recipients), "Échec d'envoi SMTP")
    if channel == "teams":
        t = settings.get("notifications", {}).get("teams", {}) or {}
        if not t.get("enabled") or not t.get("webhook_url"):
            return "SKIPPED_UNCONFIGURED", "webhook_teams", "Teams non configuré"
        if "PYTEST_CURRENT_TEST" in os.environ:
            return "FAILED", "webhook_teams", "Envoi réel interdit dans l'environnement de test"
        from naica.notify.teams_notifier import send_teams_summary
        try:
            ok = send_teams_summary(subject, body.splitlines()[:8])
        except Exception as e:  # noqa: BLE001
            return "FAILED", "webhook_teams", f"Erreur d'envoi ({type(e).__name__})"
        return ("SENT", "webhook_teams", "") if ok else ("FAILED", "webhook_teams", "Échec webhook Teams")
    return "SKIPPED_UNCONFIGURED", "", f"Canal inconnu : {channel}"


def dispatch_operational_alert_notification(
    alert: Dict[str, Any],
    mock_mode: Optional[bool] = None,
    conn: Optional[sqlite3.Connection] = None,
    now: Optional[datetime] = None,
    event_type: Optional[str] = None,
    event_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Évalue les politiques et expédie la notification d'une alerte OU d'un incident canonique.

    `mock_mode=None` -> réglage de déploiement (`delivery_mode()`). Retourne `retry_needed=True` si un canal a échoué
    de façon transitoire (le consommateur lève alors `NotificationDeliveryError` pour le retry du worker)."""
    should_send, channels, reason = evaluate_notification_policy(alert, conn=conn, now=now, event_type=event_type)
    if not should_send:
        return {"dispatched": False, "reason": reason, "channels": [], "retry_needed": False}
    settings = load_settings().raw()
    mock = (delivery_mode() == "mock") if mock_mode is None else bool(mock_mode)
    subject, body = build_notification(alert, event_type)
    entity_id = str(alert.get("id"))
    ntype = "incident" if entity_id.startswith("INC-") else "alert"
    results: Dict[str, str] = {}
    retry = False
    for ch in channels:
        if mock:
            status, recipient, err = "SENT_MOCK", ("mock" if ch == "teams" else "mock"), ""
        else:
            status, recipient, err = _send(ch, subject, body, settings)
        log_notification_audit(entity_id, ntype, ch, recipient or "-", subject, status, err or None,
                               conn=conn, now=now, event_type=event_type, event_id=event_id)
        results[ch] = status
        retry = retry or status == "FAILED"
    return {"dispatched": True, "reason": reason, "channels": channels, "results": results, "retry_needed": retry}
