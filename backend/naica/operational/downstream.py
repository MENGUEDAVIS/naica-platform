"""
Câblage AVAL du flux canonique : Incident / Alerte -> Notification -> Ticket -> Rétablissement.

Quatre consommateurs du worker outbox (idempotence, ordre, retry/backoff, DLQ déjà fournis par le worker) :

  notification_seam   événements Alert*/Incident* -> politiques de notification (abonné par défaut ci-dessous)
  ticket_auto_policy  IncidentOpened / IncidentUpdated(REOPENED) -> politique de ticket AUTOMATIQUE (désactivée par défaut)
  ticket_lifecycle    AlertResolved / IncidentResolved -> tickets RESOLVED_LOCALLY (état local, GLPI non modifié)
  ticket_delivery     TicketDeliveryRequested -> livraison du courriel (retry borné)

Chaque consommateur commence par `conn.commit()` : il ne détient aucun verrou d'écriture du worker pendant qu'il
écrit via ses propres connexions, et ses écritures d'audit d'échec survivent au `rollback` du worker quand il lève
pour demander un retry.
"""

import logging
from typing import Any, Dict, Optional

from naica.events.worker import EventConsumer
from naica.operational import notification_seam as seam

log = logging.getLogger("naica.downstream")


def load_event_object(ev: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Objet canonique (alerte ou incident) d'un événement, avec le fournisseur STRUCTURÉ pour le filtrage."""
    from naica.operational import queries
    et, agg = ev["event_type"], ev["aggregate_id"]
    if et.startswith("Incident"):
        from naica.operational.service import get_incident_by_id
        inc = get_incident_by_id(agg)
        if not inc:
            return None
        alerts = queries.get_alerts_by_ids([a if isinstance(a, str) else a.get("id") for a in inc.get("alerts") or []])
        obj = dict(inc)
        obj["providers"] = sorted({a["provider"] for a in alerts if a.get("provider") and a["provider"] != "unknown"})
        obj["finding_type"] = None
        obj["description"] = inc.get("correlation_reason") or inc.get("title")
        obj["first_seen"] = inc.get("created_at")
        return obj
    a = queries.get_alert(agg)
    return a


def notification_subscriber(ev: Dict[str, Any], conn) -> None:
    from naica.notify.policy_engine import NotificationDeliveryError, dispatch_operational_alert_notification
    conn.commit()
    obj = load_event_object(ev)
    if obj is None:
        return
    res = dispatch_operational_alert_notification(obj, event_type=ev["event_type"], event_id=ev["event_id"], conn=conn)
    conn.commit()
    if res.get("retry_needed"):
        raise NotificationDeliveryError(f"livraison de notification en échec ({ev['event_type']} {ev['aggregate_id']})")


def ensure_default_subscribers() -> None:
    if not any(h is notification_subscriber for _t, h in seam._handlers):
        seam.subscribe(notification_subscriber)


def _lifecycle_handler(conn, event):
    conn.commit()
    from naica.operational import tickets
    kind = "incident" if event.event_type == "IncidentResolved" else "alert"
    return {"tickets_resolved_locally": tickets.resolve_locally(kind, event.aggregate_id)}


def _auto_policy_handler(conn, event):
    conn.commit()
    if event.event_type == "IncidentUpdated" and (event.payload or {}).get("action") != "REOPENED":
        return {"skipped": "mise à jour sans ré-ouverture"}
    from naica.operational import tickets
    try:
        return tickets.auto_create_for_incident(event.aggregate_id, event.event_type)
    except tickets.TicketConfigError as e:  # destinataire absent : audité, pas de retry (erreur de configuration)
        log.warning("ticket automatique impossible : %s", e.code)
        return {"created": False, "reason": e.code}


def _delivery_handler(conn, event):
    conn.commit()
    from naica.operational import tickets
    res = tickets.deliver_ticket(event.aggregate_id, trigger="worker")
    if res["attempted"] and not res["ok"]:
        raise tickets.TicketDeliveryError(f"livraison du ticket {event.aggregate_id} en échec : {res['reason']}")
    return {"attempted": res["attempted"], "ok": res["ok"], "reason": res["reason"]}


def register_downstream(worker) -> None:
    """Enregistre les consommateurs aval sur un worker outbox (le runtime et les tests utilisent la même fonction)."""
    ensure_default_subscribers()
    worker.register_consumer(seam.make_consumer())
    worker.register_consumer(EventConsumer("ticket_lifecycle", _lifecycle_handler,
                                           ("AlertResolved", "IncidentResolved"), False))
    worker.register_consumer(EventConsumer("ticket_auto_policy", _auto_policy_handler,
                                           ("IncidentOpened", "IncidentUpdated"), False))
    worker.register_consumer(EventConsumer("ticket_delivery", _delivery_handler,
                                           ("TicketDeliveryRequested",), False))
