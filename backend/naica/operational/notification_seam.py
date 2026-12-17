"""
Frontière de notification (RC2 Phase 1) — SANS moteur de politique.

Les transitions canoniques (alertes/incidents) sont des événements outbox. Ce module expose le point
d'accrochage PROPRE par lequel un futur moteur de notification s'abonnera :

    AlertOpened · AlertReopened · AlertResolved · IncidentOpened · IncidentUpdated · IncidentResolved

Aucune politique de routage, aucun canal, aucune règle d'escalade ici : `subscribe()` enregistre des
gestionnaires ; le consommateur `notification_seam` du worker les appelle de façon IDEMPOTENTE
(le registre `assurance_processed_events` du worker garantit « au plus une fois par événement et par
consommateur »). Sans abonné, l'événement est consommé sans effet.
"""

from typing import Any, Callable, Dict, List, Tuple

from naica.events.worker import EventConsumer

SEAM_EVENT_TYPES: Tuple[str, ...] = (
    "AlertOpened", "AlertReopened", "AlertResolved",
    "IncidentOpened", "IncidentUpdated", "IncidentResolved",
)
CONSUMER_NAME = "notification_seam"

# Un abonné reçoit l'événement (dict) et, s'il déclare un 2e paramètre, la connexion du worker (pour persister dans la
# même unité de travail). Il LÈVE pour demander un retry (backoff puis DLQ par le worker outbox).
Handler = Callable[..., None]
_handlers: List[Tuple[Tuple[str, ...], Handler]] = []


def subscribe(handler: Handler, event_types: Tuple[str, ...] = SEAM_EVENT_TYPES) -> None:
    for et in event_types:
        if et not in SEAM_EVENT_TYPES:
            raise ValueError(f"{et!r} n'est pas un événement de la frontière de notification")
    _handlers.append((tuple(event_types), handler))


def clear_subscribers() -> None:
    _handlers.clear()


def _dispatch(conn, event) -> Dict[str, Any]:
    ev = {"event_id": event.event_id, "event_type": event.event_type, "aggregate_id": event.aggregate_id,
          "site": event.site, "occurred_at": event.occurred_at, "payload": dict(event.payload)}
    n = 0
    import inspect
    for types, h in list(_handlers):
        if event.event_type in types:
            try:
                two = len(inspect.signature(h).parameters) >= 2
            except (TypeError, ValueError):
                two = False
            h(ev, conn) if two else h(ev)
            n += 1
    return {"dispatched": n}


def make_consumer() -> EventConsumer:
    return EventConsumer(name=CONSUMER_NAME, handler=_dispatch, subscribed_event_types=SEAM_EVENT_TYPES,
                         enforce_aggregate_ordering=False)
