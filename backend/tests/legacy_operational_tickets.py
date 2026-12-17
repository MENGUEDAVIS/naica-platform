"""FROZEN COPY of naica.operational.tickets at the start of the tickets port - behavioural oracle. DO NOT EDIT.

Tickets Helpdesk (canal GLPI « Mail-to-Ticket ») — cycle de vie LOCAL, livraison fiable, déduplication.

Réalité du canal : NAICA envoie un courriel au collecteur GLPI. Il n'existe AUCUN retour (pas d'API) :
  GLPI_EMAIL_COLLECTOR=true · GLPI_API_INTEGRATION=false · GLPI_EXTERNAL_CLOSURE_SYNC=false.
`external_reference` / `external_status` restent NULL tant qu'un vrai retour n'est pas branché ; la référence
affichée à l'opérateur est la référence LOCALE NAICA (`id`), jamais présentée comme un numéro GLPI.

Deux états séparés :
  - `delivery_state` : PENDING -> SENDING -> SENT | FAILED   (la livraison du courriel)
  - `status`         : OPEN -> RECOVERY_OBSERVED -> RESOLVED_LOCALLY (-> CLOSED)   (cycle de vie LOCAL)

Ordre des opérations (aucun effet de bord avant persistance) :
  1. ligne PENDING + audit + événement outbox `TicketDeliveryRequested`, dans UNE transaction ;
  2. commit ;
  3. tentative d'envoi (CAS PENDING/FAILED -> SENDING, compteur de tentatives, audit) ;
  4. résultat persisté (SENT / FAILED + motif) puis audit.
Un succès SMTP suivi d'un échec de base est impossible à perdre : la ligne SENDING existe déjà et sa tentative est
auditée. Les nouvelles tentatives passent par le worker outbox (retry/backoff/DLQ) : au plus `max_attempts`
tentatives automatiques ; une relance opérateur explicite reste possible.

Déduplication : `dedup_key = <type>:<id>:g<génération>` (la génération = nombre de résolutions déjà auditées de
l'entité) — indépendante de l'horloge ; deux clics = un seul ticket (`created_new=false`).

Destinataire : AUCUN défaut de production dans le code. Précédence :
  env NAICA_GLPI_TICKET_EMAIL  >  ticketing.routing[<fournisseur>]  >  ticketing.recipient
  >  notifications.glpi.ticket_email  >  erreur de configuration (aucun envoi).
Le mode de livraison (`smtp` | `mock`) est un réglage de DÉPLOIEMENT (env NAICA_TICKETING_DELIVERY ou
ticketing.delivery_mode), jamais un champ de requête.
"""

import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Tuple

from naica.database import db

DEFAULT_MAX_ATTEMPTS = 4
SENDING_STALE_SECONDS = 120
_EMAIL = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")
LIFECYCLE_ACTIVE = ("OPEN", "RECOVERY_OBSERVED")


class TicketConfigError(Exception):
    """Configuration de billetterie absente ou invalide (aucun envoi n'est tenté)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class TicketDeliveryError(Exception):
    """Échec de livraison transitoire : déclenche le retry/backoff du worker outbox."""


# ------------------------------------------------------------------ configuration
def _settings() -> Dict[str, Any]:
    try:
        from config.loader import load_settings
        return load_settings().raw()
    except Exception:
        return {}


def ticketing_config(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    st = settings if settings is not None else _settings()
    tk = dict(st.get("ticketing") or {})
    auto = dict(tk.get("auto_create") or {})
    glpi_cfg = (st.get("notifications") or {}).get("glpi") or {}
    glpi_mode = glpi_cfg.get("mode")
    mail_cfg = (st.get("notifications") or {}).get("mail") or {}
    default_mode = glpi_mode if glpi_mode else ("smtp" if mail_cfg.get("smtp_host") else "api_rest")
    mode = (os.environ.get("NAICA_TICKETING_DELIVERY") or tk.get("delivery_mode") or default_mode).strip().lower()
    from naica import deploy_policy as _dp
    if not _dp.external_effect("ticketing_live", st):
        mode = "mock"       # livraison réelle (e-mail GLPI) seulement sur activation explicite du déploiement
    return {
        "enabled": bool(tk.get("enabled", True)),
        "delivery_mode": "mock" if mode == "mock" else ("api_rest" if mode == "api_rest" else "smtp"),
        "max_attempts": int(tk.get("max_attempts", DEFAULT_MAX_ATTEMPTS)),
        "followup_on_resolution": bool(tk.get("followup_on_resolution", False)),
        "console_base_url": (tk.get("console_base_url") or "").rstrip("/"),
        "routing": {str(k).lower(): v for k, v in (tk.get("routing") or {}).items() if v},
        "recipient": tk.get("recipient") or None,
        "glpi_ticket_email": ((st.get("notifications") or {}).get("glpi") or {}).get("ticket_email") or None,
        "auto_create": {
            "enabled": bool(auto.get("enabled", False)),  # JAMAIS activé par défaut
            "allowed_types": list(auto.get("allowed_types") or ["wan_incident"]),
            "allow_candidate": bool(auto.get("allow_candidate", False)),
            "allow_limited_sites": bool(auto.get("allow_limited_sites", False)),
        },
    }


def resolve_recipient(provider: Optional[str] = None, settings: Optional[Dict[str, Any]] = None) -> Tuple[Optional[str], str]:
    """(adresse | None, source). Aucun repli sur une adresse de production ni sur l'expéditeur."""
    cfg = ticketing_config(settings)
    env = (os.environ.get("NAICA_GLPI_TICKET_EMAIL") or "").strip()
    cands: List[Tuple[Optional[str], str]] = [
        (env or None, "env:NAICA_GLPI_TICKET_EMAIL"),
        (cfg["routing"].get((provider or "").lower()) if provider and provider != "unknown" else None,
         f"ticketing.routing[{provider}]"),
        (cfg["recipient"], "ticketing.recipient"),
        (cfg["glpi_ticket_email"], "notifications.glpi.ticket_email"),
    ]
    for addr, src in cands:
        if addr:
            if not _EMAIL.match(str(addr)):
                raise TicketConfigError("ticket_recipient_invalid", f"Destinataire invalide ({src}).")
            return str(addr), src
    return None, "unconfigured"


def capabilities(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    st = settings if settings is not None else _settings()
    cfg = ticketing_config(st)
    from naica.operational import glpi_client
    api_configured = glpi_client.is_glpi_api_configured(st)

    tk = dict(st.get("ticketing") or {})
    glpi_cfg = (st.get("notifications") or {}).get("glpi") or {}
    mail_cfg = (st.get("notifications") or {}).get("mail") or {}
    smtp_configured = bool(mail_cfg.get("smtp_host"))

    # Transport configuré (indépendamment de la bascule globale ticketing_live qui passe la livraison runtime en mock)
    explicit_mode = os.environ.get("NAICA_TICKETING_DELIVERY") or tk.get("delivery_mode") or glpi_cfg.get("mode")
    if explicit_mode:
        selected_transport = explicit_mode.strip().lower()
    elif mail_cfg.get("smtp_host"):
        selected_transport = "smtp"
    elif api_configured or glpi_cfg:
        selected_transport = "api_rest"
    else:
        selected_transport = "mock"

    generic, src = None, "unconfigured"
    try:
        generic, src = resolve_recipient(None, st)
    except TicketConfigError:
        generic, src = None, "invalid"

    smtp_ready = bool(smtp_configured and generic)

    # Évaluation stricte de la readiness par canal
    if not cfg["enabled"]:
        is_ready = False
    elif selected_transport == "api_rest":
        is_ready = bool(api_configured)
    elif selected_transport == "smtp":
        is_ready = bool(smtp_ready)
    elif selected_transport == "mock":
        is_ready = True
    else:
        is_ready = False

    channel = "glpi_api_rest" if (selected_transport == "api_rest" or (api_configured and selected_transport != "smtp")) else "glpi_mail_collector"

    return {
        "enabled": cfg["enabled"],
        "delivery_mode": cfg["delivery_mode"],
        "selected_transport": selected_transport,
        "ready": is_ready,
        "api_rest": {
            "configured": api_configured,
        },
        "smtp": {
            "configured": smtp_configured,
            "recipient_configured": generic is not None,
        },
        "recipient": generic,
        "recipient_source": src,
        "recipient_configured": generic is not None or api_configured,
        "routing_providers": sorted(cfg["routing"].keys()),
        "auto_create": cfg["auto_create"],
        "channel": channel,
        "glpi_api_integration": api_configured,
        "glpi_external_closure_sync": api_configured,
    }


# ------------------------------------------------------------------ transport
def _default_transport(subject: str, body: str, recipient: str, settings: Dict[str, Any]) -> Tuple[bool, str]:
    """Envoi SMTP réel. Retourne (ok, motif sans secret). Interdit sous pytest (aucun envoi réel en test)."""
    if "PYTEST_CURRENT_TEST" in os.environ:
        return False, "Envoi réel interdit dans l'environnement de test"
    mail = (settings.get("notifications") or {}).get("mail") or {}
    if not mail.get("smtp_host"):
        return False, "SMTP non configuré (notifications.mail.smtp_host)"
    try:
        from naica.notify.mail_notifier import _send_smtp
        ok = _send_smtp(subject, body, [recipient], settings)
    except Exception as e:  # noqa: BLE001 — jamais le texte de l'exception (peut contenir des secrets)
        return False, f"Erreur d'envoi SMTP ({type(e).__name__})"
    return (True, "") if ok else (False, "Échec d'envoi SMTP (voir le journal serveur)")


_transport: Callable[[str, str, str, Dict[str, Any]], Tuple[bool, str]] = _default_transport


# ------------------------------------------------------------------ utilitaires
def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _audit(c: sqlite3.Connection, ticket_id: str, action: str, actor: str, prev: Optional[str], new: Optional[str],
           reason: Optional[str], note: Optional[str] = None) -> None:
    c.execute("""INSERT INTO operational_audit_log
                 (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, timestamp)
                 VALUES ('ticket', ?, ?, ?, ?, ?, ?, ?, ?)""", (ticket_id, action, actor, prev, new, reason, note, _now()))


def _row(c: sqlite3.Connection, ticket_id: str) -> Optional[Dict[str, Any]]:
    c.row_factory = sqlite3.Row
    r = c.execute("SELECT * FROM operational_tickets WHERE id = ?", (ticket_id,)).fetchone()
    return _public(dict(r)) if r else None


def _public(r: Dict[str, Any]) -> Dict[str, Any]:
    """Ligne publique : référence LOCALE NAICA ; jamais de corps complet ; référence externe seulement si réelle."""
    return {
        "id": r["id"], "ticket_id": r["id"], "local_reference": r["id"],
        "incident_id": r.get("incident_id"), "alert_id": r.get("alert_id"),
        "ticket_type": r.get("ticket_type"), "site": r.get("site"), "target": r.get("target"),
        "provider": r.get("provider"), "provider_source": r.get("provider_source"),
        "title": r.get("title"), "severity": r.get("severity"),
        "recipient_email": r.get("recipient_email"), "subject": r.get("subject"),
        "status": r.get("status"), "delivery_state": r.get("delivery_state"), "delivery_mode": r.get("delivery_mode"),
        "send_attempts": r.get("send_attempts") or 0, "last_attempt_at": r.get("last_attempt_at"),
        "sent_at": r.get("sent_at"), "failure_reason": r.get("failure_reason"),
        "dedup_key": r.get("dedup_key"), "source": r.get("source"),
        "external_reference": r.get("external_reference"), "external_status": r.get("external_status"),
        "created_by": r.get("created_by"), "created_at": r.get("created_at"),
        "updated_at": r.get("updated_at"), "resolved_at": r.get("resolved_at"), "closed_at": r.get("closed_at"),
    }


# ------------------------------------------------------------------ contexte canonique
def build_context(entity_type: str, entity_id: str) -> Dict[str, Any]:
    """Faits STRUCTURÉS de l'alerte/incident canonique (fournisseur inclus) — jamais relus dans un titre."""
    from naica.operational import queries
    if entity_type == "incident":
        from naica.operational.service import get_incident_by_id
        inc = get_incident_by_id(entity_id)
        if not inc:
            raise ValueError(f"Incident non trouvé : {entity_id}")
        alert_ids = [a if isinstance(a, str) else a.get("id") for a in (inc.get("alerts") or [])]
        alerts = queries.get_alerts_by_ids(alert_ids)
        links = []
        for a in alerts:
            if a.get("finding_type") == "wan_link":
                ep = a.get("evidence_payload") or {}
                links.append({"provider": a.get("provider") or "unknown", "provider_source": a.get("provider_source") or "unknown",
                              "link": a.get("target"), "state": (ep.get("new_state") or "DOWN"), "alert_id": a["id"]})
        is_wan = str(inc.get("kind") or "").startswith("wan")
        return {
            "entity_type": "incident", "entity_id": entity_id, "incident_id": entity_id, "alert_id": None,
            "site": inc.get("site") or "", "title": inc.get("title") or "Incident", "severity": inc.get("severity") or "HAUTE",
            "kind": inc.get("kind"), "is_wan": is_wan, "links": links,
            "device": inc.get("primary_device"), "description": inc.get("correlation_reason") or inc.get("title"),
            "correlation_state": inc.get("correlation_state") or "candidate",
            "correlation_confidence": inc.get("correlation_confidence"),
            "root_cause": inc.get("root_cause") if inc.get("root_cause_state") == "confirmed" else None,
            "root_cause_state": inc.get("root_cause_state") or "unproven",
            "status": inc.get("status"), "first_seen": inc.get("created_at"),
            "alert_count": len(alert_ids), "attached_incident_id": entity_id,
        }
    a = queries.get_alert(entity_id)
    if not a:
        raise ValueError(f"Alerte non trouvée : {entity_id}")
    is_wan = a.get("finding_type") == "wan_link"
    ep = a.get("evidence_payload") or {}
    return {
        "entity_type": "alert", "entity_id": entity_id, "incident_id": None, "alert_id": entity_id,
        "site": a.get("site") or "", "title": a.get("title") or "Alerte",
        "severity": a.get("operational_priority") or a.get("severity") or "HAUTE",
        "kind": a.get("finding_type"), "is_wan": is_wan,
        "links": ([{"provider": a.get("provider") or "unknown", "provider_source": a.get("provider_source") or "unknown",
                    "link": a.get("target"), "state": ep.get("new_state") or "DOWN", "alert_id": entity_id}] if is_wan else []),
        "device": a.get("device_hostname"), "description": a.get("description") or a.get("title"),
        "correlation_state": None, "correlation_confidence": None, "root_cause": None, "root_cause_state": None,
        "status": a.get("status"), "first_seen": a.get("first_seen"), "alert_count": 1,
        "attached_incident_id": a.get("incident_id"),
        "evidence_state": a.get("evidence_state"), "evidence_freshness": a.get("evidence_freshness"),
    }


def _providers(ctx: Dict[str, Any]) -> List[str]:
    return sorted({l["provider"] for l in ctx.get("links", []) if l.get("provider") and l["provider"] != "unknown"})


_SRC_FR = {"configured": "déclaré (configuration)", "collector": "collecteur", "normalized_alias": "alias normalisé",
           "heuristic": "inférence heuristique — à confirmer", "unknown": "inconnu"}


def _link_url(cfg: Dict[str, Any], ctx: Dict[str, Any]) -> str:
    base = cfg.get("console_base_url")
    if not base:
        return ""
    path = "incidents" if ctx["entity_type"] == "incident" else "alertes"
    return f"{base}/{path}/{ctx['entity_id']}"


def format_wan_ticket_body(ctx: Dict[str, Any], settings: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
    """Sujet + corps d'un ticket WAN, à partir du contexte STRUCTURÉ (fournisseur, lien, état) — rien d'inventé."""
    cfg = ticketing_config(settings)
    site = (ctx.get("site") or "CFAO").upper()
    provs = _providers(ctx)
    prov_txt = " / ".join(provs) if provs else "opérateur non identifié"
    subject = f"[TICKET-INCIDENT][WAN][{site}] Liaison {prov_txt} — {ctx.get('title') or 'lien WAN'}"
    lines = [
        "=" * 70, "FICHE D'INCIDENT NAICA — WAN", "=" * 70,
        f"Référence locale NAICA  : {ctx.get('entity_id')}",
        f"Site                    : {site}",
        f"Priorité                : {ctx.get('severity')}",
        f"Détection (1re vue)     : {ctx.get('first_seen') or 'inconnue'}",
        f"Fournisseur(s)          : {prov_txt}", "",
        "LIENS CONCERNÉS (faits observés)",
    ]
    for l in ctx.get("links", []):
        lines.append(f"  - {l['provider']} · lien {l['link']} · état confirmé {l['state']} "
                     f"· source du fournisseur : {_SRC_FR.get(l['provider_source'], l['provider_source'])}")
    if not ctx.get("links"):
        lines.append("  (aucun lien structuré rattaché)")
    lines += ["", f"Constat : {ctx.get('description') or ctx.get('title')}"]
    if ctx.get("correlation_state"):
        lines.append(f"Corrélation NAICA       : {ctx['correlation_state']} (cause racine : "
                     f"{ctx.get('root_cause') or 'non confirmée'})")
    lines += ["", "Vérifications suggérées (lecture seule) : diagnose sys sdwan health-check status",
              "", "Message généré par NAICA à partir de faits observés ; aucune cause n'est affirmée.",
              "Canal : courriel vers le collecteur GLPI (aucun numéro de ticket GLPI n'est renvoyé à NAICA)."]
    url = _link_url(cfg, ctx)
    if url:
        lines.append(f"Console NAICA           : {url}")
    return subject, "\n".join(lines) + "\n"


def format_generic_incident_ticket_body(ctx: Dict[str, Any], settings: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
    cfg = ticketing_config(settings)
    site = (ctx.get("site") or "CFAO").upper()
    dev = ctx.get("device") or "équipement non précisé"
    is_sec = ctx.get("kind") == "security_exposure" or ctx.get("finding_type") == "vulnerability"
    if is_sec:
        subject = f"[TICKET-SECURITE][CVE][{site}] {ctx.get('title') or 'Vulnérabilité critique'} — {dev}"
        lines = [
            "=" * 70, "FICHE DE SÉCURITÉ NAICA — VULNÉRABILITÉ / CVE (ATTENTION DSI)", "=" * 70,
            f"Référence locale NAICA  : {ctx.get('entity_id')}",
            f"Site                    : {site}",
            f"Équipement / Cible      : {dev}",
            f"Niveau d'exposition     : {ctx.get('severity')}",
            f"Détection (1re vue)     : {ctx.get('first_seen') or 'inconnue'}", "",
            f"Constat CVE             : {ctx.get('description') or ctx.get('title')}",
            f"Corrélation NAICA       : {ctx.get('correlation_state') or 'non applicable'}"
            + (f" (certitude {ctx['correlation_confidence']})" if ctx.get("correlation_confidence") is not None else ""), "",
            "Recommandation DSI :",
            "- Vérifier l'exposition et les versions firmware/logiciel de l'équipement ou du service affecté.",
            "- Appliquer les correctifs de sécurité constructeur ou désactiver les services exposés non requis.",
            "",
            "Message généré par NAICA à partir de la veille de sécurité et des faits observés.",
            "Canal : courriel vers le collecteur GLPI (aucun numéro de ticket GLPI n'est renvoyé à NAICA).",
        ]
    else:
        subject = f"[TICKET-INCIDENT][RESEAU][{site}] {ctx.get('title') or 'Anomalie réseau'} — {dev}"
        lines = [
            "=" * 70, "FICHE D'INCIDENT NAICA — RÉSEAU", "=" * 70,
            f"Référence locale NAICA  : {ctx.get('entity_id')}",
            f"Site                    : {site}",
            f"Équipement              : {dev}",
            f"Priorité                : {ctx.get('severity')}",
            f"Détection (1re vue)     : {ctx.get('first_seen') or 'inconnue'}", "",
            f"Constat : {ctx.get('description') or ctx.get('title')}",
            f"Corrélation NAICA       : {ctx.get('correlation_state') or 'non applicable'}"
            + (f" (certitude {ctx['correlation_confidence']})" if ctx.get("correlation_confidence") is not None else ""),
            f"Cause racine            : {ctx.get('root_cause') or 'non confirmée'}", "",
            "Message généré par NAICA à partir de faits observés ; aucune cause n'est affirmée.",
            "Canal : courriel vers le collecteur GLPI (aucun numéro de ticket GLPI n'est renvoyé à NAICA).",
        ]
    url = _link_url(cfg, ctx)
    if url:
        lines.append(f"Console NAICA           : {url}")
    return subject, "\n".join(lines) + "\n"


# ------------------------------------------------------------------ création / déduplication
def _generation(c: sqlite3.Connection, entity_type: str, entity_id: str) -> int:
    action = "resolve_incident" if entity_type == "incident" else "resolve"
    return int(c.execute("SELECT COUNT(*) FROM operational_audit_log WHERE entity_type = ? AND entity_id = ? AND action = ?",
                         (entity_type, entity_id, action)).fetchone()[0])


def create_ticket(entity_type: str, entity_id: str, actor: str, note: Optional[str] = None,
                  additional: bool = False, source: str = "manual", deliver: bool = True,
                  conn: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
    """Crée (ou retrouve) le ticket d'une alerte/incident canonique.

    Retour : {created_new, existing_ticket_id, ticket, message}. Lève ValueError (entité inconnue) ou
    TicketConfigError (billetterie désactivée / destinataire absent) — dans ces cas rien n'est écrit ni envoyé."""
    cfg = ticketing_config()
    if not cfg["enabled"]:
        raise TicketConfigError("ticketing_disabled", "La billetterie est désactivée (ticketing.enabled).")
    ctx = build_context(entity_type, entity_id)
    provs = _providers(ctx)
    provider = provs[0] if len(provs) == 1 else None
    recipient = None
    _src = "unconfigured"
    try:
        recipient, _src = resolve_recipient(provider)
    except TicketConfigError:
        if cfg["delivery_mode"] == "smtp":
            raise
        recipient = None

    if cfg["delivery_mode"] == "smtp" and not recipient:
        raise TicketConfigError("ticket_recipient_not_configured",
                                "Aucun destinataire de ticket configuré pour le transport SMTP "
                                "(NAICA_GLPI_TICKET_EMAIL, ticketing.routing, ticketing.recipient ou notifications.glpi.ticket_email).")
    if not recipient:
        recipient = "glpi-api-direct" if cfg["delivery_mode"] == "api_rest" else "mock" 
    settings = _settings()
    subject, body = (format_wan_ticket_body(ctx, settings) if ctx["is_wan"]
                     else format_generic_incident_ticket_body(ctx, settings))
    t_type = "WAN_INCIDENT" if ctx["is_wan"] else "CAMPUS_INCIDENT"

    def _do(c: sqlite3.Connection) -> Dict[str, Any]:
        c.row_factory = sqlite3.Row
        # Alerte rattachée à un incident qui a déjà un ticket de la génération courante : on retourne celui-ci.
        if entity_type == "alert" and ctx.get("attached_incident_id") and not additional:
            inc = ctx["attached_incident_id"]
            key = f"incident:{inc}:g{_generation(c, 'incident', inc)}"
            ex = c.execute("SELECT id FROM operational_tickets WHERE dedup_key = ?", (key,)).fetchone()
            if ex:
                return {"created_new": False, "existing_ticket_id": ex["id"], "ticket": _row(c, ex["id"]),
                        "message": "Un ticket existe déjà pour l'incident auquel cette alerte est rattachée."}
        gen = _generation(c, entity_type, entity_id)
        base_key = f"{entity_type}:{entity_id}:g{gen}"
        key = base_key
        if additional:
            n = c.execute("SELECT COUNT(*) FROM operational_tickets WHERE dedup_key = ? OR dedup_key LIKE ?",
                          (base_key, base_key + "+%")).fetchone()[0]
            key = f"{base_key}+{n}"
        ticket_id = "tck-" + uuid.uuid4().hex[:12]
        now = _now()
        cur = c.execute(
            """INSERT OR IGNORE INTO operational_tickets
               (id, incident_id, alert_id, ticket_type, site, target, title, severity, recipient_email, subject,
                body_preview, body, status, delivery_state, delivery_mode, send_attempts, dedup_key, source,
                provider, provider_source, created_by, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', 'PENDING', ?, 0, ?, ?, ?, ?, ?, ?, ?)""",
            (ticket_id, ctx["incident_id"], ctx["alert_id"], t_type, ctx["site"] or "CFAO",
             ctx.get("device") or (ctx["links"][0]["link"] if ctx.get("links") else "N/A"),
             ctx["title"], str(ctx["severity"]), recipient, subject, body[:300], body, cfg["delivery_mode"], key, source,
             provider, (ctx["links"][0]["provider_source"] if ctx.get("links") else None), actor, now, now))
        if cur.rowcount == 0:  # clé déjà présente : jamais de doublon, jamais d'erreur
            ex = c.execute("SELECT id FROM operational_tickets WHERE dedup_key = ?", (key,)).fetchone()
            if ex is None:
                raise RuntimeError("insertion du ticket refusée par la base (contrainte)")
            return {"created_new": False, "existing_ticket_id": ex["id"], "ticket": _row(c, ex["id"]),
                    "message": "Un ticket existe déjà pour cette entité (déduplication)."}
        _audit(c, ticket_id, "ticket_created", actor, None, "PENDING", f"Ticket local créé ({source})",
               f"{entity_type}:{entity_id} → {recipient}" + (f" | {note}" if note else ""))
        c.execute("""INSERT INTO operational_audit_log
                     (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, timestamp)
                     VALUES (?, ?, 'ticket_linked', ?, NULL, ?, ?, NULL, ?)""",
                  (entity_type, entity_id, actor, f"TICKET:{ticket_id}", "Ticket Helpdesk lié", now))
        # Demande de livraison portée par l'outbox, dans la MÊME transaction que la ligne de ticket.
        try:
            from naica.events.envelope import build_event
            from naica.events.outbox import emit_outbox_event
            ev = build_event(event_type="TicketDeliveryRequested", aggregate_type="ticket", aggregate_id=ticket_id,
                             site=ctx["site"] or None, occurred_at=now, actor=actor if actor.startswith(("policy:", "system")) else "operator",
                             actor_type="human" if not actor.startswith(("policy:", "system")) else "system",
                             payload={"ticket_id": ticket_id, "entity_type": entity_type, "entity_id": entity_id})
            emit_outbox_event(c, ev)
        except sqlite3.OperationalError:
            pass
        c.commit()
        return {"created_new": True, "existing_ticket_id": None, "ticket": _row(c, ticket_id),
                "message": "Ticket local créé ; livraison en cours."}

    if conn is not None:
        res = _do(conn)
    else:
        with db.get_conn() as c:
            res = _do(c)
    if res["created_new"] and deliver:
        try:
            deliver_ticket(res["ticket"]["id"], actor=actor, trigger="inline")
        except Exception:  # noqa: BLE001 — l'état est déjà persisté ; le worker outbox reprendra la livraison
            pass
        with db.get_conn() as c:
            res["ticket"] = _row(c, res["ticket"]["id"])
    return res


# ------------------------------------------------------------------ livraison
def deliver_ticket(ticket_id: str, actor: str = "system", trigger: str = "worker", force: bool = False,
                   conn: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
    """Une tentative de livraison, idempotente. Retour : {ticket, attempted, ok, reason}."""
    cfg = ticketing_config()

    def _do(c: sqlite3.Connection) -> Dict[str, Any]:
        c.row_factory = sqlite3.Row
        now = _now()
        stale = (datetime.now() - timedelta(seconds=SENDING_STALE_SECONDS)).strftime("%Y-%m-%d %H:%M:%S")
        cap = "" if force else " AND COALESCE(send_attempts, 0) < ?"
        params: List[Any] = [now, now, ticket_id, stale]
        if not force:
            params.append(cfg["max_attempts"])
        cur = c.execute(
            f"""UPDATE operational_tickets
                SET delivery_state = 'SENDING', send_attempts = COALESCE(send_attempts, 0) + 1,
                    last_attempt_at = ?, updated_at = ?
                WHERE id = ? AND (delivery_state IN ('PENDING', 'FAILED')
                                  OR (delivery_state = 'SENDING' AND COALESCE(last_attempt_at, '') <= ?)){cap}""", params)
        c.commit()
        row = c.execute("SELECT * FROM operational_tickets WHERE id = ?", (ticket_id,)).fetchone()
        if row is None:
            return {"ticket": None, "attempted": False, "ok": False, "reason": "ticket inconnu"}
        if cur.rowcount == 0:
            st = row["delivery_state"]
            reason = ("déjà envoyé" if st == "SENT" else "envoi en cours" if st == "SENDING"
                      else "nombre maximal de tentatives automatiques atteint")
            return {"ticket": _public(dict(row)), "attempted": False, "ok": st == "SENT", "reason": reason}
        attempts = row["send_attempts"]
        _audit(c, ticket_id, "ticket_retry" if attempts > 1 else "ticket_send_attempted", actor,
               None, "SENDING", f"Tentative {attempts} ({trigger})", f"→ {row['recipient_email']}")
        c.commit()
        external_id = None
        used_mode = row["delivery_mode"]
        settings = _settings()
        if used_mode == "mock":
            ok, reason = True, ""
        elif _transport is not _default_transport:
            # Transport personnalisé injecté (ex: tests automatisés) — priorité absolue
            try:
                ok, reason = _transport(row["subject"], row["body"] or row["body_preview"], row["recipient_email"], settings)
            except Exception as e:
                ok, reason = False, f"Erreur transport test ({type(e).__name__})"
        elif used_mode == "api_rest":
            from naica.operational import glpi_client
            if glpi_client.is_glpi_api_configured(settings):
                ok_api, ext_id, err_api = glpi_client.create_glpi_ticket(
                    title=row["subject"],
                    content=row["body"] or row["body_preview"],
                    urgency=4 if row["severity"] == "CRITIQUE" else 3,
                    priority=4 if row["severity"] == "CRITIQUE" else 3,
                    settings=settings,
                )
                if ok_api and ext_id:
                    ok = True
                    reason = ""
                    external_id = str(ext_id)
                else:
                    ok = False
                    reason = f"Échec GLPI API REST : {err_api}"
            else:
                ok = False
                reason = "GLPI API REST non configurée ou incomplète"
        else:
            # Transport SMTP standard
            try:
                ok, reason = _transport(row["subject"], row["body"] or row["body_preview"], row["recipient_email"], settings)
            except Exception as e:
                ok, reason = False, f"Erreur d'envoi SMTP ({type(e).__name__})"
        now2 = _now()
        if ok:
            if external_id:
                c.execute("UPDATE operational_tickets SET delivery_state='SENT', delivery_mode=?, external_reference=?, external_status='new', sent_at=?, failure_reason=NULL, updated_at=? WHERE id=?",
                          (used_mode, external_id, now2, now2, ticket_id))
                _audit(c, ticket_id, "ticket_sent", actor, "SENDING", "SENT",
                       f"Ticket GLPI #{external_id} créé via API REST directe", f"GLPI ID: {external_id}")
            else:
                c.execute("UPDATE operational_tickets SET delivery_state='SENT', delivery_mode=?, sent_at=?, failure_reason=NULL, updated_at=? WHERE id=?",
                          (used_mode, now2, now2, ticket_id))
                _audit(c, ticket_id, "ticket_sent", actor, "SENDING", "SENT",
                       "Courriel remis au serveur SMTP" if used_mode != "mock" else "Livraison simulée (mode mock)",
                       f"→ {row['recipient_email']}")
        else:
            c.execute("UPDATE operational_tickets SET delivery_state='FAILED', failure_reason=?, updated_at=? WHERE id=?",
                      (reason[:300], now2, ticket_id))
            _audit(c, ticket_id, "ticket_send_failed", actor, "SENDING", "FAILED", reason[:300], f"tentative {attempts}")
        c.commit()
        return {"ticket": _row(c, ticket_id), "attempted": True, "ok": ok, "reason": reason}

    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def retry_delivery(ticket_id: str, actor: str) -> Dict[str, Any]:
    """Relance opérateur explicite d'une livraison FAILED (jamais un second ticket)."""
    with db.get_conn() as c:
        t = _row(c, ticket_id)
    if t is None:
        raise ValueError(f"Ticket non trouvé : {ticket_id}")
    if t["delivery_state"] == "SENT":
        return {"ticket": t, "attempted": False, "ok": True, "reason": "déjà envoyé"}
    return deliver_ticket(ticket_id, actor=actor, trigger="operator_retry", force=True)


# ------------------------------------------------------------------ cycle de vie local
def _active_tickets(c: sqlite3.Connection, source_type: str, source_id: str) -> List[sqlite3.Row]:
    col = "incident_id" if source_type == "incident" else "alert_id"
    c.row_factory = sqlite3.Row
    return c.execute(f"SELECT * FROM operational_tickets WHERE {col} = ? AND status IN ('OPEN','RECOVERY_OBSERVED')",
                     (source_id,)).fetchall()


def mark_recovery_observed(source_type: str, source_id: str, conn: Optional[sqlite3.Connection] = None) -> int:
    """Rétablissement observé : OPEN -> RECOVERY_OBSERVED (local ; GLPI n'est pas modifié)."""
    def _do(c):
        n = 0
        for t in _active_tickets(c, source_type, source_id):
            if t["status"] != "OPEN":
                continue
            now = _now()
            c.execute("UPDATE operational_tickets SET status='RECOVERY_OBSERVED', updated_at=? WHERE id=?", (now, t["id"]))
            _audit(c, t["id"], "ticket_recovery_observed", "system", "OPEN", "RECOVERY_OBSERVED",
                   "Rétablissement observé par le modèle canonique", f"{source_type}:{source_id}")
            n += 1
        c.commit()
        return n
    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def resolve_locally(source_type: str, source_id: str, conn: Optional[sqlite3.Connection] = None) -> int:
    """Résolution canonique de l'alerte/incident : tickets -> RESOLVED_LOCALLY (+ message de suivi si la politique l'exige)."""
    cfg = ticketing_config()

    def _do(c):
        n = 0
        for t in _active_tickets(c, source_type, source_id):
            now = _now()
            c.execute("UPDATE operational_tickets SET status='RESOLVED_LOCALLY', resolved_at=?, updated_at=? WHERE id=?",
                      (now, now, t["id"]))
            _audit(c, t["id"], "ticket_resolved_locally", "system", t["status"], "RESOLVED_LOCALLY",
                   "Résolution canonique (état local uniquement ; GLPI non modifié)", f"{source_type}:{source_id}")
            n += 1
            if cfg["followup_on_resolution"] and t["delivery_state"] == "SENT" and not t["followup_sent_at"] \
                    and t["delivery_mode"] != "mock":
                ok = False
                reason = ""
                # Si le ticket a une référence GLPI externe, on ajoute un suivi direct via l'API
                ext_ref = t["external_reference"]
                from naica.operational import glpi_client
                settings = _settings()
                if ext_ref and glpi_client.is_glpi_api_configured(settings):
                    msg = (f"Mise à jour automatique NAICA : L'incident source est résolu côté supervision NAICA.\n"
                           f"Référence locale NAICA : {t['id']}\n"
                           f"Date de rétablissement : {now}")
                    ok, reason = glpi_client.add_glpi_followup(ext_ref, msg, settings)
                    if ok:
                        reason = f"Suivi ajouté au ticket GLPI #{ext_ref} via API REST"
                else:
                    subj = f"[TICKET-MISE-A-JOUR][{(t['site'] or '').upper()}] Rétabli — réf. NAICA {t['id']}"
                    body = (f"Mise à jour NAICA pour la référence locale {t['id']} : l'incident source est résolu côté NAICA.\n"
                            "Ceci n'est pas une clôture GLPI : aucun numéro GLPI n'est connu de NAICA.\n")
                    try:
                        ok, reason = _transport(subj, body, t["recipient_email"], settings)
                    except Exception as e:
                        ok, reason = False, type(e).__name__
                if ok:
                    c.execute("UPDATE operational_tickets SET followup_sent_at=? WHERE id=?", (now, t["id"]))
                _audit(c, t["id"], "ticket_followup_sent" if ok else "ticket_followup_failed", "system", None, None,
                       reason if ok else (reason or "échec suivi")[:200])
        c.commit()
        return n
    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


# ------------------------------------------------------------------ politique automatique
def ticket_type_of_incident(kind: str) -> str:
    k = str(kind or "")
    if k.startswith("wan"):
        return "wan_incident"
    if k in ("site_isolated", "core_down"):
        return "site_outage"
    if k in ("security_exposure", "vulnerability"):
        return "security_exposure"
    return k or "other"


def auto_create_for_incident(incident_id: str, event_type: str = "IncidentOpened",
                             conn: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
    """Politique de ticket AUTOMATIQUE. Désactivée par défaut ; respecte type, corrélation, connaissance du site,
    maintenance, statut et déduplication. Retour : {created, reason, ticket?}."""
    cfg = ticketing_config()
    auto = cfg["auto_create"]
    if not cfg["enabled"] or not auto["enabled"]:
        return {"created": False, "reason": "politique automatique désactivée"}
    from naica.operational.service import get_incident_by_id
    inc = get_incident_by_id(incident_id)

    def skip(reason: str) -> Dict[str, Any]:
        with db.get_conn() as c:
            c.execute("""INSERT INTO operational_audit_log (entity_type, entity_id, action, actor, previous_state, new_state,
                         reason, note, timestamp) VALUES ('incident', ?, 'ticket_auto_skipped', 'policy:auto-ticket',
                         NULL, NULL, ?, NULL, ?)""", (incident_id, reason, _now()))
            c.commit()
        return {"created": False, "reason": reason}

    if not inc:
        return {"created": False, "reason": "incident inconnu"}
    if inc["status"] != "OPEN":
        return skip("incident non ouvert")
    t_type = ticket_type_of_incident(inc.get("kind"))
    if t_type not in auto["allowed_types"]:
        return skip(f"type {t_type} non autorisé par la politique")
    if inc.get("correlation_state") != "confirmed" and not auto["allow_candidate"]:
        return skip("corrélation non confirmée (candidate) : la politique n'autorise pas ce cas")
    from naica.operational.wan import _maintenance
    with db.get_conn() as c:
        maint = _maintenance(c, inc["site"], _now())
        snap = c.execute("SELECT payload_json FROM operational_site_snapshots WHERE site = ?", (inc["site"],)).fetchone()
    if maint:
        return skip(f"fenêtre de maintenance active ({maint})")
    trust = (json.loads(snap[0]).get("trust_state") if snap else None) or "UNKNOWN"
    if trust in ("LIMITED", "UNKNOWN") and not auto["allow_limited_sites"]:
        return skip(f"connaissance du site insuffisante ({trust})")
    res = create_ticket("incident", incident_id, actor="policy:auto-ticket", source="auto",
                        note=f"Politique automatique sur {event_type}")
    return {"created": res["created_new"], "reason": res["message"], "ticket": res["ticket"]}


# ------------------------------------------------------------------ lecture
def list_tickets_for_entity(entity_id: str, conn: Optional[sqlite3.Connection] = None) -> List[Dict[str, Any]]:
    def _list(c: sqlite3.Connection):
        c.row_factory = sqlite3.Row
        rows = c.execute("SELECT * FROM operational_tickets WHERE incident_id = ? OR alert_id = ? ORDER BY created_at DESC, id",
                         (entity_id, entity_id)).fetchall()
        return [_public(dict(r)) for r in rows]
    if conn is not None:
        return _list(conn)
    with db.get_conn() as c:
        return _list(c)


def get_ticket(ticket_id: str) -> Optional[Dict[str, Any]]:
    with db.get_conn() as c:
        return _row(c, ticket_id)


def preview_recipient(entity_type: str, entity_id: str) -> Dict[str, Any]:
    """Destinataire qui serait utilisé (affiché par l'UI à partir du backend, jamais codé en dur dans le front)."""
    try:
        ctx = build_context(entity_type, entity_id)
        provs = _providers(ctx)
        addr, src = resolve_recipient(provs[0] if len(provs) == 1 else None)
        return {"recipient": addr, "recipient_source": src, "error": None if addr else "ticket_recipient_not_configured"}
    except TicketConfigError as e:
        return {"recipient": None, "recipient_source": None, "error": e.code}
    except ValueError:
        return {"recipient": None, "recipient_source": None, "error": "entity_not_found"}
