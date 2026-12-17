"""
NAICA Contextual Explainers (RC2 Phase 1 / Section 30)

Frontière stricte de gouvernance de l'IA :
  1. L'IA EXPLIQUE, ELLE NE DÉCIDE PAS.
     - L'IA ne peut ni changer l'état d'une alerte, ni son score de priorité, ni sa sévérité,
       ni son éligibilité, ni son appartenance à un incident, ni la clôture d'un ticket.
  2. Faits fermés (Strict Facts Boundary) :
     - Le modèle LLM (Ollama local ou fallback déterministe) ne reçoit que les faits
       structurés validés (métadonnées, preuve horodatée, composants du score, blast radius,
       rôle, état de confiance).
  3. Étiquetage honnête systématique :
     - Tout texte produit est étiqueté `ai_generated=True` (ou False si fallback déterministe),
       avec disclaimer `AI_DISCLAIMER`, modèle, mode de déploiement (local vs remote)
       et les faits fournis retournés pour inspection transparente dans l'interface.
  4. Repli déterministe immédiat et fiable :
     - Si Ollama est désactivé, injoignable, ou si l'environnement est hors réseau,
       le moteur produit un texte déterministe explicatif structuré de haute qualité.
"""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from naica.ai_meta import ai_metadata, AI_DISCLAIMER
from naica.llm_client import is_enabled, get_client
from config.loader import load_settings


ALERT_EXPLAIN_SYSTEM_PROMPT = (
    "Tu es l'assistant d'exploitation réseau NAICA pour CFAO Mobility. "
    "Tu rédiges une explication factuelle, concise (3 à 5 phrases) et en français pour un opérateur réseau. "
    "Tu expliques pourquoi cette alerte a reçu ce niveau de priorité et quel est son impact potentiel sur le campus. "
    "Tu n'as PAS le droit d'inventer des équipements, des adresses IP ou des commandes qui ne figurent pas "
    "dans les FAITS fournis. N'utilise pas de jargon spéculatif."
)

INCIDENT_EXPLAIN_SYSTEM_PROMPT = (
    "Tu es l'assistant d'exploitation réseau NAICA pour CFAO Mobility. "
    "Tu rédiges une synthèse opérationnelle factuelle et concise (4 à 6 phrases) d'un incident réseau pour un opérateur. "
    "Distingue clairement ce qui est confirmé (cause racine et équipements mesurés) de ce qui est inféré ou possible. "
    "Base-toi STRICTEMENT sur les faits fournis. N'invente aucun équipement."
)

# Liste fermée de commandes de vérification en lecture seule autorisées selon le type de constat
class _AIUnavailable(Exception):
    """Le moteur IA est configuré mais inutilisable : repli déterministe explicite."""


VERIFICATION_ALLOWLIST: Dict[str, List[str]] = {
    "reachability": [
        "ping <ip>",
        "show ip arp <ip>",
        "show mac address-table address <mac>",
        "show cdp neighbors detail",
    ],
    "telnet_vty": [
        "show running-config | section line vty",
        "show ip ssh",
        "show users",
    ],
    "snmp": [
        "show running-config | include snmp-server",
        "show snmp community",
        "show snmp group",
    ],
    "default_credential": [
        "show running-config | include username",
        "show running-config | include enable secret",
    ],
    "stp": [
        "show spanning-tree",
        "show spanning-tree summary",
        "show spanning-tree detail",
    ],
    "interface_down": [
        "show interfaces status",
        "show interfaces <interface>",
        "show cdp neighbors <interface> detail",
    ],
    "wan_link": [
        "diagnose sys sdwan health-check status",
        "get router info routing-table all",
        "diagnose netlink interface list",
    ],
    "cve": [
        "show version",
        "show inventory",
    ],
}


VERIFICATION_ALLOWLIST["wan_state"] = VERIFICATION_ALLOWLIST["wan_link"]  # alias historique


def build_alert_facts(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Extrait et structure les faits déterministes d'une alerte opérationnelle."""
    prio_components = alert.get("priority_components") or {}
    blast = alert.get("blast_radius") or {}

    facts = {
        "id": alert.get("id"),
        "title": alert.get("title"),
        "site": alert.get("site"),
        "device_hostname": alert.get("device_hostname"),
        "device_role": alert.get("device_role") or alert.get("role", "access"),
        "finding_type": alert.get("finding_type"),
        "target": alert.get("target"),
        # Fournisseur STRUCTURÉ avec provenance (jamais déduit du titre)
        "provider": alert.get("provider"),
        "provider_source": alert.get("provider_source"),
        "source_severity": alert.get("source_severity"),
        "operational_priority": alert.get("operational_priority"),
        "priority_score": alert.get("priority_score"),
        "site_trust": alert.get("site_trust"),
        "evidence_state": alert.get("evidence_state"),
        "evidence_freshness": alert.get("evidence_freshness"),
        "evidence_timestamp": alert.get("evidence_timestamp"),
        "eligibility_reason": alert.get("eligibility_reason"),
        "first_seen": alert.get("first_seen"),
        "occurrence_count": alert.get("occurrence_count", 1),
        "blast_radius": {
            "scope_type": blast.get("scope_type", "local"),
            "confidence": blast.get("confidence", 1.0),
            "observed_impact": blast.get("observed_impact", {}),
            "inferred_impact": blast.get("inferred_impact", {}),
            "possible_impact": blast.get("possible_impact", {}),
        },
        "priority_breakdown": prio_components,
    }
    return facts


def deterministic_alert_explanation(facts: Dict[str, Any]) -> str:
    """Génère l'explication déterministe standard sans recourir à un modèle d'IA."""
    dev = facts.get("device_hostname") or "Équipement"
    role = facts.get("device_role") or "inconnu"
    site = facts.get("site") or "CFAO"
    prio = facts.get("operational_priority") or "MOYENNE"
    score = facts.get("priority_score") or 0.0
    f_type = facts.get("finding_type") or "anomalie"
    scope = facts.get("blast_radius", {}).get("scope_type", "local")

    lines = [
        f"Alerte opérationnelle {prio} (Score {score}/100) sur {dev} ({role}) au site {site}.",
        f"Nature du constat : {facts.get('title')} (type : {f_type}, cible : {facts.get('target')}).",
    ]

    # Rationale topologique
    if scope == "site_wide":
        lines.append("Impact étendu : cette anomalie affecte potentiellement l'ensemble du campus.")
    elif scope in ("subnet", "multi_device"):
        lines.append("Impact intermédiaire : plusieurs équipements ou sous-réseaux dépendants sont concernés.")
    else:
        lines.append("Impact localisé à cet équipement.")

    # Fraîcheur de preuve
    if facts.get("evidence_freshness") == "stale":
        lines.append("Attention : la preuve sous-jacente est considérée comme obsolète (> 48h).")

    return " ".join(lines)


def get_recommended_verifications(finding_type: str) -> List[str]:
    """Retourne la liste fermée de vérifications lecture seule recommandées pour ce type."""
    normalized = (finding_type or "").lower().strip()
    return VERIFICATION_ALLOWLIST.get(normalized, [
        "show running-config",
        "show interfaces status",
        "show cdp neighbors",
    ])


def explain_alert(alert: Dict[str, Any], use_llm: bool = False) -> Dict[str, Any]:
    """
    Fournit une explication contextuelle d'une alerte avec stricte frontière de gouvernance.
    Retourne {text, source, facts_provided, verifications, ...ai_metadata}.
    """
    facts = build_alert_facts(alert)
    verifs = get_recommended_verifications(facts.get("finding_type", ""))

    text = deterministic_alert_explanation(facts)
    source = "deterministic"
    llm_ok = False
    model_name = None
    provider_mode = "local"
    fallback_reason = None

    if use_llm:
        try:
            if is_enabled():
                client = get_client()
                cfg = load_settings().raw().get("ollama", {})
                model_name = cfg.get("model", "qwen2.5-coder:7b")
                from naica.llm_client import is_remote_host
                provider_mode = "remote" if is_remote_host() else "local"
                if client is None:
                    raise _AIUnavailable("Service IA indisponible (client non initialisé)")

                prompt = (
                    f"FAITS OBSERVÉS (seule source autorisée) :\n{json.dumps(facts, ensure_ascii=False, indent=1)}\n\n"
                    "Rédige 3 à 4 phrases expliquant à l'opérateur :\n"
                    "1. L'impact concret de cet équipement et de son rôle sur le campus.\n"
                    "2. La justification du score de priorité calculé.\n"
                    "3. Les points de vigilance immédiats."
                )

                resp = client.chat(
                    model=model_name,
                    messages=[
                        {"role": "system", "content": ALERT_EXPLAIN_SYSTEM_PROMPT},
                        {"role": "user", "content": prompt},
                    ],
                    options={"temperature": 0.1},
                )
                raw_answer = (resp.get("message", {}).get("content") or "").strip()
                if raw_answer:
                    text = raw_answer
                    source = "llm"
                    llm_ok = True
                else:
                    fallback_reason = "Réponse IA vide"
            else:
                fallback_reason = "Service IA non configuré ou désactivé"
        except _AIUnavailable as e:
            fallback_reason = str(e)
        except Exception as e:
            fallback_reason = f"Erreur d'appel IA ({type(e).__name__})"

    meta = ai_metadata(
        llm_used=llm_ok,
        has_context=True,
        fallback=use_llm and not llm_ok,
        fallback_reason=fallback_reason,
    )

    return {
        "text": text,
        "source": source,
        "deterministic_header": f"État NAICA : {facts['operational_priority']} ({facts['priority_score']}/100) — Déterminé par le moteur d'assurance",
        "facts_provided": facts,
        "recommended_verifications": verifs,
        "ai_label": meta.get("ai_label") if llm_ok else None,
        "model": model_name if llm_ok else None,
        "provider_mode": provider_mode if llm_ok else None,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "grounding_state": meta.get("grounding_state"),
        "ai_generated": llm_ok,
        # Repli VISIBLE : l'opérateur sait que l'IA a été demandée et pourquoi elle n'a pas répondu
        "ai_requested": bool(use_llm),
        "ai_fallback": bool(use_llm and not llm_ok),
        "ai_fallback_reason": fallback_reason if (use_llm and not llm_ok) else None,
    }


def build_incident_facts(incident: Dict[str, Any]) -> Dict[str, Any]:
    """Structure les faits déterministes d'un incident pour l'explication contextuelle."""
    scope = incident.get("scope") or {}
    timeline = incident.get("timeline") or []
    alerts = incident.get("alerts") or []

    return {
        "id": incident.get("id"),
        "incident_number": incident.get("incident_number"),
        "site": incident.get("site"),
        "title": incident.get("title"),
        "kind": incident.get("kind"),
        "status": incident.get("status"),
        "severity": incident.get("severity"),
        "priority_score": incident.get("priority_score"),
        "primary_device": incident.get("primary_device"),
        "correlation_state": incident.get("correlation_state", "candidate"),
        "correlation_confidence": incident.get("correlation_confidence", 0.5),
        "correlation_reason": incident.get("correlation_reason"),
        "root_cause": incident.get("root_cause"),
        "root_cause_state": incident.get("root_cause_state", "unproven"),
        "created_at": incident.get("created_at"),
        "updated_at": incident.get("updated_at"),
        "alert_count": len(alerts),
        "correlated_alerts": alerts,
        "scope": scope,
        "timeline_events_count": len(timeline),
    }


def deterministic_incident_summary(facts: Dict[str, Any]) -> str:
    """Résumé déterministe certifié de l'incident sans appel LLM."""
    title = facts.get("title") or "Incident"
    site = facts.get("site") or "CFAO"
    sev = facts.get("severity") or "HAUTE"
    score = facts.get("priority_score") or 0.0
    p_dev = facts.get("primary_device") or "non identifié"
    corr_st = facts.get("correlation_state") or "candidate"
    a_cnt = facts.get("alert_count") or 0

    corr_fr = "Corrélation confirmée" if corr_st == "confirmed" else "Corrélation candidate (à confirmer)"

    lines = [
        f"Incident {sev} (Score {score}/100) détecté sur le site {site} : {title}.",
        f"Statut d'analyse : {corr_fr}.",
        f"Équipement principal concerné : {p_dev} (cause racine {'confirmée' if facts.get('root_cause_state') == 'confirmed' else 'non confirmée'}).",
        f"Périmètre : {a_cnt} alerte(s) liée(s) et corrélée(s) dans le graphe d'assurance.",
    ]
    return " ".join(lines)


def explain_incident(incident: Dict[str, Any], use_llm: bool = False) -> Dict[str, Any]:
    """
    Fournit un résumé / explication contextuelle d'un incident opérationnel.
    """
    facts = build_incident_facts(incident)
    text = deterministic_incident_summary(facts)
    source = "deterministic"
    llm_ok = False
    model_name = None
    provider_mode = "local"
    fallback_reason = None

    if use_llm:
        try:
            if is_enabled():
                client = get_client()
                cfg = load_settings().raw().get("ollama", {})
                model_name = cfg.get("model", "qwen2.5-coder:7b")
                from naica.llm_client import is_remote_host
                provider_mode = "remote" if is_remote_host() else "local"
                if client is None:
                    raise _AIUnavailable("Service IA indisponible (client non initialisé)")

                prompt = (
                    f"FAITS DE L'INCIDENT (seule source autorisée) :\n{json.dumps(facts, ensure_ascii=False, indent=1)}\n\n"
                    "Rédige 4 à 5 phrases structurant la synthèse de cet incident pour la relève d'exploitation :\n"
                    "1. Quelle est la défaillance principale et l'équipement central en cause.\n"
                    "2. Quelle est la certitude de la corrélation (confirmée vs candidate).\n"
                    "3. Quel est le périmètre d'impact pour les utilisateurs du site."
                )

                resp = client.chat(
                    model=model_name,
                    messages=[
                        {"role": "system", "content": INCIDENT_EXPLAIN_SYSTEM_PROMPT},
                        {"role": "user", "content": prompt},
                    ],
                    options={"temperature": 0.1},
                )
                raw_answer = (resp.get("message", {}).get("content") or "").strip()
                if raw_answer:
                    text = raw_answer
                    source = "llm"
                    llm_ok = True
                else:
                    fallback_reason = "Réponse IA vide"
            else:
                fallback_reason = "Service IA non configuré ou désactivé"
        except _AIUnavailable as e:
            fallback_reason = str(e)
        except Exception as e:
            fallback_reason = f"Erreur d'appel IA ({type(e).__name__})"

    meta = ai_metadata(
        llm_used=llm_ok,
        has_context=True,
        fallback=use_llm and not llm_ok,
        fallback_reason=fallback_reason,
    )

    return {
        "text": text,
        "source": source,
        "deterministic_header": f"État NAICA : {facts['severity']} ({facts['priority_score']}/100) — Corrélation {facts['correlation_state']}",
        "facts_provided": facts,
        "recommended_verifications": (get_recommended_verifications("wan_link")
                                      if str(facts.get("kind") or "").startswith("wan") else []),
        "ai_label": meta.get("ai_label") if llm_ok else None,
        "model": model_name if llm_ok else None,
        "provider_mode": provider_mode if llm_ok else None,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "grounding_state": meta.get("grounding_state"),
        "ai_generated": llm_ok,
        # Repli VISIBLE : l'opérateur sait que l'IA a été demandée et pourquoi elle n'a pas répondu
        "ai_requested": bool(use_llm),
        "ai_fallback": bool(use_llm and not llm_ok),
        "ai_fallback_reason": fallback_reason if (use_llm and not llm_ok) else None,
    }
