"""
NAICA CFAO — Deterministic Alert Eligibility Engine.

Garantit le principe fondamental :
"Ne pas alerter sur chaque FAIL / Un constat n'est pas une alerte."

Critères d'évaluation de l'éligibilité :
1. Lacune de connaissance (KnowledgeGap) -> NON ÉLIGIBLE (recherche/cartographie, jamais d'alerte).
2. Fonction non supportée (ex. `show vrrp unsupported`) -> NON ÉLIGIBLE (statut `unsupported`, pas d'alerte panne).
3. Dégradation d'évidence obsolète (ex. PASS -> UNKNOWN sur preuve > 48h) -> NON ÉLIGIBLE à une alerte critique.
4. Topologie incomplète ou commutateurs non découverts (ex. Ngaoundere) -> NON ÉLIGIBLE à une alerte outage (manque de preuve != panne).
5. Évidences de cœur obsolètes sans coupure prouvée (ex. Beach) -> NON ÉLIGIBLE à une fausse alerte de rupture topologique.
6. Exception de conformité acceptée en cours -> NON ÉLIGIBLE à une alerte active (statut SUPPRESSED, le FAIL technique subsiste).
7. Faible sévérité sans impact opérationnel direct -> NON ÉLIGIBLE.
"""

from typing import Any, Dict, Optional, Tuple


def evaluate_alert_eligibility(
    candidate: Dict[str, Any],
    site_context: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str, Optional[str]]:
    """Détermine si un constat, événement ou fait est éligible pour devenir une Alerte opérationnelle.

    Retourne:
        (is_eligible: bool, eligibility_reason: str, suppression_reason: Optional[str])
    """
    site_ctx = site_context or {}
    site_trust = site_ctx.get("trust_state", "UNKNOWN")
    governing_coverage = site_ctx.get("governing_coverage", 100)

    # 1. Règle absolue : les lacunes de connaissances (KnowledgeGap) ne créent jamais d'alerte opérationnelle
    if candidate.get("is_knowledge_gap") or candidate.get("finding_type") == "knowledge_gap":
        return False, "Les lacunes de connaissance (KnowledgeGap) reflètent des limites d'inventaire et ne constituent pas une alerte opérationnelle", None

    # 2. Règle absolue : fonctionnalité non supportée / non applicable (ex. show vrrp unsupported)
    if candidate.get("is_unsupported") or candidate.get("evidence_state") in ("unsupported", "not_applicable"):
        return False, "Fonctionnalité non supportée ou non applicable par l'équipement ; ne constitue pas une défaillance", None

    # 3. Règle absolue : passage d'un PASS à UNKNOWN causé uniquement par l'obsolescence d'une preuve > 48h
    # Ne doit JAMAIS générer d'alerte critique.
    if candidate.get("event_type") == "compliance_degradation":
        prev = candidate.get("previous_state")
        curr = candidate.get("current_state")
        if prev == "PASS" and curr == "UNKNOWN":
            return False, "La dégradation préventive d'un PASS en UNKNOWN pour preuve obsolète (> 48h) préserve l'incertitude mais ne crée pas d'alerte opérationnelle", None

    # 4. Règle Ngaoundéré : switches manquants dans une cartographie LIMITED
    # Si le site est à gouvernance limitée sans preuve d'outage (ping/power), l'absence de nœuds est une lacune, pas une panne.
    if site_trust == "LIMITED" and governing_coverage < 50:
        if candidate.get("target") in ("missing_topology", "unpolled_switches", "topology_inconsistency", "campus_topology"):
            return False, "Inventaire limité à gouvernance partielle (insufficient_knowledge) : l'absence d'équipements non collectés reste une insuffisance de connaissance, pas une panne de site", None

    # 5. Règle Beach : liens de cœur obsolètes et HSRP configured_only sans console
    # Les commutateurs cœurs muets lors de la collecte ne fabriquent pas une panne HSRP ou une rupture topologique active.
    if candidate.get("target") == "hsrp" and candidate.get("evidence_state") in ("configured_only", "state_unknown"):
        return False, "HSRP configuré sans retour d'état opérationnel live : preuve incomplète documentée, aucune fausse panne opérationnelle fabriquée", None

    if candidate.get("finding_type") == "topology" and candidate.get("stale"):
        # Les liens obsolètes sont signalés dans la vérité réseau mais ne fabriquent pas d'alerte d'interruption topologique
        if not candidate.get("confirmed_down"):
            return False, "Liens de cœur obsolètes (> 48h) documentés dans la Vérité Réseau sans preuve active de coupure physique", None

    # 6. Règle de maintenance : fenêtre de maintenance active en cours
    if candidate.get("in_maintenance_window"):
        return False, "Symptôme attendu observé durant une fenêtre de maintenance active : constat et événement préservés, alerte supprimée temporairement", "maintenance_window"

    # 7. Règle de conformité : exception acceptée en cours de validité
    # Le FAIL technique de conformité est préservé, mais l'alerte normale est supprimée
    if candidate.get("has_accepted_exception"):
        return False, "Constat couvert par une exception de conformité formellement approuvée et non expirée", "accepted_exception"

    # 8. Vulnérabilités sans confirmation : les CVE 'possible' (version présente sans preuve d'activation) ne génèrent pas d'alerte critique
    if candidate.get("finding_type") == "vulnerability":
        applicability = candidate.get("applicability_state") or candidate.get("details", {}).get("applicability")
        if applicability in ("possible", "not_applicable", "unknown"):
            # Seules les vulnérabilités formellement confirmées (fonction activée) sont éligibles comme alertes opérationnelles
            return False, "Vulnérabilité potentielle (version logicielle) sans preuve d'activation de la fonctionnalité vulnérable : maintenu en veille d'assurance sans alerte immédiate", None

    # 9. Sévérité minimale : les constats purement informatifs (INFO / BASSE sans impact) ne requièrent pas d'alerte immédiate
    src_sev = (candidate.get("source_severity") or candidate.get("severity") or "").upper()
    if src_sev in ("INFO", "LOW", "BASSE", "INFORMATIONAL") and not candidate.get("is_active_outage"):
        return False, "Sévérité informative ou basse sans dégradation opérationnelle immédiate", None

    # Si tous les garde-fous sont passés avec succès, le constat/événement est éligible
    reason = candidate.get("eligibility_rationale") or f"Éligibilité validée : sévérité {src_sev}, preuve confirmée et impact opérationnel qualifié."
    return True, reason, None

