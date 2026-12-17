"""
Planificateur cycle de vie / vulnérabilités : Durcir · Mettre à niveau · Remplacer · Accepter temporairement · Réunir des preuves d'abord.

Règles (testées) :
  - cycle de vie ou applicabilité INCONNUS  -> « réunir des preuves d'abord » (jamais un FAIL, jamais un remplacement) ;
  - avis applicable + release corrigée compatible dans la branche -> candidat de MISE À NIVEAU (conseil, prérequis inconnus signalés) ;
  - avis applicable sans release corrigée supportée et matériel hors support -> candidat de REMPLACEMENT ;
  - aucune mise à niveau ni remplacement automatique : ces options n'ont AUCUNE commande ; seul un durcissement ciblé (fonction exposée
    inutile) peut porter des commandes, soumises aux garde-fous du mode édition et à l'approbation.
"""

from typing import Any, Dict, List, Optional

from naica.compliance import model as M
from naica.compliance.planners.common import PlanInput, prereq
from naica.compliance.treatment import CommandBlock, TreatmentOption, TreatmentPlan, MET, UNMET, UNKNOWN_P

HARDEN_COMMANDS = {"http_server": ["no ip http server", "no ip http secure-server"], "smart_install": ["no vstack"]}


def build_plan(pi: PlanInput, policy_id: str = "NAICA-LIFE-003") -> TreatmentPlan:
    return _build(pi, pi.device["hostname"], policy_id)


def _build(pi: PlanInput, host: str, policy_id: Optional[str] = None) -> TreatmentPlan:
    from naica.assurance import service
    dev = pi.device
    ident = service.identity_for(dev)
    unknowns: List[str] = []
    lc = service.lifecycle_view(ident) if ident else None
    st = service.stored_assessment(dev)
    up = service.upgrade_for(dev, lc, st) if ident else {"readiness": "insufficient_evidence"}
    policy_id = policy_id or "NAICA-LIFE-003"
    ev = pi.evaluations.get(policy_id)
    hw = (lc or {}).get("hardware", {}).get("presentation", {}).get("status", "unknown")
    sw = (lc or {}).get("software", {}).get("presentation", {}).get("status", "unknown")
    apps = [a for a in st["applicability"] if a["state"] in ("confirmed", "possible")]
    confirmed = [a for a in apps if a["state"] == "confirmed"]
    if hw == "unknown":
        unknowns.append("cycle de vie du matériel (PID exact + source datée)")
    if sw == "unknown":
        unknowns.append("cycle de vie du train logiciel")
    if not st["applicability"]:
        unknowns.append("applicabilité des avis (PSIRT non interrogé ou identité insuffisante)")
    if ident and ident["product"]["exact_pid"]["state"] != "confirmed":
        unknowns.append("PID exact confirmé (`show inventory`)")

    gather = TreatmentOption(
        id="gather-evidence", title="Réunir les preuves d'abord",
        objective="Établir l'identité exacte, les jalons de cycle de vie et l'applicabilité avant toute décision d'investissement.",
        risk_reduction="low", risk_reduction_note="Aucune réduction directe : sans preuve, aucune décision défendable.",
        operational_impact="Aucun (lecture seule).",
        prerequisites=[prereq("evidence-pid", "PID exact confirmé", MET if ident and ident["product"]["exact_pid"]["state"] == "confirmed" else UNKNOWN_P, [], "none",
                              "collecter `show inventory` (lecture seule)"),
                       prereq("evidence-lifecycle", "Jalons de cycle de vie datés (matériel et logiciel)", MET if hw != "unknown" and sw != "unknown" else UNKNOWN_P, [], "none",
                              "importer l'export du portail Cisco (/api/v1/sources/lifecycle-import) ou activer l'API EoX")],
        affected_assets=[host], dependencies=["accès console lecture seule", "export constructeur / contrat"],
        validation_steps=["Relancer la découverte lecture seule", "Vérifier que les lacunes PRODUCT_PID_UNKNOWN / LIFECYCLE_SOURCE_MISSING disparaissent"],
        rollback_strategy="Sans objet.", commands=[], automation_level="advisory")

    harden_blocks: List[CommandBlock] = []
    feats = []
    for a in confirmed:
        adv = st["advisories"].get(a["advisory_id"], {})
        for r in adv.get("required_features", []):
            if r["feature"] in HARDEN_COMMANDS:
                feats.append(r["feature"])
    for f in sorted(set(feats)):
        harden_blocks.append(CommandBlock(host, HARDEN_COMMANDS[f], "apply", [], f"Désactiver la fonction exigée par l'avis ({f})"))
    harden = TreatmentOption(
        id="harden", title="Durcir : désactiver la fonction exposée",
        objective="Supprimer la condition d'exploitation (fonction exigée par l'avis) sans changer de logiciel.",
        risk_reduction="medium", risk_reduction_note="Efficace uniquement si la fonction n'est pas utilisée ; ne corrige pas la faille.",
        operational_impact="Perte de la fonction désactivée (ex. interface web).",
        prerequisites=[prereq("feature-unused", "La fonction n'est pas utilisée (attestation)", UNKNOWN_P, [], "none", "attestation d'un exploitant")],
        affected_assets=[host], dependencies=[], validation_steps=["Relire la configuration : la fonction est désactivée", "Relancer l'évaluation d'applicabilité"],
        rollback_strategy="Rétablir la ligne supprimée (sans write memory avant validation).", commands=harden_blocks,
        automation_level="approval_required" if harden_blocks else "advisory")

    cand = up.get("candidate")
    upgrade = TreatmentOption(
        id="upgrade", title="Mettre à niveau vers une release corrigée (candidat, à valider)",
        objective="Corriger les avis applicables par une release de la même branche contenant le correctif.",
        risk_reduction="high" if cand else "low",
        risk_reduction_note=(f"candidat {cand['release']} ({cand['basis']})" if cand else "aucun candidat identifié : " + "; ".join(up.get("blockers") or ["indéterminé"])),
        operational_impact="Rechargement de l'équipement (et de toute la pile) ; coupure sans redondance validée.",
        prerequisites=[prereq(p["id"], p["detail"], {"met": MET, "unmet": UNMET}.get(p["status"], UNKNOWN_P), [], "none", p.get("how_to_establish"))
                       for p in up.get("prerequisites", [])] or [prereq("candidate", "Release candidate identifiée", UNKNOWN_P, [], "none")],
        affected_assets=[host], dependencies=["fenêtre de changement", "image validée par l'exploitant"],
        validation_steps=["Pré-checks (espace flash, ROMMON, licence)", "Post-checks : version, voisins, FHRP, LACP"],
        rollback_strategy="Conserver l'image actuelle en `boot system` de secours (faisabilité inconnue tant que `dir flash:` n'est pas collecté).",
        commands=[], automation_level="approval_required" if up.get("automation_level") == "approval_required" else "advisory")

    replace = TreatmentOption(
        id="replace", title="Planifier le remplacement du matériel",
        objective="Sortir d'un matériel/train sans correctif supporté.",
        risk_reduction="high", risk_reduction_note="Seule option durable quand aucune release corrigée supportée n'existe pour ce matériel.",
        operational_impact="Projet de remplacement (achat, migration de configuration, bascule).",
        prerequisites=[prereq("hw-support-ended", "Matériel hors support constructeur (jalon daté)", MET if hw in ("end_of_support", "end_of_security_support") else UNKNOWN_P if hw == "unknown" else UNMET,
                              [f"statut matériel : {hw}"], "none", "jalon de cycle de vie matériel daté requis")],
        affected_assets=[host], dependencies=["budget", "plan de renouvellement (/api/v1/renewal-plan)"],
        validation_steps=["Validation du dimensionnement", "Plan de bascule et retour arrière"], rollback_strategy="Conserver l'équipement en place jusqu'à validation.",
        commands=[], automation_level="advisory")

    exc = TreatmentOption(
        id="exception", title="Accepter temporairement (exception gouvernée)",
        objective="Documenter un écart assumé avec expiration et mesures compensatoires.", risk_reduction="low",
        risk_reduction_note="La gouvernance couvre l'écart ; l'état technique reste inchangé.", operational_impact="Aucun.",
        prerequisites=[prereq("exc-justification", "Justification, propriétaire, expiration, mesures compensatoires", UNKNOWN_P, [], "none", "POST /api/v1/compliance/exceptions")],
        affected_assets=[host], dependencies=["approbateur différent du propriétaire"], validation_steps=["Revue avant expiration"],
        rollback_strategy="Révoquer l'exception.", commands=[], automation_level="advisory")

    opts = [gather, harden, upgrade, replace, exc]
    for o in opts:
        o.finalize(dev.get("id"))

    why: List[str] = []
    rec: Optional[str] = None
    if ev is None or ev.state == M.UNKNOWN or (ev.state != M.FAIL and unknowns):
        rec = "gather-evidence"
        why.append("Preuves insuffisantes pour décider : " + ("; ".join(unknowns) if unknowns else "évaluation UNKNOWN") + ". Un manque de preuve n'est pas un échec de conformité.")
    elif ev.state == M.FAIL:
        if up.get("readiness") in ("candidate_identified", "candidate_prerequisites_unknown"):
            rec = "upgrade"
            why.append(f"Release corrigée {cand['release'] if cand else '?'} dans la même branche : mise à niveau candidate (conseil ; prérequis inconnus : {', '.join(up.get('unknowns', [])) or 'aucun'}).")
        elif up.get("readiness") in ("no_fix_available", "train_change_required") and hw in ("end_of_support", "end_of_security_support"):
            rec = "replace"
            why.append("Avis applicable, aucune release corrigée dans la branche installée et matériel hors support : remplacement candidat.")
        elif up.get("readiness") in ("no_fix_available", "train_change_required"):
            rec = "gather-evidence"
            why.append("Aucune release corrigée dans la branche ; le support matériel n'est pas établi : réunir les preuves (matrice de compatibilité, jalons matériel) avant de conclure au remplacement.")
        elif harden_blocks:
            rec = "harden"
            why.append("Fonction exigée par l'avis activée : durcissement possible en attendant le correctif.")
        else:
            rec = "gather-evidence"
            why.append("Non-conformité constatée mais aucune option actionnable établie par les faits.")
    else:
        why.append("Aucun écart constaté : aucun traitement recommandé.")
    for o in opts:
        o.recommended = o.id == rec
        o.why = [f"Recommandée : {why[-1]}"] if o.recommended else []
    return TreatmentPlan(policy_id=policy_id, hostname=host,
                         assessment={"state": ev.state if ev else None, "reason": ev.reason if ev else "non évalué", "evaluator_version": ev.evaluator_version if ev else None},
                         options=opts, recommended_option_id=rec, recommendation=why,
                         evidence_used=[e.to_dict() for e in (ev.evidence if ev else [])], unknowns=unknowns,
                         safety={"automatic_upgrade": False, "automatic_replacement": False,
                                 "note": "Aucune mise à niveau ni remplacement n'est exécuté par NAICA ; les options sont consultatives."})
