"""
Recommandation de mise à niveau logicielle — CONSULTATIVE uniquement (advisory / approval_required). Aucune commande,
aucun téléchargement d'image, aucune exécution : NAICA n'a pas de chemin de mise à niveau automatique (le mode édition
refuse déjà `boot system` / `archive download`).

Champs distincts : release installée · releases affectées · première release corrigée (avis) · release recommandée par
le constructeur (table curée, sinon null) · candidat de mise à niveau. « La dernière version » n'est JAMAIS une
recommandation. Un prérequis majeur inconnu est signalé tel quel (`prerequisites_unknown`), pas supposé satisfait.
"""

import re
from typing import Any, Dict, List, Optional

from naica.assurance.identity import compare_release, normalize_version

MAJOR_PREREQS = ("hardware_compatibility", "known_upgrade_path", "licensing", "rommon_bootloader")


def _prereq(pid: str, status: str, detail: str, how: Optional[str] = None) -> Dict[str, Any]:
    return {"id": pid, "status": status, "detail": detail, "how_to_establish": how}


def _hw_compat(identity: Dict[str, Any], candidate_ver: Dict[str, Any], data: Dict[str, Any]) -> Dict[str, Any]:
    pid_fact = (identity.get("product") or {}).get("exact_pid") or {}
    if pid_fact.get("state") != "confirmed":
        return _prereq("hardware_compatibility", "unknown", f"PID exact {pid_fact.get('state', 'unknown')} : compatibilité non vérifiable",
                       "obtenir `show inventory` (PID exact) puis la matrice de compatibilité Cisco (Software Download / Release Notes)")
    pid = pid_fact["value"].upper()
    for e in (data or {}).get("compatibility", []):
        if re.search(e.get("pid_regex", "^$"), pid, re.I) and e.get("os_family") == candidate_ver.get("family") \
                and e.get("train") == candidate_ver.get("train"):
            st = "met" if e.get("status") == "supported" else "unmet"
            return _prereq("hardware_compatibility", st, f"table curée : {e.get('status')} ({e.get('source_url') or 'sans URL'})")
    return _prereq("hardware_compatibility", "unknown", f"aucune entrée de compatibilité pour {pid} / {candidate_ver.get('train')}",
                   "consulter les Release Notes de la release candidate pour ce PID ; ajouter l'entrée à la table curée avec son URL")


def recommend_upgrade(identity: Dict[str, Any], applicability: List[Dict[str, Any]], advisories: Dict[str, Dict[str, Any]],
                      lifecycle_presentation: Optional[Dict[str, Any]] = None, provider_data: Optional[Dict[str, Any]] = None,
                      ha_context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    sw = identity.get("software") or {}
    fam = (sw.get("os_family") or {}).get("value")
    ver = sw.get("version") or {}
    raw = sw.get("version_raw")
    out: Dict[str, Any] = {
        "asset": identity.get("hostname"), "installed": {"release": raw, "train": ver.get("train"), "os_family": fam},
        "vulnerable_to": [], "not_applicable": [], "first_fixed": [], "minimum_fixed_in_train": None,
        "vendor_recommended": None, "candidate": None, "readiness": "insufficient_evidence", "prerequisites": [],
        "operational": {}, "blockers": [], "unknowns": [], "why": [], "automation_level": "advisory",
        "latest_is_not_recommended": True, "executes_nothing": True,
        "note": "Conseil uniquement : aucune mise à niveau n'est lancée par NAICA ; toute action requiert approbation et fenêtre de changement."}
    if not fam or not ver:
        out["why"].append("Famille d'OS ou version non établie : aucune recommandation possible.")
        out["unknowns"].append("identité logicielle")
        return out

    for a in applicability:
        adv = advisories.get(a["advisory_id"], {})
        if a["state"] in ("confirmed", "possible"):
            out["vulnerable_to"].append({"advisory_id": a["advisory_id"], "state": a["state"], "cvss": adv.get("cvss"),
                                         "severity": adv.get("vendor_severity"), "cve_ids": adv.get("cve_ids", [])})
        elif a["state"] == "not_applicable":
            out["not_applicable"].append(a["advisory_id"])

    # Releases corrigées de la branche installée
    needed: List[Dict[str, Any]] = []
    no_fix: List[str] = []
    cross_train_only: List[str] = []
    for v in out["vulnerable_to"]:
        adv = advisories.get(v["advisory_id"], {})
        fixes = adv.get("first_fixed") or []
        in_train = []
        for fx in fixes:
            nv = normalize_version(fam, fx)
            if nv and compare_release(ver, nv) is not None:
                in_train.append((nv, fx))
        out["first_fixed"].append({"advisory_id": v["advisory_id"], "first_fixed": fixes,
                                   "in_installed_train": [fx for _, fx in in_train]})
        if not fixes:
            no_fix.append(v["advisory_id"])
        elif not in_train:
            cross_train_only.append(v["advisory_id"])
        else:
            needed.append(min(in_train, key=lambda t: t[0]["comparable"]))   # par avis : première release corrigée de la branche ; entre avis : la plus haute exigée

    lc_status = (lifecycle_presentation or {}).get("status", "unknown")
    sw_unsupported = lc_status in ("end_of_security_support", "end_of_support")

    if not out["vulnerable_to"] and not sw_unsupported:
        out["readiness"] = "not_needed"
        out["why"].append("Aucun avis confirmé ou possible pour cet équipement : aucune mise à niveau n'est indiquée par les avis connus.")
        if not applicability:
            out["unknowns"].append("avis non évalués (PSIRT non interrogé ou version inconnue)")
        return out
    if sw_unsupported:
        out["why"].append(f"Le train logiciel installé est en statut « {lc_status} » : une correction dans ce train n'est plus attendue.")
        out["blockers"].append("train logiciel hors support de sécurité")
    if no_fix:
        out["blockers"].append("aucune release corrigée publiée pour : " + ", ".join(no_fix))
    if cross_train_only:
        out["blockers"].append("correctifs publiés uniquement dans d'autres trains pour : " + ", ".join(cross_train_only))

    if sw_unsupported or no_fix or cross_train_only:
        out["readiness"] = "no_fix_available" if no_fix and not cross_train_only else "train_change_required"
        out["why"].append("Pas de candidat dans la branche installée : un changement de train (ou un remplacement matériel si le matériel ne supporte pas "
                          "un train supporté) serait nécessaire — à instruire, pas à décider ici.")
        out["unknowns"].append("trains supportés par ce matériel (matrice de compatibilité non disponible)")
        return out

    min_fixed_ver, min_fixed_raw = max(needed, key=lambda t: t[0]["comparable"])
    out["minimum_fixed_in_train"] = min_fixed_raw

    # Release recommandée par le constructeur (table curée), jamais « la dernière »
    rec = None
    for r in (provider_data or {}).get("recommended", []):
        nv = normalize_version(fam, r.get("release"))
        c = compare_release(nv, min_fixed_ver)
        if nv and nv.get("train") == ver.get("train") and c is not None and c >= 0:
            rec = r
            break
    if rec:
        out["vendor_recommended"] = {"release": rec["release"], "source_url": rec.get("source_url"), "retrieved_at": rec.get("retrieved_at")}
    cand_raw = rec["release"] if rec else min_fixed_raw
    cand_ver = normalize_version(fam, cand_raw)
    out["candidate"] = {"release": cand_raw, "train": cand_ver.get("train"),
                        "basis": ("release recommandée par le constructeur (table curée), ≥ première release corrigée" if rec
                                  else "plus petite release corrigée de la branche installée (première release corrigée des avis applicables)"),
                        "same_train": True}
    out["why"].append(f"{len(out['vulnerable_to'])} avis confirmé(s)/possible(s) ; première release corrigée dans la branche {ver.get('train')} : {min_fixed_raw}.")

    # Prérequis
    pre = [_hw_compat(identity, cand_ver, provider_data or {}),
           _prereq("known_upgrade_path", "unknown", f"chemin {raw} → {cand_raw} non documenté dans les sources de NAICA",
                   "vérifier la note de version (upgrade path / ROMMON) de la release candidate"),
           _prereq("licensing", "unknown", "niveau de licence courant : " + (str((sw.get("license") or {}).get("level") or "inconnu"))
                   + " ; droit d'usage de la release candidate non vérifié", "vérifier le niveau de licence et le contrat Cisco"),
           _prereq("rommon_bootloader", "unknown", "ROMMON/bootloader courant : " + str(sw.get("rommon") or "inconnu")
                   + " ; version minimale exigée par la candidate non connue", "lire la note de version : exigence ROMMON minimale"),
           _prereq("release_train", "met", "même branche que la release installée (pas de changement de train)")]
    stack = identity.get("stack_members") or []
    if len(stack) > 1:
        bad = [m for m in stack if (m.get("state") or "ready") not in ("ready",)]
        pre.append(_prereq("stack_vss_ha", "unknown" if bad else "met",
                           f"pile de {len(stack)} membres" + (f" ; membres non « Ready » : {[m['member'] for m in bad]}" if bad else " ; tous « Ready »")
                           + " — mise à niveau de pile coordonnée (rechargement de tous les membres)"))
    else:
        pre.append(_prereq("stack_vss_ha", "met", "équipement unique (aucune pile détectée)"))
    if ha_context and ha_context.get("peers"):
        pre.append(_prereq("ha_peer_sequencing", "unknown", "pair(s) FHRP/HA observé(s) : " + ", ".join(ha_context["peers"])
                           + " — séquencer pair par pair", "planifier standby d'abord, vérifier la bascule"))
    pre.append(_prereq("flash_space_rollback", "unknown", "espace flash et image de repli non collectés (`dir flash:` hors collecte)",
                       "vérifier l'espace libre, conserver l'image actuelle comme `boot system` de secours"))
    out["prerequisites"] = pre
    out["operational"] = {
        "reboot_required": True, "reboot_basis": "remplacement d'image IOS/IOS-XE : rechargement nécessaire (fait de plate-forme)",
        "stack_members": len(stack) or 1, "ha_peers": (ha_context or {}).get("peers", []),
        "rollback_feasibility": "unknown", "rollback_note": "dépend de l'espace flash et du maintien de l'image actuelle",
        "change_window": "requise ; impact : coupure du site/segment pendant le rechargement sans redondance validée",
    }
    major = [p for p in pre if p["id"] in MAJOR_PREREQS]
    unmet = [p for p in major if p["status"] == "unmet"]
    unknown = [p for p in major if p["status"] == "unknown"]
    out["unknowns"] = [p["id"] for p in pre if p["status"] == "unknown"]
    if unmet:
        out["readiness"] = "blocked"
        out["blockers"].extend(f"{p['id']}: {p['detail']}" for p in unmet)
        out["candidate"]["usable"] = False
    elif unknown:
        out["readiness"] = "candidate_prerequisites_unknown"
        out["automation_level"] = "advisory"
        out["why"].append("Candidat identifié, mais des prérequis majeurs sont inconnus (" + ", ".join(p["id"] for p in unknown) + ") : recommandation consultative, non planifiable en l'état.")
    else:
        out["readiness"] = "candidate_identified"
        out["automation_level"] = "approval_required"
    return out
