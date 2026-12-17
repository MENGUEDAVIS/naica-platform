"""
Planificateur Telnet -> SSH.

Principe : « transport input ssh » n'est recommandé qu'une fois établi, PAR DES FAITS, que NAICA (et l'humain) ne
perdront pas l'accès. Sinon la première action est de valider / créer un accès SSH (en conservant Telnet le temps
de la validation).

Leçon opérationnelle CFAO (switches PoE, SSH « Cisco-1.25 ») : un équipement peut être joignable en Telnet sans que NAICA
se soit jamais authentifié en SSH (échanges de clés SHA-1, Paramiko ≥ 5 incompatible, compte absent). Basculer en
SSH seul à ce stade coupe la gestion.
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional

from naica.compliance import model as M
from naica.compliance.evaluators import blocks
from naica.compliance.planners.common import PlanInput, prereq, attested, fresh
from naica.compliance.treatment import (
    CommandBlock, TreatmentOption, TreatmentPlan, MET, UNMET, UNKNOWN_P,
)

POLICY = "NAICA-MGMT-001"


def _ssh_capability(pi: PlanInput) -> Dict[str, Any]:
    out = pi.ctx.extra.get("show_ip_ssh", "") or ""
    ver = pi.ctx.extra.get("show_version", "") or ""
    if re.search(r"SSH Enabled", out, re.I):
        return {"status": MET, "evidence": ["show ip ssh : " + re.search(r"SSH Enabled[^\n]*", out, re.I).group(0).strip()], "source": "running_config"}
    if re.search(r"SSH Disabled", out, re.I):
        return {"status": UNMET, "evidence": ["show ip ssh : SSH Disabled (clés RSA absentes)"], "source": "running_config"}
    if re.search(r"K9", ver):
        return {"status": UNKNOWN_P, "evidence": ["image cryptographique (K9) ; état SSH/clés non collecté (show ip ssh absent)"], "source": "running_config"}
    return {"status": UNKNOWN_P, "evidence": ["ni show ip ssh ni image identifiable"], "source": "none"}


def _accounts(cfg: str) -> Dict[str, Any]:
    users = [l for l in cfg.splitlines() if re.match(r"^username\s+\S+", l.strip(), re.I)]
    aaa = bool(re.search(r"^aaa new-model", cfg, re.M | re.I))
    vty = blocks(cfg, r"line vty\b")
    login_local = any(re.match(r"login local\s*$", b, re.I) for _h, body in vty for b in body)
    login_auth = any(re.match(r"login authentication\s+\S+", b, re.I) for _h, body in vty for b in body)
    return {"users": len(users), "aaa": aaa, "login_local": login_local, "login_auth": login_auth}


def _permit_network(entry: str):
    """Réseau autorisé par une entrée d'ACL `permit …` : 'any', un IPv4Network, ou None (entrée non lisible / deny)."""
    m = re.search(r"\bpermit\s+(?:ip\s+|tcp\s+)?(?:(any)\b|host\s+(\d+\.\d+\.\d+\.\d+)|(\d+\.\d+\.\d+\.\d+)(?:\s+(\d+\.\d+\.\d+\.\d+))?)", entry, re.I)
    if not m:
        return None
    if m.group(1):
        return "any"
    try:
        if m.group(2):
            return ipaddress.ip_network(f"{m.group(2)}/32")
        wild = m.group(4) or "0.0.0.0"
        mask = ipaddress.ip_address(int(ipaddress.ip_address("255.255.255.255")) ^ int(ipaddress.ip_address(wild)))
        return ipaddress.ip_network(f"{m.group(3)}/{mask}", strict=False)
    except ValueError:
        return None


def _acl_permits_collector(pi: PlanInput) -> Dict[str, Any]:
    cfg = pi.ctx.running_config or ""
    vty = blocks(cfg, r"line vty\b")
    names = {m.group(1) for _h, body in vty for b in body for m in [re.match(r"access-class (\S+) in", b, re.I)] if m}
    if not names:
        return {"status": MET, "evidence": ["aucune ACL sur les VTY : la source NAICA n'est pas filtrée"], "source": "running_config"}
    if not pi.collector_ip:
        return {"status": UNKNOWN_P, "evidence": [f"ACL VTY {', '.join(sorted(names))} présente ; IP source de NAICA non configurée"], "source": "running_config"}
    from naica.compliance.evaluators import _acl_entries
    for n in names:
        for e in _acl_entries(cfg, n) or []:
            net = _permit_network(e)
            if net == "any":
                return {"status": MET, "evidence": [f"ACL {n} : « {e} »"], "source": "running_config"}
            if net is not None and ipaddress.ip_address(pi.collector_ip) in net:
                return {"status": MET, "evidence": [f"ACL {n} : « {e} » couvre {pi.collector_ip}"], "source": "running_config"}
    return {"status": UNMET, "evidence": [f"aucune entrée des ACL VTY ne couvre {pi.collector_ip}"], "source": "running_config"}


def build_plan(pi: PlanInput) -> TreatmentPlan:
    dev, ctx = pi.device, pi.ctx
    host = dev["hostname"]
    ev = pi.evaluations.get(POLICY)
    cfg = ctx.running_config or ""
    protocol = (dev.get("protocol") or "").lower() or None
    jump = bool(dev.get("requires_jump"))
    jump_host = dev.get("jump_host_hostname")
    f = fresh(pi)

    # ---- faits ----
    ssh_validated = prereq(
        "ssh-validated", "NAICA s'est déjà authentifié en SSH sur cet équipement",
        MET if (protocol == "ssh" and f) else UNMET if protocol == "telnet" else UNKNOWN_P,
        ([f"inventaire : protocole ssh ; dernière observation {ctx.collected_at}"] if protocol == "ssh" and f
         else [f"inventaire : protocole {protocol} — NAICA n'a jamais prouvé d'accès SSH"] if protocol == "telnet"
         else [f"protocole {protocol or 'inconnu'}, observation {'ancienne' if f is False else 'absente'}"]),
        "inventory", "Basculer l'inventaire en SSH, lancer « test_connect » : une collecte SSH réussie valide ce prérequis.")
    cap = _ssh_capability(pi)
    ssh_cap = prereq("ssh-capable", "L'équipement a SSH actif (image crypto, clés RSA)", cap["status"], cap["evidence"], cap["source"],
                     "Collecter « show ip ssh » (désormais inclus dans la collecte) ; sinon générer les clés (option A).")
    acc = _accounts(cfg)
    has_acct = acc["users"] > 0 or acc["aaa"]
    account = prereq("account", "Compte local ou AAA utilisable pour SSH (login local/authentication)",
                     MET if (acc["users"] > 0 and acc["login_local"]) or (acc["aaa"] and acc["login_auth"])
                     else UNMET if not has_acct else UNKNOWN_P,
                     [f"{acc['users']} compte(s) local(aux) ; aaa new-model={acc['aaa']} ; login local={acc['login_local']} ; login authentication={acc['login_auth']}"],
                     "running_config", "Créer un compte nominatif (privilège 15) et « login local » sur les VTY.")
    domain = bool(re.search(r"^ip domain[- ]name\s+\S+", cfg, re.M | re.I))
    crypto = prereq("crypto-prereq", "Nom de domaine IP défini (requis pour générer les clés RSA) et SSH v2",
                    MET if (domain and re.search(r"^ip ssh version 2", cfg, re.M | re.I)) else UNMET if not domain else UNKNOWN_P,
                    [f"ip domain-name : {'oui' if domain else 'absent'} ; ip ssh version 2 : {'oui' if re.search(r'^ip ssh version 2', cfg, re.M | re.I) else 'non vu'}"],
                    "running_config", "ip domain-name <DOMAINE> puis crypto key generate rsa modulus 2048.")
    a = _acl_permits_collector(pi)
    acl = prereq("mgmt-acl", "L'ACL de gestion (VTY) autorise la source de NAICA", a["status"], a["evidence"], a["source"],
                 "Renseigner l'IP source de NAICA (collection.collector_ip) pour permettre la vérification.")
    path = prereq("access-path", "Le chemin d'accès de NAICA n'utilise pas Telnet",
                  UNMET if jump else MET if protocol == "ssh" else UNKNOWN_P,
                  ([f"accès via le pivot {jump_host or '?'} : le pivot NAICA ouvre « telnet <ip> » depuis le rebond (implémentation actuelle) — il ne sait pas faire SSH"] if jump
                   else [f"accès direct, protocole {protocol or 'inconnu'}"]),
                  "inventory", "Joindre l'équipement en direct, ou étendre le pivot NAICA au SSH, avant de couper Telnet.")
    console = attested(pi, "console_fallback", "console-fallback", "Un accès console / hors-bande est disponible en cas de perte de gestion",
                       "Confirmer l'accès console (attestation) — aucune collecte ne peut le prouver.")

    # ---- sécurité d'un passage SSH seul immédiat ----
    crit = [ssh_validated, account, path, acl]
    hard_unmet = [p for p in crit if p.status == UNMET]
    unknown = [p for p in crit + [ssh_cap] if p.status == UNKNOWN_P]
    if hard_unmet:
        verdict = "NOT_SAFE"
    elif unknown or console.status != MET:
        verdict = "UNKNOWN"
    else:
        verdict = "SAFE"
    safety = {"immediate_ssh_only": verdict,
              "reasons": [f"{p.description} : {p.evidence[0] if p.evidence else p.status}" for p in hard_unmet]
                         + ([f"non établi : {p.description}" for p in unknown] if verdict != "NOT_SAFE" else [])}

    # ---- options ----
    vty_lines = [h.replace("line ", "").strip() for h, _ in blocks(cfg, r"line vty\b")] or ["vty 0 4"]
    prep_cmds = []
    params: List[str] = []
    if not domain:
        prep_cmds.append("ip domain-name <DOMAINE>"); params.append("<DOMAINE>")
    if cap["status"] != MET:
        prep_cmds.append("crypto key generate rsa modulus 2048")
    prep_cmds.append("ip ssh version 2")
    if not has_acct:
        prep_cmds += ["username <COMPTE> privilege 15 secret <SECRET>"]; params += ["<COMPTE>", "<SECRET>"]
    prep_cmds += ["line vty 0 4", " login local", " transport input ssh telnet"]
    A = TreatmentOption(
        id="validate-ssh", title="Valider / créer l'accès SSH (Telnet conservé le temps de la validation)",
        objective="Établir qu'une session SSH authentifiée de NAICA fonctionne avant toute coupure de Telnet.",
        risk_reduction="low", risk_reduction_note="Ne ferme pas Telnet : réduit surtout le risque de la migration qui suit.",
        operational_impact="Aucune coupure : Telnet reste autorisé ; génération de clé RSA (quelques secondes de charge).",
        prerequisites=[crypto, account],
        affected_assets=[host], dependencies=["inventaire NAICA : protocole ssh + identifiants du coffre",
                                              "chaîne SSH Cisco-1.25 / Paramiko < 5 (voir config_collector)"],
        validation_steps=["Basculer l'inventaire de l'équipement en ssh", "Lancer test_connect (show version) : authentification SSH réussie",
                          "Relancer la collecte complète et vérifier un nouvel observed_at"],
        rollback_strategy="Retirer le compte / la configuration ajoutés ; Telnet n'ayant pas été coupé, aucun accès n'est perdu.",
        commands=[CommandBlock(host, prep_cmds, "prepare", params, "Préparer SSH en conservant Telnet")],
        automation_level="assisted")
    B_cmds = ["ip access-list standard NAICA-MGMT-SRC", " permit <SOURCE-NAICA>", " deny any log", "line vty 0 4", " access-class NAICA-MGMT-SRC in"]
    B = TreatmentOption(
        id="restrict-telnet", title="Restreindre Telnet par ACL en attendant SSH",
        objective="Limiter les sources pouvant utiliser Telnet à NAICA et aux postes d'administration.",
        risk_reduction="medium", risk_reduction_note="Réduit l'exposition sans supprimer l'écoute en clair sur le chemin autorisé.",
        operational_impact="Perte d'accès pour toute source non listée, y compris le rebond si absent de l'ACL.",
        prerequisites=[acl, console],
        affected_assets=[host], dependencies=["liste des sources d'administration légitimes (NAICA, rebond, postes)"],
        validation_steps=["Ouvrir une nouvelle session depuis une source autorisée AVANT de fermer l'ancienne", "Vérifier le refus depuis une source non autorisée"],
        rollback_strategy="Ne pas sauvegarder (write memory) avant validation ; retirer « access-class » sur les VTY.",
        commands=[CommandBlock(host, B_cmds, "apply", ["<SOURCE-NAICA>"], "ACL de gestion")] if not _has_vty_acl(cfg) else [],
        automation_level="assisted")
    C = TreatmentOption(
        id="ssh-only", title="Passer les VTY en SSH seul",
        objective="Supprimer Telnet du plan de gestion.", risk_reduction="high",
        risk_reduction_note="Ferme l'écoute en clair ; satisfait NAICA-MGMT-001.",
        operational_impact="Toute session Telnet (dont l'accès historique de NAICA) cesse de fonctionner.",
        prerequisites=[ssh_validated, ssh_cap, account, crypto, acl, path, console],
        affected_assets=[host], dependencies=["accès SSH de NAICA validé", "aucun outil tiers dépendant de Telnet sur cet équipement"],
        validation_steps=["Appliquer SANS write memory", "Ouvrir une NOUVELLE session SSH depuis NAICA (test_connect) avant de quitter la session courante",
                          "Si OK : write memory ; sinon : annuler (voir retour arrière)"],
        rollback_strategy="Appliquer sans sauvegarder : en cas d'échec, accès console puis « transport input ssh telnet » ou rechargement sans write memory.",
        commands=[CommandBlock(host, ["line vty 0 4", " transport input ssh"] + ([" exit", "line vty 5 15", " transport input ssh"] if any("5" in v for v in vty_lines) else []),
                               "apply", [], "SSH seul sur les VTY")],
        automation_level="approval_required")
    D = TreatmentOption(
        id="exception", title="Exception acceptée (temporaire)",
        objective="Documenter un écart assumé le temps de la migration.", risk_reduction="low",
        risk_reduction_note="Aucune réduction technique : la gouvernance couvre l'écart, le FAIL reste FAIL.",
        operational_impact="Aucun.",
        prerequisites=[prereq("exc-justification", "Justification, propriétaire, date d'expiration, mesures compensatoires", UNKNOWN_P, [], "none",
                              "POST /api/v1/compliance/exceptions (mesures compensatoires suggérées : option « restreindre Telnet par ACL »)")],
        affected_assets=[host], dependencies=["approbateur différent du propriétaire"],
        validation_steps=["Revue avant expiration"], rollback_strategy="Révoquer l'exception.",
        commands=[], automation_level="advisory")
    opts = [A, B, C, D]
    if jump:
        opts.insert(0, TreatmentOption(
            id="fix-access-path", title="Adapter le chemin d'accès de NAICA (le pivot utilise Telnet)",
            objective="Permettre à NAICA de joindre l'équipement sans Telnet.", risk_reduction="low",
            risk_reduction_note="Prérequis de toute migration SSH sur un équipement derrière un rebond.",
            operational_impact="Aucun sur l'équipement.", prerequisites=[path], affected_assets=[host, jump_host or "rebond"],
            dependencies=["évolution de ConfigCollector._connect_with_pivot (SSH depuis le rebond) ou accès direct à l'équipement"],
            validation_steps=["Collecte réussie sans Telnet"], rollback_strategy="Sans objet.", commands=[], automation_level="advisory"))
    for o in opts:
        o.finalize(dev.get("id"))

    # ---- recommandation (déterministe, expliquée) ----
    why: List[str] = []
    if ev is None or ev.state != M.FAIL:
        rec = None
        why.append("La politique NAICA-MGMT-001 n'est pas en échec sur cet équipement : aucun traitement recommandé.")
    else:
        why.append("Telnet est non conforme.")
        C_opt = next(o for o in opts if o.id == "ssh-only")
        if C_opt.ready:
            rec = "ssh-only"
            why.append("Tous les prérequis d'une migration SSH seule sont établis par des faits : traitement recommandé, avec approbation.")
        else:
            if verdict == "NOT_SAFE":
                why.append("La migration SSH seule immédiate n'est PAS SÛRE : " + " ; ".join(safety["reasons"]) + ".")
            else:
                why.append("La sûreté d'une migration SSH seule n'est pas établie : " + " ; ".join(safety["reasons"]) + ".")
            if jump:
                rec = "fix-access-path"
                why.append("Première action recommandée : adapter le chemin d'accès de NAICA (le pivot ouvre Telnet depuis le rebond).")
            elif ssh_validated.status != MET:
                rec = "validate-ssh"
                why.append("Première action recommandée : valider/créer l'accès SSH (Telnet conservé).")
            else:
                rec = "restrict-telnet"
                why.append("Prérequis résiduels non établis : restreindre Telnet par ACL en attendant de les lever.")
    for o in opts:
        o.recommended = o.id == rec
        o.why = ([f"Recommandée : {why[-1]}"] if o.recommended else [])
    return TreatmentPlan(
        policy_id=POLICY, hostname=host,
        assessment={"state": ev.state if ev else None, "reason": ev.reason if ev else "non évalué",
                    "evaluator_version": ev.evaluator_version if ev else None},
        options=opts, recommended_option_id=rec, recommendation=why,
        evidence_used=[e.to_dict() for e in (ev.evidence if ev else [])],
        unknowns=[f"{p.description}" for p in [ssh_validated, ssh_cap, account, crypto, acl, path, console] if p.status == UNKNOWN_P],
        safety=safety)


def _has_vty_acl(cfg: str) -> bool:
    return any(re.match(r"access-class \S+ in", b, re.I) for _h, body in blocks(cfg, r"line vty\b") for b in body)
