"""
Planificateur « VLAN 1 / VLAN de gestion ».

Il n'existe pas de VLAN cible par défaut : aucune option ne propose « VLAN 999 » ou autre valeur codée en dur.
Une migration n'est recommandée que si les prérequis sont établis par des faits (Network Truth, running-config,
attestation humaine explicite) ; sinon on propose d'abord un durcissement intermédiaire, puis, en dernier recours,
une exception encadrée.
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional

from naica.compliance import model as M
from naica.compliance.planners.common import PlanInput, prereq, attested
from naica.compliance.treatment import (
    CommandBlock, TreatmentOption, TreatmentPlan, MET, UNMET, UNKNOWN_P,
)
from naica.parsers import expand_vlan_list, parse_l3_interfaces

MGMT_POLICY, TRUNK_POLICY = "NAICA-MGMT-005", "NAICA-L2-001"


def _carries(spec: Optional[str], vid: str) -> Optional[bool]:
    s = (spec or "").strip().lower()
    if not s:
        return None
    if s == "all":
        return True
    try:
        return int(vid) in expand_vlan_list(s)
    except ValueError:
        return None


def build_plan(pi: PlanInput) -> TreatmentPlan:
    dev, ctx, site = pi.device, pi.ctx, pi.site
    host, ip = dev["hostname"], dev.get("ip")
    cfg = ctx.running_config or ""
    em, et = pi.evaluations.get(MGMT_POLICY), pi.evaluations.get(TRUNK_POLICY)
    mgmt_fail = em is not None and em.state == M.FAIL
    trunk_fail = et is not None and et.state == M.FAIL
    l3 = parse_l3_interfaces(cfg)
    hit = next((i for i in l3 if i["ip"] == ip), None)
    mgmt_cidr = hit["cidr"] if hit else None
    sub = site.subnet(mgmt_cidr) if (site.known and mgmt_cidr) else None
    gw_owners = set((sub or {}).get("gateway", {}).get("owners", []) if sub and sub.get("gateway") else [])
    jump = dev.get("jump_host_hostname")

    # ---- co-dépendances : équipements dont la gestion vit dans le même sous-réseau ----
    dependents: List[str] = []
    if site.known and mgmt_cidr:
        net = ipaddress.ip_network(mgmt_cidr, strict=False)
        for n in site.m["nodes"]:
            try:
                if n["id"] != host and n.get("known") and n.get("ip") and ipaddress.ip_address(n["ip"]) in net:
                    dependents.append(n["id"])
            except ValueError:
                continue
    # ---- trunks vers les voisins, classés d'après les preuves de liens ----
    trunk_facts: List[Dict[str, Any]] = []
    for l in (site.links_of(host) if site.known else []):
        peer = site.peer(l, host)
        port = l["from_port"] if l["from"] == host else l["to_port"]
        carries1 = _carries((l.get("trunk") or {}).get("vlans"), "1") if l.get("trunk") else None
        role = ("passerelle du sous-réseau de gestion" if peer in gw_owners else
                "dépend du même sous-réseau de gestion" if peer in dependents else
                "rebond NAICA" if peer == jump else "aucune dépendance de gestion observée")
        trunk_facts.append({"port": port, "peer": peer, "carries_vlan1": carries1, "role": role,
                            "independent": role == "aucune dépendance de gestion observée", "evidence_state": l["evidence"]["state"]})
    jump_in_vlan1 = bool(jump and site.known and site.node(jump) and site.node(jump).get("ip") and mgmt_cidr
                         and _in(site.node(jump)["ip"], mgmt_cidr))

    # ---- option A : migration vers un VLAN de gestion dédié ----
    cands = site.mgmt_candidates() if site.known else []
    target = str(pi.attestations.get("target_vlan") or "") or None
    tv = site.vlan(target) if (target and site.known) else None
    if target and tv is None:
        p_target = prereq("target-vlan", f"VLAN cible {target} présent dans le modèle du site", UNMET, [f"VLAN {target} inconnu sur ce site"], "network_truth")
    elif tv is not None:
        p_target = prereq("target-vlan", f"VLAN cible {target} choisi par un opérateur", MET,
                          [f"VLAN {target} « {tv.get('name')} » ; choix attesté par {pi.attested_by or 'un opérateur'}"], "attestation")
    elif cands:
        p_target = prereq("target-vlan", "VLAN de gestion cible choisi", UNKNOWN_P,
                          ["candidat(s) observé(s) : " + ", ".join(f"VLAN {c['id']} « {c['name']} » {c['subnets'][0]}" for c in cands)
                           + " — à confirmer (aucun choix automatique)"], "network_truth", "Attester le VLAN cible (target_vlan).")
    else:
        p_target = prereq("target-vlan", "VLAN de gestion dédié identifié", UNMET,
                          ["aucun VLAN ressemblant à un VLAN de gestion avec sous-réseau ET passerelle dans ce site"], "network_truth",
                          "Concevoir le VLAN de gestion (plan d'adressage, passerelle) puis l'attester.")
    cv = tv or (cands[0] if len(cands) == 1 and not target else None)
    p_sub = prereq("target-subnet-gateway", "Le VLAN cible a un sous-réseau et une passerelle établis",
                   (MET if cv and cv["gateway"]["evidence"]["state"] == "confirmed" else UNKNOWN_P if cv else UNKNOWN_P),
                   ([f"VLAN {cv['id']} : {cv['subnets'][0]} ; passerelle {cv['gateway']['ip']} ({cv['gateway']['type']}, preuve {cv['gateway']['evidence']['state']})"] if cv else ["VLAN cible non déterminé"]),
                   "network_truth")
    p_def = prereq("target-on-device", "Le VLAN cible est défini sur cet équipement",
                   (MET if cv and host in cv.get("defined_on", []) else UNMET if cv else UNKNOWN_P),
                   ([f"VLAN {cv['id']} défini sur : {', '.join(cv.get('defined_on', [])) or 'aucun équipement'}"] if cv else []), "network_truth",
                   "Créer le VLAN sur l'équipement et sur le chemin (show vlan).")
    if cv:
        carr = [(t, _carries(_trunk_spec(site, host, t["port"]), cv["id"])) for t in trunk_facts]
        st = (UNMET if any(c is False for _, c in carr) else MET if carr and all(c for _, c in carr) else UNKNOWN_P)
        p_carry = prereq("target-on-path", "Le VLAN cible est transporté sur les trunks du chemin de gestion", st,
                         [f"{t['peer']} via {t['port']} : {'oui' if c else 'non' if c is False else 'liste non collectée'}" for t, c in carr] or ["aucun trunk de chemin identifié"],
                         "network_truth", "Vérifier show interfaces trunk des deux extrémités.")
    else:
        p_carry = prereq("target-on-path", "Le VLAN cible est transporté sur les trunks du chemin de gestion", UNKNOWN_P, [], "none")
    fh = [g for g in (site.m or {}).get("fhrp", []) if cv and g["vlan"] == cv["id"]] if site.known else []
    p_fhrp = prereq("gateway-stable", "La passerelle du VLAN cible est stable (HSRP/VRRP observé, sans conflit)",
                    (MET if not fh or all(g["state"] == "observed" and g.get("active") and not g["active"].get("conflict") for g in fh)
                     else UNMET if any(g["state"] == "conflict" for g in fh) else UNKNOWN_P),
                    [f"{g['protocol'].upper()} groupe {g['group']} : {g['state']}" for g in fh] or ["pas de FHRP sur ce VLAN ou VLAN non déterminé"], "network_truth",
                    "Collecter show standby / show vrrp.")
    p_ip = attested(pi, "new_ip", "free-ip", "Une adresse libre est allouée dans le sous-réseau cible", "Réserver l'adresse (IPAM) puis l'attester (new_ip).")
    p_reach = attested(pi, "naica_reachability", "naica-reachability", "NAICA joint le sous-réseau cible (routage / pare-feu)",
                       "Vérifier la route entre le serveur NAICA et le sous-réseau cible (egress/Network Truth) puis l'attester.")
    p_console = attested(pi, "console_fallback", "console-fallback", "Un accès console / hors-bande est disponible", "Confirmer l'accès console.")
    p_dep = (prereq("dependents", "Aucun autre équipement ne dépend du VLAN 1 pour sa gestion", MET, ["aucun voisin dans le sous-réseau de gestion actuel"], "network_truth")
             if not dependents else
             attested(pi, "dependents_plan", "dependents", f"Séquence de migration validée pour {len(dependents)} équipement(s) du même sous-réseau",
                      "Migrer l'ensemble du sous-réseau de gestion selon un ordre validé : " + ", ".join(dependents[:8])))
    p_jump = prereq("jump-host", "Le rebond de NAICA n'est pas dans le VLAN 1 migré",
                    UNMET if jump_in_vlan1 else MET, [f"rebond {jump} dans {mgmt_cidr}"] if jump_in_vlan1 else ["pas de rebond dans le sous-réseau de gestion actuel"], "inventory")
    new_mask = str(ipaddress.ip_network(cv["subnets"][0], strict=False).netmask) if cv else "<MASQUE>"
    gw_ip = cv["gateway"]["ip"] if cv else "<PASSERELLE>"
    tvid = cv["id"] if cv else "<VLAN-CIBLE>"
    A_apply = [f"interface Vlan{tvid}", f" ip address {pi.attestations.get('new_ip') or '<NOUVELLE-IP>'} {new_mask}", " no shutdown", "exit",
               f"ip default-gateway {gw_ip}"]
    A_clean = ["interface Vlan1", " no ip address"]
    paramsA = [p for p in {"<VLAN-CIBLE>": tvid, "<NOUVELLE-IP>": pi.attestations.get("new_ip") or "<NOUVELLE-IP>", "<MASQUE>": new_mask,
                           "<PASSERELLE>": gw_ip}.values() if p.startswith("<")]
    A = TreatmentOption(
        id="migrate-mgmt-vlan", title="Migrer la gestion vers un VLAN de gestion dédié",
        objective="Sortir le plan de gestion du VLAN 1 vers un réseau dédié, routé et filtré.",
        risk_reduction="high", risk_reduction_note="Supprime l'exposition de la gestion au VLAN par défaut ; permet ensuite de retirer le VLAN 1 des trunks.",
        operational_impact="Perte de gestion de l'équipement pendant le changement d'adresse si le chemin n'est pas prêt ; effet en cascade sur les équipements du même sous-réseau.",
        prerequisites=[p_target, p_sub, p_def, p_carry, p_fhrp, p_ip, p_reach, p_dep, p_jump, p_console],
        affected_assets=[host] + dependents, dependencies=[
            "VLAN cible créé sur tout le chemin et autorisé sur les trunks", "SVI/passerelle du VLAN cible opérationnelle (FHRP stable)",
            "inventaire NAICA et coffre mis à jour avec la nouvelle IP après validation"]
            + ([f"équipements du même sous-réseau à traiter ensemble : {', '.join(dependents)}"] if dependents else []),
        validation_steps=["Ping/SSH vers la NOUVELLE adresse depuis NAICA avant de toucher à Vlan1", "Collecte complète via la nouvelle IP",
                          "Seulement ensuite : retirer l'adresse de Vlan1 (phase cleanup) puis le VLAN 1 des trunks"],
        rollback_strategy="Appliquer sans write memory ; en cas d'échec, console : retirer la nouvelle SVI et rétablir l'adresse de Vlan1 (la phase cleanup n'est pas appliquée avant validation).",
        commands=[CommandBlock(host, A_apply, "apply", paramsA, "Créer la SVI de gestion dans le VLAN cible"),
                  CommandBlock(host, A_clean, "cleanup", [], "Après validation seulement : libérer le VLAN 1")],
        automation_level="approval_required")

    # ---- option B : durcissement intermédiaire ----
    b_cmds: List[CommandBlock] = []
    vty_acl = bool(re.search(r"^\s+access-class \S+ in", cfg, re.M))
    if not vty_acl:
        b_cmds.append(CommandBlock(host, ["ip access-list standard NAICA-MGMT-SRC", " permit <SOURCE-NAICA>", " deny any log",
                                          "line vty 0 4", " access-class NAICA-MGMT-SRC in"], "apply", ["<SOURCE-NAICA>"], "Filtrer la source des sessions de gestion"))
    indep = [t for t in trunk_facts if t["independent"] and t["carries_vlan1"] is not False]
    if trunk_fail and indep:
        b_cmds.append(CommandBlock(host, [c for t in indep for c in (f"interface {t['port']}", " switchport trunk allowed vlan remove 1")], "apply", [],
                                   "Retirer le VLAN 1 des seuls trunks sans dépendance de gestion observée : " + ", ".join(t["port"] for t in indep)))
    blocked_t = [t for t in trunk_facts if not t["independent"] and t["carries_vlan1"] is not False]
    B = TreatmentOption(
        id="interim-hardening", title="Durcir le plan de gestion en attendant la migration",
        objective="Réduire l'exposition du VLAN 1 sans déplacer la gestion.",
        risk_reduction="medium", risk_reduction_note="Filtre les sources d'administration et élague le VLAN 1 là où la gestion ne passe pas ; le VLAN 1 reste le support de gestion.",
        operational_impact="L'ACL coupe toute source non listée ; l'élagage ne concerne que des trunks sans dépendance observée.",
        prerequisites=[attested(pi, "naica_source", "naica-source", "La source des sessions NAICA (IP) est connue pour l'ACL", "Indiquer l'IP source du serveur NAICA (naica_source)"),
                       attested(pi, "collector_path", "collector-path", "Le chemin de NAICA vers l'équipement ne passe pas par les trunks élagués", "Confirmer d'où NAICA joint l'équipement (collector_path)"),
                       p_console],
        affected_assets=[host], dependencies=[f"trunks conservés car chemin de gestion : {', '.join(t['port'] + '→' + t['peer'] for t in blocked_t)}"] if blocked_t else [],
        validation_steps=["Nouvelle session depuis chaque source légitime avant de fermer l'ancienne", "Collecte NAICA réussie après changement", "Réévaluer NAICA-L2-001 / NAICA-MGMT-002"],
        rollback_strategy="Ne pas sauvegarder avant validation ; réajouter « switchport trunk allowed vlan add 1 » et retirer l'access-class.",
        commands=b_cmds, automation_level="assisted")

    # ---- option « élaguer le VLAN 1 des trunks » (gestion déjà hors VLAN 1) ----
    prune_t = [t for t in trunk_facts if t["carries_vlan1"] is not False]
    P = TreatmentOption(
        id="prune-vlan1-trunks", title="Retirer le VLAN 1 des trunks (la gestion est déjà hors VLAN 1)",
        objective="Cesser de transporter le VLAN par défaut sur les liaisons inter-équipements.", risk_reduction="medium",
        risk_reduction_note="Réduit le domaine de diffusion du VLAN 1 et les protocoles de contrôle qui y transitent.",
        operational_impact="Perte de toute équipement dont la gestion reste dans le VLAN 1 derrière ces trunks.",
        prerequisites=[prereq("mgmt-off-vlan1", "La gestion de cet équipement n'est pas dans le VLAN 1", MET if (em and em.state == M.PASS) else UNKNOWN_P,
                              [em.reason] if em else [], "running_config"),
                       prereq("peers-off-vlan1", "Les voisins des trunks n'ont pas leur gestion dans le VLAN 1",
                              MET if prune_t and all(_peer_mgmt_off_vlan1(site, t["peer"]) is True for t in prune_t)
                              else UNMET if any(_peer_mgmt_off_vlan1(site, t["peer"]) is False for t in prune_t) else UNKNOWN_P,
                              [f"{t['peer']} : {_peer_state(site, t['peer'])}" for t in prune_t], "network_truth"),
                       p_console],
        affected_assets=[host] + [t["peer"] for t in prune_t], dependencies=["autres équipements derrière ces trunks"],
        validation_steps=["show interfaces trunk : VLAN 1 absent de la liste active", "Aucun équipement du site devenu injoignable pour NAICA (collecte complète)"],
        rollback_strategy="Ne pas sauvegarder avant validation ; « switchport trunk allowed vlan add 1 » sur les mêmes interfaces.",
        commands=[CommandBlock(host, [c for t in prune_t for c in (f"interface {t['port']}", " switchport trunk allowed vlan remove 1")], "apply", [], "Retirer le VLAN 1")] if prune_t else [],
        automation_level="approval_required")

    C = TreatmentOption(
        id="exception", title="Exception acceptée (justifiée, bornée, avec mesures compensatoires)",
        objective="Assumer l'écart tant que la migration n'est pas possible.", risk_reduction="low",
        risk_reduction_note="Aucune réduction technique : le résultat reste FAIL, la gouvernance le couvre.", operational_impact="Aucun.",
        prerequisites=[prereq("exc", "Justification, propriétaire, expiration, mesures compensatoires", UNKNOWN_P, [], "none",
                              "POST /api/v1/compliance/exceptions — mesures compensatoires proposées : ACL VTY, SSH seul, journalisation, surveillance NAICA")],
        affected_assets=[host], dependencies=["approbateur différent du propriétaire"], validation_steps=["Revue avant expiration"],
        rollback_strategy="Révoquer l'exception.", commands=[], automation_level="advisory")

    opts = [A, B, P, C] if not mgmt_fail else [A, B, C]
    if trunk_fail and not mgmt_fail:
        opts = [P, B, C]
    for o in opts:
        o.finalize(dev.get("id"))

    # ---- recommandation ----
    why: List[str] = []
    rec: Optional[str] = None
    states = {"mgmt": em.state if em else None, "trunk": et.state if et else None}
    if not mgmt_fail and not trunk_fail:
        why.append("Ni la gestion sur VLAN 1 ni le VLAN 1 sur les trunks ne sont en échec : aucun traitement recommandé"
                   + (" (certaines évaluations sont UNKNOWN : collecter les preuves manquantes)." if M.UNKNOWN in states.values() else "."))
    elif mgmt_fail:
        why.append(f"La gestion ({ip}) est portée par Vlan1.")
        if A.ready:
            rec = "migrate-mgmt-vlan"
            why.append("Tous les prérequis de la migration sont établis : migration recommandée, avec approbation.")
        else:
            why.append("Migration non recommandée MAINTENANT : " + " ; ".join(A.blockers[:6]) + ("…" if len(A.blockers) > 6 else "") + ".")
            if dependents:
                why.append(f"{len(dependents)} autre(s) équipement(s) partagent ce sous-réseau de gestion : ils doivent être traités ensemble.")
            if B.commands:
                rec = "interim-hardening"
                why.append("Action recommandée d'abord : durcissement intermédiaire (ACL de gestion, élagage des trunks sans dépendance).")
            else:
                rec = "exception"
                why.append("Aucune mesure intermédiaire applicable avec les preuves actuelles : exception encadrée en dernier recours.")
    else:
        why.append("La gestion n'est pas dans le VLAN 1, mais des trunks le transportent encore.")
        if P.ready:
            rec = "prune-vlan1-trunks"
            why.append("Prérequis établis : retrait du VLAN 1 recommandé, avec approbation.")
        else:
            why.append("Retrait non recommandé maintenant : " + " ; ".join(P.blockers[:5]) + ".")
            rec = "interim-hardening" if B.commands else "exception"
    for o in opts:
        o.recommended = o.id == rec
        if o.recommended:
            o.why = list(why)
    return TreatmentPlan(
        policy_id=MGMT_POLICY if mgmt_fail else TRUNK_POLICY, hostname=host,
        assessment={"mgmt_vlan1": states["mgmt"], "vlan1_on_trunks": states["trunk"],
                    "reason": " | ".join(x.reason for x in (em, et) if x and x.state == M.FAIL) or "aucun échec",
                    "evaluator_version": (em or et).evaluator_version if (em or et) else None},
        options=opts, recommended_option_id=rec, recommendation=why,
        evidence_used=[e.to_dict() for x in (em, et) if x for e in x.evidence],
        unknowns=[p.description for o in opts for p in o.prerequisites if p.status == UNKNOWN_P][:12],
        safety={"dependents": dependents, "management_subnet": mgmt_cidr, "trunks": trunk_facts,
                "existing_management_vlan_candidates": [c["id"] for c in cands]})


def _in(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def _trunk_spec(site, host: str, port: str) -> Optional[str]:
    for l in site.links_of(host):
        if port in (l["from_port"], l["to_port"]) and l.get("trunk"):
            return l["trunk"].get("vlans")
    return None


def _peer_mgmt_off_vlan1(site, peer: str) -> Optional[bool]:
    n = site.node(peer) if site.known else None
    if not n or not n.get("ip"):
        return None
    s = site.subnet_of_ip(n["ip"])
    if not s or not s.get("vlan_ids"):
        return None
    return "1" not in s["vlan_ids"]


def _peer_state(site, peer: str) -> str:
    v = _peer_mgmt_off_vlan1(site, peer)
    return "gestion hors VLAN 1" if v else "gestion dans le VLAN 1" if v is False else "VLAN de gestion non établi"
