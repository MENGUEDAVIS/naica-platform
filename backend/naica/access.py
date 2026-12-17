"""Accès par vue (R4) : profil (posture) → vues autorisées → droit par vue (aucun / lecture / écriture).

Trois couches, de la plus large à la plus fine :
1. le RÔLE (viewer / operator / admin) reste le plafond : il décide de ce qu'on a le droit de MODIFIER (`require_*`, inchangé) ;
2. le PROFIL (persona) donne un accès par défaut à un ensemble de vues ;
3. des DROITS PAR COMPTE (`view_grants`) ajustent une vue précise : aucun, lecture ou écriture.

Compatibilité : un compte SANS profil et SANS droit propre garde l'accès historique complet (rien ne casse au déploiement).
Un compte avec profil ou droit propre est RESTREINT : toute route non rattachée à une vue autorisée est refusée (refus par défaut).
Un administrateur garde toujours la gestion des comptes (jamais d'auto-verrouillage).
"""
import re
from typing import Any, Dict, List, Optional, Tuple

NONE, READ, WRITE = "none", "read", "write"
LEVELS = (NONE, READ, WRITE)
_RANK = {NONE: 0, READ: 1, WRITE: 2}

VIEWS: Dict[str, str] = {
    "vue_ensemble": "Vue d'ensemble", "direction": "Pilotage DSI", "parc": "Parc / Inventaire", "serveurs": "Serveurs",
    "ipam": "IPAM / Adressage", "cartographie": "Cartographie", "wan": "Météo WAN", "pannes": "Pannes & isolement",
    "derive": "Dérive d'inventaire", "alertes": "Alertes", "incidents": "Incidents", "vulnerabilites": "Vulnérabilités",
    "conformite": "Conformité", "fortigate": "FortiGate", "cycle_de_vie": "Cycle de vie", "veille": "Veille externe",
    "criticite": "Criticité métier", "couverture": "Couverture & validation", "rapports": "Rapports", "collectes": "Collectes",
    "assistant": "Assistant IA", "utilisateurs": "Utilisateurs", "parametres": "Paramètres",
    # Vues granulaires (Vague 2)
    "synthese_audit": "Synthèse sécurité & conformité",
    "securite_l2": "Sécurité des ports (L2)",
    "politiques_pare_feu": "Politiques pare-feu",
    "changements": "Demandes de changement",
    "archives_config": "Archive des configurations",
    "resilience": "Résilience",
    "capacite": "Capacité",
    "topologie_l3": "Topologie L3 & BGP",
    # Vague 3
    "a_traiter": "À traiter",
    "pilotage_it": "Pilotage Responsable IT",
    "situations": "Situations",
    "preuves": "Preuves (fiche équipement en lecture)",
    "approbation_changements": "Approbation des changements",
    "mise_en_service": "Mise en service",
    "maintenances": "Maintenances opérateurs",
}

_ALL = list(VIEWS)
_op = ["maintenances", "a_traiter", "situations", "vue_ensemble", "parc", "serveurs", "ipam", "cartographie", "wan", "pannes", "derive", "alertes", "incidents",
       "assistant", "collectes"]

PROFILE_DEFAULTS: Dict[str, Dict[str, str]] = {
    # Le DSI voit le pilotage, les sites (lecture), les incidents majeurs (lecture), le renouvellement, la veille et les rapports ;
    # il DÉCLARE la criticité métier. Aucun accès IPAM, équipements bruts, SSH, changements ni administration.
    "dsi": {
        "direction": READ, "veille": READ, "criticite": WRITE, "rapports": READ,
        "cartographie": READ, "incidents": READ, "cycle_de_vie": READ, "wan": READ,
        "couverture": READ, "maintenances": READ,
    },
    "it_manager": {**{v: WRITE for v in _ALL if v not in ("utilisateurs", "parametres")}, "parametres": READ},  # inclut approbation_changements
    "network_operator": {
        **{v: WRITE for v in _op},
        "changements": WRITE, "archives_config": WRITE, "topologie_l3": WRITE, "resilience": WRITE, "capacite": WRITE,
        "direction": READ, "conformite": READ, "cycle_de_vie": READ, "veille": READ, "vulnerabilites": READ,
        "couverture": READ, "rapports": READ, "fortigate": READ, "securite_l2": READ, "politiques_pare_feu": READ,
    },
    "security_auditor": {
        "direction": READ, "vulnerabilites": READ, "conformite": READ, "fortigate": READ, "cycle_de_vie": READ,
        "veille": READ, "criticite": READ, "couverture": READ, "rapports": READ, "alertes": READ,
        "synthese_audit": READ, "securite_l2": READ, "politiques_pare_feu": READ, "resilience": READ,
        "preuves": READ, "situations": READ, "maintenances": READ, "derive": READ, "assistant": READ,
        "cartographie": READ, "incidents": READ,
    },
}

# (motif sur le chemin après /api/v1, vues acceptées). Le premier motif qui correspond gagne ; ordre = du plus précis au plus large.
_S = r"(?:/|$)"
ROUTE_VIEWS: List[Tuple[str, Tuple[str, ...]]] = [
    (r"^sites/[^/]+/(outage-analysis|state-history|single-points-of-failure)", ("pannes", "cartographie")),
    (r"^sites/[^/]+/(assurance|operations)", ("cartographie", "conformite", "cycle_de_vie")),
    (r"^sites" + _S, ("cartographie", "pannes", "derive")),
    (r"^outages" + _S, ("pannes",)),
    (r"^topology/(live-trace|path-trace)" + _S, ("cartographie", "wan")),
    (r"^topology" + _S, ("cartographie",)),
    (r"^inventory/drift" + _S, ("derive",)),
    (r"^inventory" + _S, ("derive", "parc")),
    (r"^overview" + _S, ("vue_ensemble",)),
    (r"^executive/business-criticality" + _S, ("criticite",)),
    (r"^criticality" + _S, ("criticite",)),
    (r"^(executive|decisions|risks)" + _S, ("direction",)),
    (r"^(renewal-plan|renewal|lifecycle|knowledge-gaps)" + _S, ("cycle_de_vie", "direction")),
    (r"^watch" + _S, ("veille",)),
    (r"^sources" + _S, ("veille", "parametres")),
    (r"^devices" + _S, ("parc", "preuves", "pannes", "derive", "serveurs", "ipam")),
    (r"^assets/[^/]+/(lifecycle|identity|vulnerabilities|upgrade|summary)" + _S, ("cycle_de_vie", "direction", "parc", "preuves")),
    (r"^(device|assets|edit|evidence-conflicts|discovery)" + _S, ("parc", "preuves")),
    (r"^servers" + _S, ("serveurs",)),
    (r"^ipam" + _S, ("ipam",)),
    (r"^wan" + _S, ("wan",)),
    (r"^links" + _S, ("wan", "cartographie")),
    (r"^wifi" + _S, ("parc",)),
    (r"^flux" + _S, ("wan",)),
    (r"^alerts" + _S, ("alertes",)),
    (r"^(incidents|tickets|ticketing)" + _S, ("incidents",)),
    (r"^(cves|findings)" + _S, ("vulnerabilites",)),
    (r"^(compliance|baselines|evaluate)" + _S, ("conformite",)),
    (r"^fortigate" + _S, ("fortigate", "politiques_pare_feu")),
    (r"^netops/changes/[^/]+/approve" + _S, ("approbation_changements",)),
    (r"^netops/changes" + _S, ("changements",)),
    (r"^netops/vault" + _S, ("archives_config",)),
    (r"^netops" + _S, ("changements", "archives_config")),
    (r"^events/realtime" + _S, ("alertes",)),
    (r"^events" + _S, ("alertes", "incidents")),
    (r"^capacity" + _S, ("capacite", "vue_ensemble")),
    (r"^simulator" + _S, ("resilience",)),
    (r"^security/hygiene" + _S, ("securite_l2", "politiques_pare_feu", "synthese_audit", "conformite")),
    (r"^netflow" + _S, ("capacite", "parc")),
    (r"^inventory-correction" + _S, ("derive", "parc")),
    (r"^(work-queue|a-traiter)" + _S, ("a_traiter",)),
    (r"^(situations)" + _S, ("situations",)),
    (r"^(pilotage-it)" + _S, ("pilotage_it",)),
    (r"^commissioning" + _S, ("mise_en_service",)),
    (r"^operator-maintenances" + _S, ("maintenances",)),
    (r"^module-coverage" + _S, ("couverture",)),
    (r"^reports" + _S, ("rapports",)),
    (r"^(collections|jobs|scheduler|operations)" + _S, ("collectes",)),
    (r"^(assistant|ai|search|investigate)" + _S, ("assistant",)),
    (r"^history" + _S, ("vue_ensemble", "parc")),
    (r"^users" + _S, ("utilisateurs",)),
    (r"^connectors/external-alerts" + _S, ("alertes", "parametres")),
    (r"^connectors/netbox-diff" + _S, ("derive", "parc", "parametres")),
    (r"^connectors" + _S, ("parametres",)),
    (r"^(settings|system|notifications|validation|validations)" + _S, ("parametres",)),
]
# Écritures qui ne modifient rien : une question à l'assistant, la génération d'un rapport, un test de joignabilité en lecture.
READ_LIKE_POST = re.compile(r"^(assistant|ai|search|investigate|reports/generate|simulator/what-if|topology/live-trace)(?:/|$)")
SHARED = re.compile(r"^(health|ready|me|freshness)(?:/|$)")      # toujours permis à un compte authentifié


def views_for(path: str) -> Optional[Tuple[str, ...]]:
    p = path.strip("/")
    if p.startswith("api/v1/"):
        p = p[len("api/v1/"):]
    for pat, views in ROUTE_VIEWS:
        if re.search(pat, p):
            return views
    return None


def needed_level(method: str, path: str) -> str:
    p = path.strip("/")
    if p.startswith("api/v1/"):
        p = p[len("api/v1/"):]
    if method.upper() in ("GET", "HEAD", "OPTIONS") or READ_LIKE_POST.search(p):
        return READ
    return WRITE


def effective_access(persona: Optional[str], grants: Dict[str, str], role: Optional[str] = None) -> Dict[str, Any]:
    """{restricted, views{view: level}}. Compte sans profil ni droit propre : non restreint (accès historique)."""
    if not persona and not grants:
        return {"restricted": False, "views": {v: WRITE for v in VIEWS}}
    base = dict(PROFILE_DEFAULTS.get(persona or "", {}))
    for v, lvl in grants.items():
        if v in VIEWS and lvl in LEVELS:
            base[v] = lvl
    if role == "admin":
        base["utilisateurs"] = WRITE            # jamais d'auto-verrouillage de l'administration des comptes
    return {"restricted": True, "views": {v: base.get(v, NONE) for v in VIEWS}}


def decide(method: str, path: str, access: Dict[str, Any]) -> Tuple[bool, str]:
    """(autorisé, raison). Non restreint : toujours oui."""
    if not access.get("restricted"):
        return True, "unrestricted"
    p = path.strip("/")
    if p.startswith("api/v1/"):
        p = p[len("api/v1/"):]
    if SHARED.search(p):
        return True, "shared"
    views = views_for(path)
    if views is None:
        return False, "route non rattachée à une vue (refus par défaut)"
    need = _RANK[needed_level(method, path)]
    best = max((_RANK[access["views"].get(v, NONE)] for v in views), default=0)
    if best >= need:
        return True, "ok"
    return False, "droit %s requis sur la vue %s" % (needed_level(method, path), " / ".join(VIEWS[v] for v in views))


# Vue qui conditionne chaque famille de résultats de la recherche globale et du contexte de l'assistant.
SEARCH_KIND_VIEW: Dict[str, str] = {
    "site": "cartographie", "device": "parc", "alert": "alertes", "incident": "incidents",
    "cve": "vulnerabilites", "ticket": "incidents", "treatment": "incidents",
}


# L'audit global de l'assistant lit TOUTE la base : il exige la lecture de ces trois vues.
FULL_AUDIT_VIEWS = ("parc", "conformite", "vulnerabilites")


def can_run_full_audit(access: Dict[str, Any]) -> bool:
    allowed = readable_views(access)
    return allowed is None or all(v in allowed for v in FULL_AUDIT_VIEWS)


def readable_views(access: Dict[str, Any]) -> Optional[frozenset]:
    """None = compte non restreint (tout est lisible) ; sinon l'ensemble des vues lisibles (read ou write).

    Sert à borner ce que l'assistant et la recherche ont le droit de LIRE pour le compte : sans cela,
    un profil obtiendrait par l'assistant ce que l'interface lui refuse."""
    if not access.get("restricted"):
        return None
    return frozenset(v for v, lvl in (access.get("views") or {}).items() if lvl != NONE)
