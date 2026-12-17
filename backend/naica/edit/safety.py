"""
Verrou de sécurité de l'exécution de configuration LIVE (RC2 Phase 0, GAP-003).

L'état RC offline exige :
    CONTROLLED_CHANGE_VALIDATION_EXECUTED = false
    PHASE_B_REQUIRES_EXPLICIT_APPROVAL    = true
Aucune écriture de configuration sur un équipement réel ne doit donc être
disponible par défaut.

Le verrou est un réglage de DÉPLOIEMENT, lu dans l'environnement du processus
(`NAICA_LIVE_CONFIG_APPLY_ENABLED`). Il n'est volontairement PAS lisible depuis
settings.yaml : ce fichier est modifiable via l'API de paramètres, donc un
compte applicatif pourrait lever lui-même le verrou. Le défaut est « verrouillé » ;
seule une valeur explicitement vraie (1/true/yes/on) l'ouvre.

Le verrou est appliqué CÔTÉ SERVEUR, au point de passage unique (`submit_job`),
revérifié à l'exécution (`_run_job`) et par l'endpoint REST. Cacher un bouton
ou demander un `confirm()` n'est pas un contrôle de sécurité.

L'activation (Phase B) exige une autorisation opérationnelle séparée, future et
explicite ; elle n'est pas donnée par ce changement.
"""

import os
from typing import Any, Dict

ENV_VAR = "NAICA_LIVE_CONFIG_APPLY_ENABLED"
LOCK_CODE = "LIVE_CONFIG_APPLY_LOCKED"
LOCK_MESSAGE = (
    "Application de configuration live verrouillée (LIVE_CONFIG_APPLY_ENABLED=false). "
    "Seul le dry-run est disponible. L'activation (Phase B) requiert une autorisation "
    "opérationnelle explicite et distincte."
)

_TRUE = frozenset({"1", "true", "yes", "on"})


def live_apply_enabled() -> bool:
    """Vrai uniquement si le déploiement a explicitement ouvert le verrou."""
    return os.environ.get(ENV_VAR, "").strip().lower() in _TRUE


APPROVAL_VAR = "NAICA_REQUIRE_APPROVED_CHANGE"
APPROVAL_CODE = "APPROVED_CHANGE_REQUIRED"


def approval_required() -> bool:
    """Par défaut, toute écriture réelle exige une demande de changement approuvée. Seule une valeur explicitement
    fausse (0/false/no/off) au niveau du déploiement lève cette exigence ; l'application ne peut pas le faire."""
    return os.environ.get(APPROVAL_VAR, "").strip().lower() not in ("0", "false", "no", "off")


def capability() -> Dict[str, Any]:
    """État du verrou, exposé à l'interface (jamais une façon de le modifier)."""
    enabled = live_apply_enabled()
    return {
        "live_config_apply_enabled": enabled,
        "locked": not enabled,
        "lock_code": None if enabled else LOCK_CODE,
        "dry_run_available": True,
        "reason": None if enabled else LOCK_MESSAGE,
        "phase_b_requires_explicit_approval": True,
        "approved_change_required": approval_required(),
    }
