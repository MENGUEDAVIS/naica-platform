"""
Accès base des tables Infrastructure Assurance v4 (voir schema.py). Façade MINCE : la persistance vit dans
`naica.persistence.repositories.assurance` (SQLAlchemy Core, même comportement sur SQLite et PostgreSQL, prouvé par un test
différentiel contre la copie figée de l'ancien store). Restent ici : les caches de processus et les invalidations.
Rien ici ne supprime d'historique : les « résolutions » posent une date, elles ne retirent pas de ligne.
"""

import copy
import json
import threading
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from naica.database import db


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _j(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, default=str)


def _load(v: Optional[str], default: Any = None) -> Any:
    if not v:
        return default
    try:
        return json.loads(v)
    except Exception:
        return default


def _repo():
    from naica.persistence.repositories.assurance import AssuranceRepository
    return AssuranceRepository()


# ------------------------------------------------------------------ cache fournisseurs (stale-while-revalidate)

# Mémoïsation LIMITÉE À UN BLOC EXPLICITE (`with cache_memo():`). Un calcul de renouvellement relit la même entrée du cache par
# équipement (une connexion par lecture : 58 ouvertures dans la vue exécutive). Hors bloc, `cache_get` lit TOUJOURS la base : aucune
# valeur périmée possible pour un code qui écrit en dehors du store (reprises SQL de tests, autre processus). Dans le bloc, hits ET
# absences sont retenus ; toute écriture du store dans le bloc invalide l'entrée ; le bloc ne survit pas à sa sortie.
_memo_state = threading.local()


@contextmanager
def cache_memo():
    outer = getattr(_memo_state, "memo", None)
    if outer is not None:                       # bloc imbriqué : on partage la mémoïsation de l'appelant
        yield
        return
    _memo_state.memo = {}
    try:
        yield
    finally:
        _memo_state.memo = None


def _memo() -> Optional[Dict[Tuple[str, str, str], Optional[Dict[str, Any]]]]:
    return getattr(_memo_state, "memo", None)


def _memo_key(provider: str, key: str) -> Tuple[str, str, str]:
    return (str(db.DB_PATH), provider, key)


def cache_get(provider: str, key: str) -> Optional[Dict[str, Any]]:
    memo = _memo()
    if memo is not None:
        mk = _memo_key(provider, key)
        if mk in memo:
            return copy.deepcopy(memo[mk])
        value = _repo().cache_get(provider, key)
        memo[mk] = copy.deepcopy(value)
        return value
    return _repo().cache_get(provider, key)


def _memo_forget(provider: str, key: str) -> None:
    memo = _memo()
    if memo is not None:
        memo.pop(_memo_key(provider, key), None)


def cache_get_many(provider: str, keys: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """Plusieurs entrées d'un fournisseur en UNE connexion (absences non renvoyées)."""
    return _repo().cache_get_many(provider, keys)


def prefetch_cache(provider: str, keys: Iterable[str]) -> int:
    """Charge en UNE connexion les entrées demandées dans la mémoïsation du bloc `cache_memo()` en cours (absences comprises).
    Sans bloc actif : ne fait rien (retourne 0) — jamais de mémoïsation implicite."""
    memo = _memo()
    if memo is None:
        return 0
    ks = sorted({k for k in keys if k})
    found = _repo().cache_get_many(provider, ks)
    for k in ks:
        memo[_memo_key(provider, k)] = copy.deepcopy(found.get(k))
    return len(ks)


def cache_put(provider: str, key: str, payload: Any, ttl_s: int, etag: Optional[str] = None) -> None:
    _memo_forget(provider, key)
    _repo().cache_put(provider, key, payload, ttl_s, etag)
    _memo_forget(provider, key)


def cache_mark_error(provider: str, key: str, error: str) -> None:
    """Une erreur n'efface JAMAIS la dernière valeur valide : seul le statut et l'erreur changent."""
    _memo_forget(provider, key)
    _repo().cache_mark_error(provider, key, error)
    _memo_forget(provider, key)


def cache_summary() -> List[Dict[str, Any]]:
    return _repo().cache_summary()


# ------------------------------------------------------------------ entrées de cycle de vie importées

_LIFECYCLE_ENTRIES_CACHE: Dict[Tuple[str, Optional[str], Optional[str]], List[Dict[str, Any]]] = {}


def clear_lifecycle_cache() -> None:
    _LIFECYCLE_ENTRIES_CACHE.clear()


def _invalidate_device_assurance(device_id: Optional[int]) -> None:
    try:
        from naica.assurance.workspace import clear_assurance_caches
        site = None
        if device_id is not None:
            dev = db.get_device(device_id)
            if dev:
                site = dev.get("site")
        clear_assurance_caches(site=site)
    except Exception:
        pass


def add_lifecycle_entry(scope_kind: str, key: str, dates: Dict[str, Optional[str]], source_label: str,
                        source_url: Optional[str], retrieved_at: str, confidence: Optional[float], entered_by: Optional[str]) -> int:
    clear_lifecycle_cache()
    return _repo().add_lifecycle_entry(scope_kind, key, dates, source_label, source_url, retrieved_at, confidence, entered_by)


def list_lifecycle_entries(scope_kind: Optional[str] = None, key: Optional[str] = None) -> List[Dict[str, Any]]:
    db_key = str(db.DB_PATH)
    key_up = key.upper() if key else None
    cache_key = (db_key, scope_kind, key_up)
    if cache_key in _LIFECYCLE_ENTRIES_CACHE:
        return [dict(d) for d in _LIFECYCLE_ENTRIES_CACHE[cache_key]]

    all_key = (db_key, None, None)
    if all_key not in _LIFECYCLE_ENTRIES_CACHE:
        _LIFECYCLE_ENTRIES_CACHE[all_key] = _repo().list_lifecycle_entries()

    base_rows = _LIFECYCLE_ENTRIES_CACHE[all_key]
    out = [
        d for d in base_rows
        if (not scope_kind or d.get("scope_kind") == scope_kind)
        and (not key_up or (d.get("key") or "").upper() == key_up)
    ]
    _LIFECYCLE_ENTRIES_CACHE[cache_key] = out
    return [dict(d) for d in out]


# ------------------------------------------------------------------ identité d'actif

def save_identity(device_id: int, identity: Dict[str, Any]) -> None:
    _repo().save_identity(device_id, identity)
    _invalidate_device_assurance(device_id)


def get_identity(device_id: int) -> Optional[Dict[str, Any]]:
    return _repo().get_identity(device_id)


def get_identities_by_device_ids(device_ids: Any) -> Dict[int, Dict[str, Any]]:
    """Récupère l'identité d'un ensemble d'équipements en une seule connexion (sans N+1)."""
    if not device_ids:
        return {}
    return _repo().identities_by_device_ids(device_ids)


def list_identity_rows() -> List[Dict[str, Any]]:
    return _repo().list_identity_rows()


# ------------------------------------------------------------------ conflits de preuve

def add_conflict(subject: str, field: str, previous: Dict[str, Any], new: Dict[str, Any], note: Optional[str] = None) -> int:
    return _repo().add_conflict(subject, field, previous, new, note)


def list_conflicts(status: Optional[str] = None, subject: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
    return _repo().list_conflicts(status, subject, limit)


def set_conflict_status(conflict_id: int, status: str, note: Optional[str] = None) -> bool:
    return _repo().set_conflict_status(conflict_id, status, note)


# ------------------------------------------------------------------ avis + applicabilité

def save_advisories(advisories: Iterable[Dict[str, Any]]) -> None:
    _repo().save_advisories(advisories)


def get_advisories(ids: List[str]) -> Dict[str, Dict[str, Any]]:
    return _repo().get_advisories(ids)


def save_applicability(device_id: int, rows: List[Dict[str, Any]]) -> None:
    _repo().save_applicability(device_id, rows)
    _invalidate_device_assurance(device_id)


def list_applicability(device_id: Optional[int] = None, state: Optional[str] = None) -> List[Dict[str, Any]]:
    return _repo().list_applicability(device_id, state)


# ------------------------------------------------------------------ lacunes de connaissance

def sync_gaps(site: Optional[str], current: List[Dict[str, Any]], scope_prefix: Optional[str] = None) -> Dict[str, int]:
    """Met à jour le registre des lacunes d'un site : les lacunes absentes de `current` sont marquées RÉSOLUES (date posée,
    ligne conservée) ; les nouvelles sont créées ; les persistantes voient leur last_seen avancer."""
    return _repo().sync_gaps(site, current, scope_prefix)


def list_gaps(site: Optional[str] = None, include_resolved: bool = False, subject: Optional[str] = None) -> List[Dict[str, Any]]:
    return _repo().list_gaps(site, include_resolved, subject)


# ------------------------------------------------------------------ découverte

def create_session(session_id: str, mode: str, scope: Dict[str, Any], options: Dict[str, Any], requested_by: Optional[str]) -> None:
    _repo().create_session(session_id, mode, scope, options, requested_by)


def update_session(session_id: str, **fields: Any) -> None:
    _repo().update_session(session_id, **fields)


def get_session(session_id: str) -> Optional[Dict[str, Any]]:
    return _repo().get_session(session_id)


def list_sessions(limit: int = 20) -> List[Dict[str, Any]]:
    return _repo().list_sessions(limit)


def log_command(session_id: str, hostname: str, layer: Optional[int], command: str, variant_index: int, started_at: str,
                duration_ms: int, status: str, output_bytes: int, error: Optional[str]) -> None:
    _repo().log_command(session_id, hostname, layer, command, variant_index, started_at, duration_ms, status, output_bytes, error)


def list_commands(session_id: str, hostname: Optional[str] = None) -> List[Dict[str, Any]]:
    return _repo().list_commands(session_id, hostname)


def save_device_report(session_id: str, hostname: str, report: Dict[str, Any]) -> None:
    _repo().save_device_report(session_id, hostname, report)


def get_device_reports(session_id: str) -> List[Dict[str, Any]]:
    return _repo().get_device_reports(session_id)
