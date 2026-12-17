"""
Exceptions de conformité — objets de gouvernance de premier rang.

Un FAIL technique reste un FAIL : l'exception ajoute un second axe,

    technical_status  = FAIL
    governance_status = ACCEPTED_EXCEPTION | EXCEPTION_EXPIRED | NONE

Elle ne change ni le résultat de l'évaluateur, ni l'historique, ni le score technique.
Une exception exige : justification, propriétaire, mesures compensatoires, date d'expiration (≤ 365 j),
et une approbation par une personne différente du propriétaire.
"""

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from naica.compliance import model as M, store
from naica.compliance.catalog import get_catalog

MAX_VALIDITY_DAYS = 365
_TS = "%Y-%m-%d %H:%M:%S"
SCOPES = ("device", "site", "role", "fleet")   # fleet : contrainte d'architecture valable pour tout le parc (valeur « * »)


class ExceptionError(ValueError):
    pass


def _parse(ts: str) -> datetime:
    for fmt in (_TS, "%Y-%m-%d"):
        try:
            return datetime.strptime(ts[:19] if fmt == _TS else ts[:10], fmt)
        except ValueError:
            continue
    raise ExceptionError(f"date invalide : {ts!r}")


def request_exception(policy_id: str, scope_type: str, scope_value: str, justification: str, compensating_controls: List[str],
                      owner: str, expires_at: str, now: Optional[datetime] = None) -> int:
    now = now or datetime.now()
    if get_catalog().policy(policy_id) is None:
        raise ExceptionError(f"politique inconnue : {policy_id}")
    if scope_type not in SCOPES or not scope_value.strip():
        raise ExceptionError("périmètre invalide (device | site | role | fleet + valeur)")
    if len(justification.strip()) < 10:
        raise ExceptionError("justification requise")
    if not owner.strip():
        raise ExceptionError("propriétaire requis")
    controls = [c.strip() for c in compensating_controls if c and c.strip()]
    if not controls:
        raise ExceptionError("au moins une mesure compensatoire est requise")
    exp = _parse(expires_at)
    if len(expires_at.strip()) <= 10:           # date seule : valable jusqu'à la fin de la journée
        exp = exp.replace(hour=23, minute=59, second=59)
    if exp <= now:
        raise ExceptionError("la date d'expiration doit être future")
    if exp > now + timedelta(days=MAX_VALIDITY_DAYS):
        raise ExceptionError(f"durée maximale d'une exception : {MAX_VALIDITY_DAYS} jours")
    return store.insert_exception(M.ComplianceException(
        policy_id=policy_id, scope_type=scope_type, scope_value=scope_value.strip(), justification=justification.strip(),
        compensating_controls=controls, owner=owner.strip(), status="pending", expires_at=exp.strftime(_TS)))


def approve_exception(exc_id: int, approver: str, now: Optional[datetime] = None) -> None:
    now = now or datetime.now()
    row = next((e for e in store.list_exceptions() if e["id"] == exc_id), None)
    if row is None:
        raise ExceptionError("exception introuvable")
    if row["status"] != "pending":
        raise ExceptionError(f"exception non approuvable (statut {row['status']})")
    if approver.strip().lower() == row["owner"].strip().lower():
        raise ExceptionError("l'approbateur doit être différent du propriétaire")
    if _parse(row["expires_at"]) <= now:
        raise ExceptionError("exception déjà expirée")
    store.update_exception(exc_id, status="approved", approved_by=approver.strip(), approved_at=now.strftime(_TS))


def revoke_exception(exc_id: int) -> None:
    store.update_exception(exc_id, status="revoked")


def _matches(exc: Dict[str, Any], device: Dict[str, Any]) -> bool:
    v = exc["scope_value"].strip().lower()
    t = exc["scope_type"]
    return (t == "fleet" or (t == "device" and (device.get("hostname") or "").lower() == v)
            or (t == "site" and (device.get("site") or "").lower() == v)
            or (t == "role" and (device.get("role") or "").lower() == v))


def governance_for(device: Dict[str, Any], policy_id: str, technical_state: str,
                   exceptions: List[Dict[str, Any]], now: Optional[datetime] = None) -> Dict[str, Any]:
    """{technical_status, governance_status, exception}. Seul un FAIL peut être couvert par une exception."""
    now = now or datetime.now()
    out = {"technical_status": technical_state, "governance_status": M.GOV_NONE, "exception": None}
    if technical_state != M.FAIL:
        return out
    cands = [e for e in exceptions if e["policy_id"] == policy_id and e["status"] == "approved" and _matches(e, device)]
    live = [e for e in cands if _parse(e["expires_at"]) > now]
    if live:
        e = max(live, key=lambda x: x["expires_at"])
        out.update(governance_status=M.GOV_EXCEPTION, exception=_public(e, now))
    elif cands:
        e = max(cands, key=lambda x: x["expires_at"])
        out.update(governance_status=M.GOV_EXPIRED, exception=_public(e, now))
    return out


def _public(e: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    left = (_parse(e["expires_at"]) - now).days
    return {"id": e["id"], "owner": e["owner"], "approved_by": e["approved_by"], "approved_at": e["approved_at"],
            "expires_at": e["expires_at"], "days_left": left, "justification": e["justification"],
            "compensating_controls": e["compensating_controls"], "expiring_soon": 0 <= left <= 30}
