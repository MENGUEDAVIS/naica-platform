"""Statut unique ping / console, partagé par toutes les pages.

Sémantique tri-état (RC2 Phase 0, GAP-001) : UP / DOWN / UNKNOWN.

Règle fondamentale : *inconnu ne signifie jamais sain*. Une valeur NULL, un
équipement jamais pingué ou un indicateur sans horodatage de mesure restent
INCONNUS (`None`) de la base jusqu'à l'interface ; ils ne deviennent jamais
« en ligne » ni « joignable » par défaut.

Preuves retenues (aucun horodatage n'est fabriqué) :
  - ping    : `is_online` + `last_ping`  (0 explicite = DOWN ; 1 n'est UP que si mesuré)
  - console : `is_reachable` + `last_seen` (0 explicite = DOWN ; 1 n'est UP que si confirmé)
  - une console confirmée (SSH/Telnet réussi) prouve aussi que l'IP répond.
"""

import os
from datetime import datetime
from typing import Any, Dict, Optional, Tuple

STATE_UP = "UP"
STATE_DOWN = "DOWN"
STATE_UNKNOWN = "UNKNOWN"

STATUS_OFFLINE = "offline"
STATUS_ONLINE_REACHABLE = "online_reachable"
STATUS_ONLINE_UNREACHABLE = "online_unreachable"
STATUS_ONLINE_CONSOLE_UNKNOWN = "online_console_unknown"
STATUS_UNKNOWN = "unknown"

FRESHNESS_FRESH = "fresh"
FRESHNESS_STALE = "stale"
FRESHNESS_UNKNOWN = "unknown"

# Une seule règle pour tout le produit (inventaire, analyse de panne, assistant) : ping toutes les 2 min, au-delà de
# 5 cycles la mesure ne prouve plus l'état actuel. Surcharge : NAICA_REACHABILITY_STALE_HOURS (ex. « 0.5 » si le cycle
# de ping est plus long).
LIVE_MEASURE_SECONDS = 600

# Politique multi-sources de fraîcheur (secondes) : chaque source a sa propre cadence de collecte.
DEFAULT_FRESHNESS_SECONDS: Dict[str, int] = {
    "ping": 600,            # 10 min
    "snmp": 1800,           # 30 min
    "config": 86400,        # 24 h
    "fortigate_api": 3600,  # 1 h
    "watch": 172800,        # 48 h
    "connectors": 3600,     # 1 h
}


def stale_after_seconds() -> float:
    """Âge au-delà duquel une mesure est « périmée » : l'état redevient inconnu."""
    default = LIVE_MEASURE_SECONDS / 3600.0
    try:
        hours = float(os.environ.get("NAICA_REACHABILITY_STALE_HOURS", default))
    except ValueError:
        hours = default
    return max(hours, 0.0) * 3600.0


def freshness_policy(settings: Any = None) -> Dict[str, int]:
    """Retourne les seuils de fraîcheur (en secondes) par source.

    Fusionne `DEFAULT_FRESHNESS_SECONDS` avec `settings.freshness` (si présent)
    et respecte `NAICA_REACHABILITY_STALE_HOURS` pour `ping` si défini dans l'environnement.
    """
    policy = dict(DEFAULT_FRESHNESS_SECONDS)
    overrides: Dict[str, Any] = {}
    if settings is None:
        try:
            from config.loader import load_settings
            raw = load_settings().raw()
            if isinstance(raw, dict) and isinstance(raw.get("freshness"), dict):
                overrides = raw["freshness"]
        except Exception:
            overrides = {}
    elif hasattr(settings, "raw") and callable(settings.raw):
        raw = settings.raw()
        if isinstance(raw, dict) and isinstance(raw.get("freshness"), dict):
            overrides = raw["freshness"]
    elif isinstance(settings, dict):
        if isinstance(settings.get("freshness"), dict):
            overrides = settings["freshness"]
        else:
            overrides = settings

    for src, val in overrides.items():
        if isinstance(val, bool):
            continue
        try:
            sec = int(val)
        except (TypeError, ValueError):
            continue
        if sec > 0:
            policy[str(src)] = sec

    env_hours = os.environ.get("NAICA_REACHABILITY_STALE_HOURS")
    if env_hours is not None and env_hours != "":
        try:
            policy["ping"] = int(max(float(env_hours), 0.0) * 3600.0)
        except ValueError:
            pass

    return policy


def evaluate_freshness(
    source: str,
    measured_at: Any,
    now: Optional[datetime] = None,
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Évalue la fraîcheur d'une mesure horodatée pour une source donnée.

    Règle stricte : jamais frais si horodatage absent, invalide ou périmé.
    """
    policy = freshness_policy(settings)
    threshold = policy.get(source, DEFAULT_FRESHNESS_SECONDS.get(source, LIVE_MEASURE_SECONDS))
    ts = _parse_ts(measured_at)
    if ts is None:
        return {
            "source": source,
            "freshness": FRESHNESS_UNKNOWN,
            "age_seconds": None,
            "threshold_seconds": threshold,
            "measured_at": None,
        }
    age_seconds = max(int((_now(now) - ts).total_seconds()), 0)
    freshness = FRESHNESS_STALE if age_seconds > threshold else FRESHNESS_FRESH
    return {
        "source": source,
        "freshness": freshness,
        "age_seconds": age_seconds,
        "threshold_seconds": threshold,
        "measured_at": ts.strftime("%Y-%m-%d %H:%M:%S"),
    }


def _parse_ts(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    if not value:
        return None
    text = str(value).strip().replace("T", " ").split(".")[0].rstrip("Z")
    try:
        return datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _flag(value: Any) -> Optional[bool]:
    """0/1 SQLite et booléens Python ; NULL reste inconnu (None)."""
    if value is None:
        return None
    return bool(value)


def _now(now: Optional[datetime]) -> datetime:
    if now is not None:
        return now.replace(tzinfo=None)
    frozen = os.environ.get("NAICA_NOW")
    parsed = _parse_ts(frozen) if frozen else None
    return parsed or datetime.now()


def reachability_detail(row: Dict[str, Any], now: Optional[datetime] = None) -> Dict[str, Any]:
    """État tri-état d'un équipement avec sa preuve et son âge.

    Retourne : is_online / is_reachable (True|False|None), status, state
    (UP|DOWN|UNKNOWN), last_ping, last_seen, observed_at (None si aucune mesure),
    age_seconds, freshness (fresh|stale|unknown).
    """
    ping_flag = _flag(row.get("is_online"))
    console_flag = _flag(row.get("is_reachable"))
    ping_ts = _parse_ts(row.get("last_ping"))
    seen_ts = _parse_ts(row.get("last_seen"))
    role = (row.get("role") or "").strip().lower()
    fg_ts = _parse_ts(row.get("fortigate_collected_at")) if role == "firewall" else None
    if fg_ts is not None and (seen_ts is None or fg_ts > seen_ts):
        seen_ts = fg_ts

    # Console : 0 est un échec enregistré ; 1 n'est « joignable » que s'il est confirmé.
    # Pour un pare-feu FortiGate, une collecte snapshot (interfaces/routes > 0) ou scan
    # réussie (`fortigate_collected_at`) prouve la mesure sans nécessiter de console SSH Cisco.
    if console_flag is False:
        is_reachable: Optional[bool] = False
    elif (console_flag is True and seen_ts is not None) or (fg_ts is not None):
        is_reachable = True
    else:
        is_reachable = None

    # Ping : 0 est un échec enregistré ; 1 n'est « en ligne » que s'il est mesuré
    # (ping horodaté) ou prouvé par une console / collecte confirmée.
    if ping_flag is False:
        is_online: Optional[bool] = False
    elif ping_flag is True and ping_ts is not None:
        is_online = True
    elif is_reachable is True:
        is_online = True
    else:
        is_online = None

    stamps = [t for t in (ping_ts, seen_ts) if t is not None]
    observed = max(stamps) if stamps else None
    if observed is None:
        age_seconds: Optional[int] = None
        freshness = FRESHNESS_UNKNOWN
    else:
        age_seconds = max(int((_now(now) - observed).total_seconds()), 0)
        freshness = FRESHNESS_STALE if age_seconds > stale_after_seconds() else FRESHNESS_FRESH

    # Mesure périmée : elle ne prouve plus que tout va bien (True redevient inconnu). Une PANNE enregistrée reste
    # visible, marquée périmée : un arrêt de la collecte ne doit jamais faire disparaître un incident ou un échec.
    if freshness == FRESHNESS_STALE:
        is_online = None if is_online is True else is_online
        is_reachable = None if is_reachable is True else is_reachable

    if is_online is False:
        status = STATUS_OFFLINE
    elif is_online is None:
        status = STATUS_UNKNOWN
    elif is_reachable is True:
        status = STATUS_ONLINE_REACHABLE
    elif is_reachable is False:
        status = STATUS_ONLINE_UNREACHABLE
    else:
        status = STATUS_ONLINE_CONSOLE_UNKNOWN

    if status == STATUS_OFFLINE:
        state = STATE_DOWN
    elif status == STATUS_UNKNOWN:
        state = STATE_UNKNOWN
    elif status == STATUS_ONLINE_UNREACHABLE:
        state = STATE_DOWN  # joint par ping mais console en échec
    elif status == STATUS_ONLINE_CONSOLE_UNKNOWN:
        # Les serveurs sont supervisés par ping/SNMP, pas par console SSH Cisco :
        # un ping mesuré OK prouve qu'ils sont UP (jamais « jamais mesuré »).
        state = STATE_UP if role == "server" else STATE_UNKNOWN
    else:
        state = STATE_UP

    return {
        "is_online": is_online,
        "is_reachable": is_reachable,
        "status": status,
        "state": state,
        "last_ping": row.get("last_ping") or None,
        "last_seen": row.get("last_seen") or None,
        "observed_at": observed.strftime("%Y-%m-%d %H:%M:%S") if observed else None,
        "age_seconds": age_seconds,
        "freshness": freshness,
    }


def classify_reachability(
    row: Dict[str, Any], now: Optional[datetime] = None
) -> Tuple[Optional[bool], Optional[bool], str]:
    """(is_online, is_reachable, status) — `None` signifie inconnu, jamais « sain »."""
    d = reachability_detail(row, now)
    return d["is_online"], d["is_reachable"], d["status"]


def reachability_payload(row: Dict[str, Any], now: Optional[datetime] = None) -> Dict[str, Any]:
    """Champs API communs (is_online, is_reachable, reachable, status + preuve)."""
    d = reachability_detail(row, now)
    return {
        "is_online": d["is_online"],
        "is_reachable": d["is_reachable"],
        "reachable": d["is_reachable"],
        "status": d["status"],
        "reachability_state": d["state"],
        "last_ping": d["last_ping"],
        "last_seen": d["last_seen"],
        "last_observed_at": d["observed_at"],
        "observation_age_seconds": d["age_seconds"],
        "freshness": d["freshness"],
    }


def reachability_label(row: Dict[str, Any], now: Optional[datetime] = None) -> str:
    """Libellé français honnête pour les textes (assistant, index, rapports)."""
    detail = reachability_detail(row, now)
    status = detail["status"]
    if detail["freshness"] == FRESHNESS_STALE:
        return "hors ligne à la dernière mesure (périmée)" if status == STATUS_OFFLINE else "état inconnu (mesure périmée)"
    return {
        STATUS_OFFLINE: "hors ligne",
        STATUS_ONLINE_REACHABLE: "joignable",
        STATUS_ONLINE_UNREACHABLE: "en ligne, console injoignable",
        STATUS_ONLINE_CONSOLE_UNKNOWN: "en ligne, console non vérifiée",
        STATUS_UNKNOWN: "état inconnu (jamais mesuré)",
    }[status]


def summarize_fleet(rows: Any, now: Optional[datetime] = None) -> Dict[str, int]:
    """Comptes tri-état d'une flotte. up + down + unknown == total, toujours."""
    out = {"total": 0, "up": 0, "down": 0, "unknown": 0, "stale": 0,
           "online": 0, "offline": 0, "online_reachable": 0, "online_unreachable": 0,
           "console_unreachable": 0, "console_reachable": 0}
    for r in rows:
        d = reachability_detail(r, now)
        out["total"] += 1
        if d["is_online"] is True:
            out["online"] += 1
        elif d["is_online"] is False:
            out["offline"] += 1
        if d["is_reachable"] is False:
            out["console_unreachable"] += 1
        elif d["is_reachable"] is True:
            out["console_reachable"] += 1
        if d["status"] == STATUS_ONLINE_REACHABLE:
            out["online_reachable"] += 1
        elif d["status"] == STATUS_ONLINE_UNREACHABLE:
            out["online_unreachable"] += 1
        if d["state"] == STATE_UP:
            out["up"] += 1
        elif d["state"] == STATE_DOWN:
            out["down"] += 1
        else:
            out["unknown"] += 1
        if d["freshness"] == FRESHNESS_STALE:
            out["stale"] += 1
    return out
