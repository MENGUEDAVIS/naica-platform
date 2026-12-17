"""Cartographie des serveurs (R4) : où est-il branché, que sait-on de lui, a-t-il disparu ?

Principes :
- un serveur n'a pas de configuration réseau collectée : ses seules preuves sont le ping, la table ARP/MAC des commutateurs
  (rattachement switch/port/VLAN/MAC) et ce qu'un humain déclare (`server_profiles`) ;
- AUCUNE déduction n'est présentée comme un fait : chaque champ dit d'où il vient, et ce qui manque est listé (`gaps`) ;
- un serveur injoignable n'est « probablement disparu » qu'après `absent_days` jours HORS LIGNE CONTINUS d'après le journal d'états,
  et la décision de le retirer appartient à un humain (jamais de suppression automatique).
"""
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

PROFILE_FIELDS = ("os", "os_version", "kind", "function", "owner", "notes")
KINDS = ("physical", "vm", "unknown")
STATUSES = ("ACTIVE", "DECOMMISSIONED")
DEFAULT_ABSENT_DAYS = 7

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS server_profiles (
        device_id INTEGER PRIMARY KEY, os TEXT, os_version TEXT, kind TEXT, function TEXT, owner TEXT, notes TEXT,
        status TEXT NOT NULL DEFAULT 'ACTIVE', decommissioned_at TEXT, decommissioned_by TEXT, decommission_reason TEXT,
        updated_by TEXT NOT NULL, updated_at TEXT NOT NULL)""",
]

_TS = "%Y-%m-%d %H:%M:%S"


def _parse(ts: Optional[str]) -> Optional[datetime]:
    try:
        return datetime.strptime(ts, _TS) if ts else None
    except ValueError:
        return None


def journal_evidence(conn, device_ids: List[int]) -> Dict[int, Dict[str, Optional[str]]]:
    """Par équipement : première observation du journal, dernier passage UP, dernier passage DOWN."""
    from naica.database import db
    out: Dict[int, Dict[str, Optional[str]]] = {i: {"first": None, "last_up": None, "last_down": None} for i in device_ids}
    if not device_ids or not db.table_exists(conn, "device_state_events"):
        return out
    q = ",".join("?" * len(device_ids))
    for did, first, last_up, last_down in conn.execute(
            "SELECT device_id, MIN(changed_at), MAX(CASE WHEN state='UP' THEN changed_at END), "
            "MAX(CASE WHEN state='DOWN' THEN changed_at END) FROM device_state_events WHERE device_id IN (%s) GROUP BY device_id" % q,
            device_ids):
        out[did] = {"first": first, "last_up": last_up, "last_down": last_down}
    return out


def load_profiles(conn) -> Dict[int, Dict[str, Any]]:
    from naica.database import db
    if not db.table_exists(conn, "server_profiles"):
        return {}
    cur = conn.execute("SELECT * FROM server_profiles")
    cols = [c[0] for c in cur.description]
    return {r[0]: dict(zip(cols, r)) for r in cur.fetchall()}


def build_server_map(devices: List[Dict[str, Any]], ipam_hosts: List[Dict[str, Any]], journal: Dict[int, Dict[str, Optional[str]]],
                     profiles: Dict[int, Dict[str, Any]], now: Optional[datetime] = None,
                     absent_days: int = DEFAULT_ABSENT_DAYS) -> List[Dict[str, Any]]:
    """Une entrée par serveur inventorié. Fonction pure."""
    now = now or datetime.now()
    seen_by_ip = {h["ip"]: h for h in ipam_hosts if h.get("ip") and h.get("mac")}      # seuls les hôtes réellement vus (ARP/MAC)
    items = []
    for d in sorted((x for x in devices if x.get("role") == "server"), key=lambda x: (x.get("site") or "", x["hostname"])):
        prof = profiles.get(d["id"]) or {}
        j = journal.get(d["id"]) or {}
        h = seen_by_ip.get(d.get("ip"))
        network = None
        if h:
            network = {"mac": h["mac"], "vlan": h.get("vlan"), "switch": h.get("device"), "port": h.get("port"),
                       "vendor": h.get("vendor_short"), "attachment_confidence": h.get("attachment_confidence"),
                       "source": "ARP/MAC (%s)" % h.get("via")}
        online = d.get("is_online")
        state = "UNKNOWN" if online is None else ("ONLINE" if online else "OFFLINE")
        decommissioned = prof.get("status") == "DECOMMISSIONED"
        first, last_up = _parse(j.get("first")), _parse(j.get("last_up"))
        # Hors ligne CONTINU : dernier DOWN postérieur au dernier UP (ou jamais UP) et la fenêtre observée couvre assez de jours.
        offline_since = None
        if state == "OFFLINE" and not decommissioned:
            offline_since = j.get("last_down") if not last_up or (_parse(j.get("last_down")) or now) >= last_up else None
        window_days = round((now - first).total_seconds() / 86400, 1) if first else 0
        reference = last_up or first
        suspected_gone = bool(state == "OFFLINE" and not decommissioned and reference
                              and now - reference >= timedelta(days=absent_days) and window_days >= absent_days)
        gaps = [lbl for lbl, ok in (("système d'exploitation", prof.get("os")), ("fonction", prof.get("function")),
                                     ("responsable", prof.get("owner")), ("type (physique/VM)", prof.get("kind") not in (None, "unknown")),
                                     ("rattachement réseau (switch/port)", network)) if not ok]
        items.append({
            "id": d["id"], "hostname": d["hostname"], "ip": d.get("ip"), "site": d.get("site"), "state": state,
            "ping_latency_ms": d.get("ping_latency_ms"), "last_ping": d.get("last_ping"),
            "network": network, "profile": {k: prof.get(k) for k in PROFILE_FIELDS},
            "declared_note": d.get("note"),
            "lifecycle": {"status": prof.get("status") or "ACTIVE", "decommissioned_at": prof.get("decommissioned_at"),
                          "decommissioned_by": prof.get("decommissioned_by"), "reason": prof.get("decommission_reason")},
            "availability": {"last_alive": j.get("last_up"), "offline_since": offline_since, "journal_since": j.get("first"),
                             "journal_window_days": window_days},
            "suspected_gone": suspected_gone,
            "evidence": "arp_mac" if network else "ping_only",
            "gaps": gaps,
        })
    return items


def unregistered_servers(devices: List[Dict[str, Any]], ipam_hosts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Hôtes VUS sur le réseau, typés serveur par une source DÉCLARATIVE (LLDP/CDP/description de port — jamais l'OUI seul),
    dont l'IP n'est pas inventoriée."""
    known = {d.get("ip") for d in devices if d.get("ip")}
    return [h for h in ipam_hosts if h.get("type") == "Serveur" and h.get("ip") and h["ip"] not in known and h.get("mac")
            and h.get("type_basis") in ("lldp", "cdp", "description")]


def save_profile(conn, device_id: int, fields: Dict[str, Any], actor: str, status: Optional[str] = None, reason: Optional[str] = None) -> None:
    if kind := fields.get("kind"):
        if kind not in KINDS:
            raise ValueError("kind")
    if status is not None and status not in STATUSES:
        raise ValueError("status")
    if status == "DECOMMISSIONED" and not (reason or "").strip():
        raise ValueError("reason_required")
    now = datetime.now().strftime(_TS)
    cur = load_profiles(conn).get(device_id) or {}
    merged = {k: (fields[k] if k in fields else cur.get(k)) for k in PROFILE_FIELDS}
    new_status = status or cur.get("status") or "ACTIVE"
    dec_at, dec_by, dec_reason = cur.get("decommissioned_at"), cur.get("decommissioned_by"), cur.get("decommission_reason")
    if status == "DECOMMISSIONED":
        dec_at, dec_by, dec_reason = now, actor, reason.strip()
    elif status == "ACTIVE":
        dec_at = dec_by = dec_reason = None
    conn.execute(
        "INSERT INTO server_profiles (device_id, os, os_version, kind, function, owner, notes, status, decommissioned_at, decommissioned_by,"
        " decommission_reason, updated_by, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET "
        "os=excluded.os, os_version=excluded.os_version, kind=excluded.kind, function=excluded.function, owner=excluded.owner, "
        "notes=excluded.notes, status=excluded.status, decommissioned_at=excluded.decommissioned_at, decommissioned_by=excluded.decommissioned_by,"
        " decommission_reason=excluded.decommission_reason, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        (device_id, merged["os"], merged["os_version"], merged["kind"], merged["function"], merged["owner"], merged["notes"], new_status,
         dec_at, dec_by, dec_reason, actor, now))
    conn.commit()
