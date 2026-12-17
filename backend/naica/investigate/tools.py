"""Outils strictement lecture seule pour l'agent d'investigation NAICA.

Règles invariantes :
  1. 100 % LECTURE SEULE : aucune écriture en base, aucune commande SSH d'écriture, aucun effet de bord.
  2. ISOLATION RBAC PAR VUE : chaque outil vérifie `allowed` avant toute requête SQL. Si la vue requise
     n'est pas autorisée, l'outil est ignoré et renvoie `status="RESTRICTED_BY_RBAC"` sans aucune fuite.
  3. HONNÊTETÉ DES PREUVES : chaque étape renvoie un `proof_state` explicite
     (`MEASURED` | `DEDUCED` | `DECLARED` | `UNKNOWN`).
  4. PORTABILITÉ SQLITE + POSTGRESQL : requêtes SQL standard via `db.get_conn()` sans fonctions SQLite-only.
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from naica import status as naica_status
from naica.analyze import outage_rca
from naica.database import db

PROOF_MEASURED = "MEASURED"
PROOF_DEDUCED = "DEDUCED"
PROOF_DECLARED = "DECLARED"
PROOF_UNKNOWN = "UNKNOWN"

STATUS_OK = "OK"
STATUS_EMPTY = "EMPTY"
STATUS_RESTRICTED = "RESTRICTED_BY_RBAC"
STATUS_ERROR = "ERROR"

_TS_FMT = "%Y-%m-%d %H:%M:%S"
_MAINT_FMT = "%Y-%m-%d %H:%M"


# ---------------------------------------------------------------------------
# Contrôle RBAC par vue (lecture seule)
# ---------------------------------------------------------------------------

def can_read_view(allowed: Any, view_id: str) -> bool:
    """Vérifie si `allowed` autorise la lecture de `view_id`.

    - `allowed is None` : compte non restreint (accès historique complet).
    - `allowed` dict issu de `access.effective_access(...)` : vérifie `restricted` puis `views[view_id] != 'none'`.
    - `allowed` set / frozenset / list / tuple issu de `access.readable_views(...)` : appartenance simple.
    """
    if allowed is None:
        return True
    if isinstance(allowed, dict):
        if not allowed.get("restricted"):
            return True
        views = allowed.get("views") or {}
        return views.get(view_id, "none") != "none"
    if isinstance(allowed, (set, frozenset, list, tuple)):
        return view_id in allowed
    return False


def can_read_any(allowed: Any, view_ids: Sequence[str]) -> bool:
    return any(can_read_view(allowed, v) for v in view_ids)


# ---------------------------------------------------------------------------
# Helpers communs
# ---------------------------------------------------------------------------

def _step_result(
    tool: str,
    label: str,
    view_required: str,
    status: str,
    proof_state: str,
    t0: float,
    summary: str,
    data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "tool": tool,
        "label": label,
        "view_required": view_required,
        "status": status,
        "proof_state": proof_state,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "summary": summary,
        "data": data if data is not None else {},
    }


def _restricted_step(tool: str, label: str, view_required: str, t0: float) -> Dict[str, Any]:
    return _step_result(
        tool=tool,
        label=label,
        view_required=view_required,
        status=STATUS_RESTRICTED,
        proof_state=PROOF_UNKNOWN,
        t0=t0,
        summary=f"Accès restreint par RBAC (vue requise : {view_required}).",
        data={},
    )


def _is_missing_table_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return (
        "no such table" in msg
        or "does not exist" in msg
        or "undefined table" in msg
        or "relation" in msg and "does not exist" in msg
    )


def _query_all(sql: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
    """Exécute une requête SELECT en lecture seule, tolérante aux tables absentes."""
    try:
        with db.get_conn() as conn:
            cur = conn.execute(sql, params)
            rows = cur.fetchall()
            return [dict(r) for r in rows]
    except Exception as exc:
        if _is_missing_table_error(exc):
            return []
        raise


def _query_one(sql: str, params: Tuple[Any, ...] = ()) -> Optional[Dict[str, Any]]:
    rows = _query_all(sql, params)
    return rows[0] if rows else None


def _clean_target(raw: str) -> str:
    txt = (raw or "").strip()
    if txt.startswith("@"):
        txt = txt[1:].strip()
    m = re.match(r"^site\s*[:\-]?\s+(.+)$", txt, re.IGNORECASE)
    if m:
        txt = m.group(1).strip()
    return txt.strip(" :;,.")


def _parse_json_safe(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


# ---------------------------------------------------------------------------
# Outil 1 : resolve_target
# ---------------------------------------------------------------------------

def resolve_target(target: str, allowed: Any = None) -> Dict[str, Any]:
    """Résout un hostname, une IP, un ID équipement ou un nom de site dans l'inventaire."""
    tool = "resolve_target"
    label = "Résolution de la cible"
    view_req = "parc"
    t0 = time.perf_counter()

    can_devices = can_read_any(allowed, ("parc", "preuves", "pannes"))
    can_sites = can_read_any(allowed, ("cartographie", "pannes", "parc"))
    if not can_devices and not can_sites:
        return _restricted_step(tool, label, view_req, t0)

    cleaned = _clean_target(target)
    if not cleaned:
        return _step_result(
            tool, label, view_req, STATUS_EMPTY, PROOF_UNKNOWN, t0,
            "Aucune cible fournie.",
            {"resolved_kind": "unknown", "query": target},
        )

    try:
        # 1) Recherche exacte d'un équipement (ID numérique, hostname, IP)
        if can_devices:
            dev: Optional[Dict[str, Any]] = None
            if cleaned.isdigit():
                dev = _query_one(
                    "SELECT id, hostname, ip, site, role, model, ios_version, protocol FROM devices WHERE id = ?",
                    (int(cleaned),),
                )
            if dev is None:
                dev = _query_one(
                    "SELECT id, hostname, ip, site, role, model, ios_version, protocol "
                    "FROM devices WHERE LOWER(hostname) = LOWER(?) OR ip = ? LIMIT 1",
                    (cleaned, cleaned),
                )
            if dev is not None:
                return _step_result(
                    tool, label, view_req, STATUS_OK, PROOF_MEASURED, t0,
                    f"Équipement identifié : {dev['hostname']} ({dev['ip']}, site {dev['site']}).",
                    {
                        "resolved_kind": "device",
                        "resolved_name": dev["hostname"],
                        "device_id": dev["id"],
                        "site": dev["site"],
                        "device": dev,
                    },
                )

        # 2) Recherche exacte d'un site
        if can_sites:
            site_row = _query_one(
                "SELECT site, COUNT(*) AS device_count FROM devices WHERE LOWER(site) = LOWER(?) GROUP BY site",
                (cleaned,),
            )
            if site_row is not None:
                return _step_result(
                    tool, label, "cartographie", STATUS_OK, PROOF_MEASURED, t0,
                    f"Site identifié : {site_row['site']} ({site_row['device_count']} équipement(s) en inventaire).",
                    {
                        "resolved_kind": "site",
                        "resolved_name": site_row["site"],
                        "site": site_row["site"],
                        "device_count": int(site_row["device_count"]),
                    },
                )

            decl_site = _query_one(
                "SELECT name, role, note FROM declared_sites WHERE LOWER(name) = LOWER(?)",
                (cleaned,),
            )
            if decl_site is not None:
                return _step_result(
                    tool, label, "cartographie", STATUS_OK, PROOF_DECLARED, t0,
                    f"Site déclaré identifié : {decl_site['name']} (aucun équipement encore inventorié).",
                    {
                        "resolved_kind": "site",
                        "resolved_name": decl_site["name"],
                        "site": decl_site["name"],
                        "device_count": 0,
                    },
                )

        # 3) Recherche partielle (uniquement si non ambiguë)
        like_pat = f"%{cleaned}%"
        if can_devices:
            devs = _query_all(
                "SELECT id, hostname, ip, site, role, model, ios_version, protocol "
                "FROM devices WHERE LOWER(hostname) LIKE LOWER(?) OR ip LIKE ? ORDER BY hostname LIMIT 6",
                (like_pat, like_pat),
            )
            if len(devs) == 1:
                dev = devs[0]
                return _step_result(
                    tool, label, view_req, STATUS_OK, PROOF_DEDUCED, t0,
                    f"Équipement rapproché par correspondance partielle : {dev['hostname']} ({dev['ip']}, site {dev['site']}).",
                    {
                        "resolved_kind": "device",
                        "resolved_name": dev["hostname"],
                        "device_id": dev["id"],
                        "site": dev["site"],
                        "device": dev,
                        "fuzzy_match": True,
                    },
                )
            if len(devs) > 1:
                return _step_result(
                    tool, label, view_req, STATUS_EMPTY, PROOF_UNKNOWN, t0,
                    f"Cible « {cleaned} » ambiguë : {len(devs)} équipements correspondent.",
                    {
                        "resolved_kind": "unknown",
                        "query": cleaned,
                        "ambiguous_candidates": [
                            {"kind": "device", "id": d["id"], "name": d["hostname"], "ip": d["ip"], "site": d["site"]}
                            for d in devs[:5]
                        ],
                    },
                )

        if can_sites:
            sites = _query_all(
                "SELECT site, COUNT(*) AS device_count FROM devices "
                "WHERE LOWER(site) LIKE LOWER(?) GROUP BY site ORDER BY site LIMIT 6",
                (like_pat,),
            )
            if len(sites) == 1:
                s = sites[0]
                return _step_result(
                    tool, label, "cartographie", STATUS_OK, PROOF_DEDUCED, t0,
                    f"Site rapproché par correspondance partielle : {s['site']} ({s['device_count']} équipement(s)).",
                    {
                        "resolved_kind": "site",
                        "resolved_name": s["site"],
                        "site": s["site"],
                        "device_count": int(s["device_count"]),
                        "fuzzy_match": True,
                    },
                )
            if len(sites) > 1:
                return _step_result(
                    tool, label, "cartographie", STATUS_EMPTY, PROOF_UNKNOWN, t0,
                    f"Cible « {cleaned} » ambiguë : {len(sites)} sites correspondent.",
                    {
                        "resolved_kind": "unknown",
                        "query": cleaned,
                        "ambiguous_candidates": [
                            {"kind": "site", "name": s["site"], "device_count": int(s["device_count"])}
                            for s in sites[:5]
                        ],
                    },
                )

        return _step_result(
            tool, label, view_req, STATUS_EMPTY, PROOF_UNKNOWN, t0,
            f"Aucun équipement ni site trouvé pour « {cleaned} ».",
            {"resolved_kind": "unknown", "query": cleaned},
        )
    except Exception as exc:
        return _step_result(
            tool, label, view_req, STATUS_ERROR, PROOF_UNKNOWN, t0,
            f"Erreur lors de la résolution de cible : {exc}",
            {},
        )


# ---------------------------------------------------------------------------
# Outil 2 : inspect_device_reachability
# ---------------------------------------------------------------------------

def inspect_device_reachability(
    device_id: int,
    allowed: Any = None,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Inspecte la joignabilité ping/console, la fraîcheur multi-sources et l'historique de transitions."""
    tool = "inspect_device_reachability"
    label = "Joignabilité & fraîcheur équipement"
    view_req = "parc"
    t0 = time.perf_counter()

    if not can_read_any(allowed, ("parc", "preuves", "pannes")):
        return _restricted_step(tool, label, view_req, t0)

    try:
        dev = _query_one(
            "SELECT id, hostname, ip, site, role, is_online, is_reachable, ping_latency_ms, last_ping, last_seen "
            "FROM devices WHERE id = ?",
            (device_id,),
        )
        if dev is None:
            return _step_result(
                tool, label, view_req, STATUS_EMPTY, PROOF_UNKNOWN, t0,
                f"Équipement #{device_id} introuvable.",
                {},
            )

        # Enrichissement FortiGate lecture seule si pare-feu
        if (dev.get("role") or "").strip().lower() == "firewall":
            fg = _query_one(
                "SELECT collected_at FROM fortigate_snapshots WHERE LOWER(hostname) = LOWER(?) LIMIT 1",
                (dev["hostname"],),
            )
            if fg and fg.get("collected_at"):
                dev["fortigate_collected_at"] = fg["collected_at"]

        detail = naica_status.reachability_detail(dev, now=now)
        label_fr = naica_status.reachability_label(dev, now=now)
        ping_freshness = naica_status.evaluate_freshness("ping", dev.get("last_ping"), now=now)

        latest_cfg = _query_one(
            "SELECT collected_at FROM configs WHERE device_id = ? ORDER BY collected_at DESC, id DESC LIMIT 1",
            (device_id,),
        )
        config_freshness = naica_status.evaluate_freshness(
            "config", latest_cfg.get("collected_at") if latest_cfg else None, now=now
        )

        # Historique récent des transitions d'état (device_state_events)
        transitions = _query_all(
            "SELECT state, previous_state, changed_at, latency_ms, source, hostname, site "
            "FROM device_state_events WHERE device_id = ? ORDER BY changed_at DESC, id DESC LIMIT 20",
            (device_id,),
        )
        flapping = outage_rca.detect_flapping(transitions, now=now)

        # Détermination de l'état de preuve
        if detail["freshness"] == naica_status.FRESHNESS_FRESH and detail["state"] in (
            naica_status.STATE_UP,
            naica_status.STATE_DOWN,
        ):
            proof = PROOF_MEASURED
        else:
            proof = PROOF_UNKNOWN

        parts = [f"{dev['hostname']} : {label_fr} (état {detail['state']}, fraîcheur {detail['freshness']})."]
        if dev.get("ping_latency_ms") is not None and detail["is_online"] is True:
            parts.append(f"Latence ping : {round(float(dev['ping_latency_ms']), 1)} ms.")
        if transitions:
            parts.append(f"{len(transitions)} transition(s) récente(s) enregistrée(s).")
        if flapping:
            parts.append(f"Instabilité (flapping) détectée : {flapping[0]['transitions']} changements sur 60 min.")

        return _step_result(
            tool, label, view_req, STATUS_OK, proof, t0,
            " ".join(parts),
            {
                "device_id": dev["id"],
                "hostname": dev["hostname"],
                "ip": dev["ip"],
                "site": dev["site"],
                "reachability": detail,
                "reachability_label": label_fr,
                "ping_latency_ms": dev.get("ping_latency_ms"),
                "freshness_by_source": {
                    "ping": ping_freshness,
                    "config": config_freshness,
                },
                "recent_transitions": [
                    {
                        "state": t["state"],
                        "previous_state": t.get("previous_state"),
                        "changed_at": t["changed_at"],
                        "latency_ms": t.get("latency_ms"),
                        "source": t.get("source"),
                    }
                    for t in transitions[:10]
                ],
                "flapping": flapping[0] if flapping else None,
            },
        )
    except Exception as exc:
        return _step_result(
            tool, label, view_req, STATUS_ERROR, PROOF_UNKNOWN, t0,
            f"Erreur lors de l'inspection de joignabilité : {exc}",
            {},
        )


# ---------------------------------------------------------------------------
# Outil 3 : inspect_site_outage_rca
# ---------------------------------------------------------------------------

def inspect_site_outage_rca(
    site: str,
    allowed: Any = None,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Charge la topologie observée du site et exécute l'analyse de panne `outage_rca.analyze()`."""
    tool = "inspect_site_outage_rca"
    label = "Analyse de panne & isolement du site (RCA)"
    view_req = "pannes"
    t0 = time.perf_counter()

    if not can_read_any(allowed, ("pannes", "cartographie")):
        return _restricted_step(tool, label, view_req, t0)

    try:
        from naica import site_intel

        topo = site_intel.build_site_topology(site, fresh=True)
        if not topo or not topo.get("nodes"):
            return _step_result(
                tool, label, view_req, STATUS_EMPTY, PROOF_UNKNOWN, t0,
                f"Aucune topologie disponible pour le site « {site} ».",
                {"site": site},
            )

        rca_res = outage_rca.analyze(topo, now=now)
        spof_res = outage_rca.single_points_of_failure(topo, limit=5)

        state = rca_res.get("state", "UNKNOWN")
        counts = rca_res.get("counts") or {}
        if state in ("OUTAGE", "SITE_ISOLATED"):
            proof = PROOF_DEDUCED
        elif state == "NO_OUTAGE" and counts.get("UNKNOWN", 0) == 0:
            proof = PROOF_MEASURED
        else:
            proof = PROOF_UNKNOWN

        summary = (
            f"Site {site} — {rca_res.get('headline', state)} "
            f"(UP: {counts.get('UP', 0)}, DOWN: {counts.get('DOWN', 0)}, UNKNOWN: {counts.get('UNKNOWN', 0)})."
        )
        return _step_result(
            tool, label, view_req, STATUS_OK, proof, t0,
            summary,
            {
                "site": site,
                "rca": rca_res,
                "spof_count": spof_res.get("count", 0),
                "spof_top": spof_res.get("spof", []),
                "wan": topo.get("wan"),
            },
        )
    except Exception as exc:
        return _step_result(
            tool, label, view_req, STATUS_ERROR, PROOF_UNKNOWN, t0,
            f"Erreur lors de l'analyse RCA du site {site} : {exc}",
            {},
        )


# ---------------------------------------------------------------------------
# Outil 4 : inspect_topology_context
# ---------------------------------------------------------------------------

def inspect_topology_context(device_id: int, allowed: Any = None) -> Dict[str, Any]:
    """Inspecte les voisins CDP/LLDP, liens amont/aval et le contexte L3/passerelle d'un équipement."""
    tool = "inspect_topology_context"
    label = "Contexte topologique (CDP/LLDP & L3)"
    view_req = "cartographie"
    t0 = time.perf_counter()

    if not can_read_any(allowed, ("cartographie", "topologie_l3")):
        return _restricted_step(tool, label, view_req, t0)

    try:
        dev = _query_one(
            "SELECT id, hostname, ip, site, role FROM devices WHERE id = ?",
            (device_id,),
        )
        if dev is None:
            return _step_result(
                tool, label, view_req, STATUS_EMPTY, PROOF_UNKNOWN, t0,
                f"Équipement #{device_id} introuvable.",
                {},
            )

        from naica import site_intel

        hostname = dev["hostname"]
        site = dev["site"]
        topo = site_intel.build_site_topology(site, fresh=True) or {}
        nodes_by_id = {n["id"]: n for n in topo.get("nodes", [])}
        self_node = nodes_by_id.get(hostname)
        self_tier = self_node.get("tier") if self_node else None

        uplinks: List[Dict[str, Any]] = []
        downlinks: List[Dict[str, Any]] = []
        peers: List[Dict[str, Any]] = []
        confirmed_count = 0
        inferred_count = 0

        for lk in topo.get("links", []):
            a, b = lk.get("from"), lk.get("to")
            if a != hostname and b != hostname:
                continue
            neighbor_id = b if a == hostname else a
            local_port = lk.get("from_port") if a == hostname else lk.get("to_port")
            remote_port = lk.get("to_port") if a == hostname else lk.get("from_port")
            n_node = nodes_by_id.get(neighbor_id) or {}
            ev = lk.get("evidence") or {}
            ev_state = ev.get("state", "unknown")
            if ev_state == "confirmed":
                confirmed_count += 1
            elif ev_state == "inferred":
                inferred_count += 1

            entry = {
                "neighbor": neighbor_id,
                "neighbor_kind": n_node.get("kind"),
                "neighbor_ip": n_node.get("ip"),
                "neighbor_tier": n_node.get("tier"),
                "local_port": local_port,
                "remote_port": remote_port,
                "evidence_state": ev_state,
                "evidence_source": ev.get("source"),
                "observed_at": ev.get("observed_at"),
                "stale": bool(ev.get("stale")),
            }

            n_tier = n_node.get("tier")
            if self_tier is not None and n_tier is not None:
                if n_tier < self_tier:
                    uplinks.append(entry)
                elif n_tier > self_tier:
                    downlinks.append(entry)
                else:
                    peers.append(entry)
            else:
                peers.append(entry)

        # Contexte L3 (passerelles / sous-réseaux du site impliquant cet équipement)
        gateways = [
            g for g in (topo.get("gateways") or [])
            if (g.get("device") or "").lower() == hostname.lower()
            or hostname.lower() in str(g.get("devices") or "").lower()
        ][:10]
        subnets = (topo.get("subnets") or [])[:10]

        total_neighbors = len(uplinks) + len(downlinks) + len(peers)
        if total_neighbors == 0 and not gateways:
            return _step_result(
                tool, label, view_req, STATUS_EMPTY, PROOF_UNKNOWN, t0,
                f"Aucun voisin CDP/LLDP ni lien observé pour {hostname} dans la topologie du site {site}.",
                {
                    "hostname": hostname,
                    "site": site,
                    "tier": self_tier,
                    "uplinks": [],
                    "downlinks": [],
                    "peers": [],
                    "gateways": [],
                    "site_subnet_count": len(topo.get("subnets") or []),
                },
            )

        proof = PROOF_MEASURED if confirmed_count > 0 else (PROOF_DEDUCED if inferred_count > 0 else PROOF_UNKNOWN)
        summary = (
            f"{hostname} : {len(uplinks)} amont(s), {len(downlinks)} aval(s), {len(peers)} pair(s) "
            f"({confirmed_count} lien(s) confirmé(s), {inferred_count} inféré(s))."
        )
        return _step_result(
            tool, label, view_req, STATUS_OK, proof, t0,
            summary,
            {
                "hostname": hostname,
                "site": site,
                "tier": self_tier,
                "uplinks": uplinks,
                "downlinks": downlinks,
                "peers": peers,
                "gateways": gateways,
                "site_subnet_count": len(topo.get("subnets") or []),
                "sample_subnets": [s.get("cidr") or s.get("subnet") for s in subnets if isinstance(s, dict)][:5],
            },
        )
    except Exception as exc:
        return _step_result(
            tool, label, view_req, STATUS_ERROR, PROOF_UNKNOWN, t0,
            f"Erreur lors de l'inspection topologique : {exc}",
            {},
        )


# ---------------------------------------------------------------------------
# Outil 5 : inspect_alerts_and_maintenances
# ---------------------------------------------------------------------------

def inspect_alerts_and_maintenances(
    device_id: Optional[int],
    site: Optional[str],
    allowed: Any = None,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Inspecte les alertes NAICA ouvertes, les alertes externes corrélées et les maintenances opérateurs."""
    tool = "inspect_alerts_and_maintenances"
    label = "Alertes ouvertes & maintenances opérateurs"
    view_req = "alertes"
    t0 = time.perf_counter()

    can_alerts = can_read_view(allowed, "alertes")
    can_maint = can_read_view(allowed, "maintenances")
    if not can_alerts and not can_maint:
        return _restricted_step(tool, label, view_req, t0)

    try:
        ref_now = now or datetime.now()
        now_maint = ref_now.strftime(_MAINT_FMT)
        restricted_sources: List[str] = []

        naica_alerts: List[Dict[str, Any]] = []
        external_alerts: List[Dict[str, Any]] = []
        maintenances: List[Dict[str, Any]] = []

        if can_alerts:
            if device_id is not None:
                naica_alerts = _query_all(
                    "SELECT a.id, a.created_at, a.alert_type, a.severity, a.title, a.description, d.hostname "
                    "FROM alerts a LEFT JOIN devices d ON d.id = a.device_id "
                    "WHERE a.device_id = ? AND (a.is_acked = 0 OR a.is_acked IS NULL) "
                    "ORDER BY a.created_at DESC, a.id DESC LIMIT 20",
                    (device_id,),
                )
                external_alerts = _query_all(
                    "SELECT id, source, external_id, severity, title, host, ip, site, status, first_seen, last_seen "
                    "FROM external_alerts "
                    "WHERE status = 'OPEN' AND (matched_device_id = ? OR (site IS NOT NULL AND LOWER(site) = LOWER(?))) "
                    "ORDER BY last_seen DESC, id DESC LIMIT 20",
                    (device_id, site or ""),
                )
            elif site:
                naica_alerts = _query_all(
                    "SELECT a.id, a.created_at, a.alert_type, a.severity, a.title, a.description, d.hostname "
                    "FROM alerts a JOIN devices d ON d.id = a.device_id "
                    "WHERE LOWER(d.site) = LOWER(?) AND (a.is_acked = 0 OR a.is_acked IS NULL) "
                    "ORDER BY a.created_at DESC, a.id DESC LIMIT 25",
                    (site,),
                )
                external_alerts = _query_all(
                    "SELECT id, source, external_id, severity, title, host, ip, site, status, first_seen, last_seen "
                    "FROM external_alerts "
                    "WHERE status = 'OPEN' AND site IS NOT NULL AND LOWER(site) = LOWER(?) "
                    "ORDER BY last_seen DESC, id DESC LIMIT 20",
                    (site,),
                )
        else:
            restricted_sources.append("alertes")

        if can_maint:
            if site:
                raw_m = _query_all(
                    "SELECT id, operator, site, starts_at, ends_at, description, reference, declared_by, declared_at "
                    "FROM operator_maintenances "
                    "WHERE cancelled_at IS NULL AND ends_at >= ? "
                    "AND (site IS NULL OR site = '' OR LOWER(site) = LOWER(?)) "
                    "ORDER BY starts_at ASC LIMIT 10",
                    (now_maint, site),
                )
            else:
                raw_m = _query_all(
                    "SELECT id, operator, site, starts_at, ends_at, description, reference, declared_by, declared_at "
                    "FROM operator_maintenances "
                    "WHERE cancelled_at IS NULL AND ends_at >= ? "
                    "ORDER BY starts_at ASC LIMIT 10",
                    (now_maint,),
                )
            for m in raw_m:
                state = "ONGOING" if (m.get("starts_at") or "") <= now_maint else "UPCOMING"
                maintenances.append({**m, "state": state, "proof_state": PROOF_DECLARED})
        else:
            restricted_sources.append("maintenances")

        total = len(naica_alerts) + len(external_alerts) + len(maintenances)
        if total == 0:
            summary = "Aucune alerte ouverte ni maintenance opérateur active sur ce périmètre."
            if restricted_sources:
                summary += f" (Sources restreintes par RBAC : {', '.join(restricted_sources)}.)"
            return _step_result(
                tool, label, view_req, STATUS_EMPTY, PROOF_MEASURED if can_alerts else PROOF_DECLARED, t0,
                summary,
                {
                    "naica_alerts": [],
                    "external_alerts": [],
                    "maintenances": [],
                    "restricted_sources": restricted_sources,
                },
            )

        ongoing_m = [m for m in maintenances if m["state"] == "ONGOING"]
        proof = PROOF_MEASURED if (naica_alerts or external_alerts) else PROOF_DECLARED
        summary = (
            f"{len(naica_alerts)} alerte(s) NAICA ouverte(s), "
            f"{len(external_alerts)} alerte(s) externe(s), "
            f"{len(ongoing_m)} maintenance(s) en cours ({len(maintenances)} active(s)/à venir)."
        )
        if restricted_sources:
            summary += f" (Restreint RBAC : {', '.join(restricted_sources)}.)"

        return _step_result(
            tool, label, view_req, STATUS_OK, proof, t0,
            summary,
            {
                "naica_alerts": naica_alerts,
                "external_alerts": external_alerts,
                "maintenances": maintenances,
                "restricted_sources": restricted_sources,
            },
        )
    except Exception as exc:
        return _step_result(
            tool, label, view_req, STATUS_ERROR, PROOF_UNKNOWN, t0,
            f"Erreur lors de la lecture des alertes/maintenances : {exc}",
            {},
        )


# ---------------------------------------------------------------------------
# Outil 6 : inspect_drifts_and_exposure
# ---------------------------------------------------------------------------

def inspect_drifts_and_exposure(device_id: int, allowed: Any = None) -> Dict[str, Any]:
    """Inspecte les snapshots/dérives de configuration, les non-conformités CIS critiques et les CVE non résolues."""
    tool = "inspect_drifts_and_exposure"
    label = "Dérives de configuration, conformité & CVE"
    view_req = "vulnerabilites"
    t0 = time.perf_counter()

    can_configs = can_read_any(allowed, ("archives_config", "conformite"))
    can_findings = can_read_view(allowed, "conformite")
    can_cves = can_read_view(allowed, "vulnerabilites")

    if not (can_configs or can_findings or can_cves):
        return _restricted_step(tool, label, view_req, t0)

    try:
        restricted_sources: List[str] = []
        recent_configs: List[Dict[str, Any]] = []
        recent_diffs: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        cves: List[Dict[str, Any]] = []

        if can_configs:
            recent_configs = _query_all(
                "SELECT id, collected_at, checksum FROM configs "
                "WHERE device_id = ? ORDER BY collected_at DESC, id DESC LIMIT 5",
                (device_id,),
            )
            raw_diffs = _query_all(
                "SELECT id, detected_at, affected_sections, severity "
                "FROM config_diffs WHERE device_id = ? ORDER BY detected_at DESC, id DESC LIMIT 5",
                (device_id,),
            )
            for d in raw_diffs:
                recent_diffs.append({
                    "id": d["id"],
                    "detected_at": d["detected_at"],
                    "affected_sections": _parse_json_safe(d.get("affected_sections"), []),
                    "severity": d.get("severity"),
                })
        else:
            restricted_sources.append("archives_config")

        if can_findings:
            findings = _query_all(
                "SELECT id, rule_id, rule_name, severity, description, detected_at "
                "FROM findings WHERE device_id = ? AND (is_resolved = 0 OR is_resolved IS NULL) "
                "ORDER BY CASE severity WHEN 'CRITIQUE' THEN 1 WHEN 'HAUTE' THEN 2 ELSE 3 END, detected_at DESC LIMIT 15",
                (device_id,),
            )
        else:
            restricted_sources.append("conformite")

        if can_cves:
            cves = _query_all(
                "SELECT id, cve_id, cvss_score, description, ios_version, detected_at "
                "FROM cve_findings WHERE device_id = ? AND (is_resolved = 0 OR is_resolved IS NULL) "
                "ORDER BY cvss_score DESC, detected_at DESC LIMIT 15",
                (device_id,),
            )
        else:
            restricted_sources.append("vulnerabilites")

        crit_findings = [f for f in findings if (f.get("severity") or "").upper() == "CRITIQUE"]
        crit_cves = [c for c in cves if (c.get("cvss_score") or 0) >= 9.0]

        has_any = bool(recent_configs or recent_diffs or findings or cves)
        if not has_any:
            summary = "Aucune dérive de configuration, non-conformité ouverte ni CVE active relevée."
            if restricted_sources:
                summary += f" (Sources restreintes par RBAC : {', '.join(restricted_sources)}.)"
            return _step_result(
                tool, label, view_req, STATUS_EMPTY, PROOF_UNKNOWN, t0,
                summary,
                {
                    "recent_configs": [],
                    "recent_diffs": [],
                    "findings": [],
                    "cves": [],
                    "restricted_sources": restricted_sources,
                },
            )

        summary = (
            f"{len(recent_configs)} snapshot(s) config, {len(recent_diffs)} dérive(s), "
            f"{len(findings)} non-conformité(s) ({len(crit_findings)} critique(s)), "
            f"{len(cves)} CVE non résolue(s) ({len(crit_cves)} CVSS ≥ 9.0)."
        )
        if restricted_sources:
            summary += f" (Restreint RBAC : {', '.join(restricted_sources)}.)"

        return _step_result(
            tool, label, view_req, STATUS_OK, PROOF_MEASURED, t0,
            summary,
            {
                "recent_configs": recent_configs,
                "recent_diffs": recent_diffs,
                "findings": findings,
                "cves": cves,
                "critical_findings_count": len(crit_findings),
                "critical_cves_count": len(crit_cves),
                "restricted_sources": restricted_sources,
            },
        )
    except Exception as exc:
        return _step_result(
            tool, label, view_req, STATUS_ERROR, PROOF_UNKNOWN, t0,
            f"Erreur lors de l'inspection des dérives/expositions : {exc}",
            {},
        )


# ---------------------------------------------------------------------------
# Outil 7 : inspect_fleet_hotspots
# ---------------------------------------------------------------------------

def inspect_fleet_hotspots(
    allowed: Any = None,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Scanne l'ensemble du parc autorisé pour identifier les points chauds (hors ligne, alertes, conformité, CVE)."""
    tool = "inspect_fleet_hotspots"
    label = "Points chauds du parc (vue globale)"
    view_req = "parc"
    t0 = time.perf_counter()

    can_parc = can_read_any(allowed, ("parc", "preuves", "pannes"))
    can_alerts = can_read_view(allowed, "alertes")
    can_compliance = can_read_view(allowed, "conformite")
    can_cves = can_read_view(allowed, "vulnerabilites")

    if not (can_parc or can_alerts or can_compliance or can_cves):
        return _restricted_step(tool, label, view_req, t0)

    try:
        restricted_sources: List[str] = []
        offline_devices: List[Dict[str, Any]] = []
        top_alert_sites: List[Dict[str, Any]] = []
        worst_compliance: List[Dict[str, Any]] = []
        critical_cve_devices: List[Dict[str, Any]] = []

        if can_parc:
            raw_down = _query_all(
                "SELECT id, hostname, ip, site, role, is_online, is_reachable, last_ping, last_seen "
                "FROM devices "
                "WHERE is_online = 0 OR is_reachable = 0 "
                "ORDER BY site ASC, hostname ASC LIMIT 40"
            )
            for d in raw_down:
                detail = naica_status.reachability_detail(d, now=now)
                is_off = d.get("is_online") in (0, False)
                issue = "offline" if is_off else "console_unreachable"
                offline_devices.append({
                    "device_id": int(d["id"]),
                    "hostname": d["hostname"],
                    "ip": d["ip"],
                    "site": d["site"],
                    "role": d.get("role"),
                    "issue": issue,
                    "state": detail.get("state"),
                    "freshness": detail.get("freshness"),
                    "last_ping": d.get("last_ping"),
                })
            # Priorité aux équipements hors ligne (ping KO), puis console injoignable
            offline_devices.sort(key=lambda x: (0 if x["issue"] == "offline" else 1, x["site"] or "", x["hostname"] or ""))
            offline_devices = offline_devices[:15]
        else:
            restricted_sources.append("parc")

        if can_alerts:
            raw_sites = _query_all(
                "SELECT d.site AS site, COUNT(*) AS alert_count, "
                "SUM(CASE WHEN UPPER(COALESCE(a.severity, '')) = 'CRITIQUE' THEN 1 ELSE 0 END) AS critical_count "
                "FROM alerts a JOIN devices d ON d.id = a.device_id "
                "WHERE (a.is_acked = 0 OR a.is_acked IS NULL) "
                "AND d.site IS NOT NULL AND d.site != '' "
                "GROUP BY d.site "
                "ORDER BY critical_count DESC, alert_count DESC, d.site ASC LIMIT 10"
            )
            for s in raw_sites:
                top_alert_sites.append({
                    "site": s["site"],
                    "alert_count": int(s.get("alert_count") or 0),
                    "critical_count": int(s.get("critical_count") or 0),
                })
        else:
            restricted_sources.append("alertes")

        if can_compliance:
            raw_comp = _query_all(
                "SELECT cs.device_id, d.hostname, d.site, cs.score, cs.scored_at "
                "FROM compliance_scores cs "
                "JOIN (SELECT device_id, MAX(id) AS mid FROM compliance_scores GROUP BY device_id) latest "
                "ON cs.id = latest.mid "
                "JOIN devices d ON d.id = cs.device_id "
                "ORDER BY cs.score ASC, d.hostname ASC LIMIT 10"
            )
            for c in raw_comp:
                worst_compliance.append({
                    "device_id": int(c["device_id"]),
                    "hostname": c["hostname"],
                    "site": c["site"],
                    "score": int(c["score"]) if c.get("score") is not None else None,
                    "scored_at": c.get("scored_at"),
                })
        else:
            restricted_sources.append("conformite")

        if can_cves:
            raw_cves = _query_all(
                "SELECT d.id AS device_id, d.hostname, d.site, COUNT(*) AS critical_cve_count, "
                "MAX(c.cvss_score) AS max_cvss "
                "FROM cve_findings c JOIN devices d ON d.id = c.device_id "
                "WHERE (c.is_resolved = 0 OR c.is_resolved IS NULL) AND c.cvss_score >= 9.0 "
                "GROUP BY d.id, d.hostname, d.site "
                "ORDER BY critical_cve_count DESC, max_cvss DESC, d.hostname ASC LIMIT 10"
            )
            for cv in raw_cves:
                critical_cve_devices.append({
                    "device_id": int(cv["device_id"]),
                    "hostname": cv["hostname"],
                    "site": cv["site"],
                    "critical_cve_count": int(cv.get("critical_cve_count") or 0),
                    "max_cvss": float(cv["max_cvss"]) if cv.get("max_cvss") is not None else None,
                })
        else:
            restricted_sources.append("vulnerabilites")

        # Détermination du principal site et équipement point chaud
        top_hotspot_site: Optional[str] = None
        if top_alert_sites:
            top_hotspot_site = top_alert_sites[0]["site"]
        elif offline_devices:
            site_counts: Dict[str, int] = {}
            for d in offline_devices:
                st = d.get("site")
                if st:
                    site_counts[st] = site_counts.get(st, 0) + (2 if d["issue"] == "offline" else 1)
            if site_counts:
                top_hotspot_site = max(site_counts.items(), key=lambda kv: (kv[1], kv[0]))[0]
        elif critical_cve_devices:
            top_hotspot_site = critical_cve_devices[0].get("site")
        elif worst_compliance:
            top_hotspot_site = worst_compliance[0].get("site")

        top_hotspot_device: Optional[Dict[str, Any]] = None
        if offline_devices:
            # Préférer un équipement hors ligne du site point chaud s'il y en a un
            preferred = [
                d for d in offline_devices
                if d["issue"] == "offline" and (not top_hotspot_site or d.get("site") == top_hotspot_site)
            ]
            chosen = preferred[0] if preferred else offline_devices[0]
            top_hotspot_device = {
                "device_id": chosen["device_id"],
                "hostname": chosen["hostname"],
                "site": chosen.get("site"),
                "reason": chosen["issue"],
            }
        elif critical_cve_devices:
            chosen = critical_cve_devices[0]
            top_hotspot_device = {
                "device_id": chosen["device_id"],
                "hostname": chosen["hostname"],
                "site": chosen.get("site"),
                "reason": "critical_cve",
            }
        elif worst_compliance and (worst_compliance[0].get("score") or 100) < 70:
            chosen = worst_compliance[0]
            top_hotspot_device = {
                "device_id": chosen["device_id"],
                "hostname": chosen["hostname"],
                "site": chosen.get("site"),
                "reason": "low_compliance",
            }

        has_any = bool(offline_devices or top_alert_sites or worst_compliance or critical_cve_devices)
        if not has_any:
            summary = "Aucun point chaud critique détecté sur le parc autorisé."
            if restricted_sources:
                summary += f" (Sources restreintes par RBAC : {', '.join(restricted_sources)}.)"
            return _step_result(
                tool, label, view_req, STATUS_EMPTY, PROOF_MEASURED, t0,
                summary,
                {
                    "offline_devices": [],
                    "top_alert_sites": [],
                    "worst_compliance": [],
                    "critical_cve_devices": [],
                    "top_hotspot_site": None,
                    "top_hotspot_device": None,
                    "restricted_sources": restricted_sources,
                },
            )

        parts: List[str] = []
        if offline_devices:
            off_n = sum(1 for d in offline_devices if d["issue"] == "offline")
            parts.append(f"{len(offline_devices)} équipement(s) hors ligne/injoignable(s) (dont {off_n} ping KO)")
        if top_alert_sites:
            parts.append(
                f"{len(top_alert_sites)} site(s) avec alertes ouvertes "
                f"(principal : {top_alert_sites[0]['site']} avec {top_alert_sites[0]['alert_count']})"
            )
        if critical_cve_devices:
            parts.append(f"{len(critical_cve_devices)} équipement(s) avec CVE critique (CVSS ≥ 9.0)")
        if worst_compliance:
            w0 = worst_compliance[0]
            parts.append(f"pire conformité : {w0['hostname']} ({w0['score']}/100)")

        summary = "Points chauds du parc : " + ", ".join(parts) + "."
        if restricted_sources:
            summary += f" (Restreint RBAC : {', '.join(restricted_sources)}.)"

        return _step_result(
            tool, label, view_req, STATUS_OK, PROOF_MEASURED, t0,
            summary,
            {
                "offline_devices": offline_devices,
                "top_alert_sites": top_alert_sites,
                "worst_compliance": worst_compliance,
                "critical_cve_devices": critical_cve_devices,
                "top_hotspot_site": top_hotspot_site,
                "top_hotspot_device": top_hotspot_device,
                "restricted_sources": restricted_sources,
            },
        )
    except Exception as exc:
        return _step_result(
            tool, label, view_req, STATUS_ERROR, PROOF_UNKNOWN, t0,
            f"Erreur lors du scan global des points chauds : {exc}",
            {},
        )


# ---------------------------------------------------------------------------
# Extraction automatique de cible depuis une question libre
# ---------------------------------------------------------------------------

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def extract_target_from_question(question: str, allowed: Any = None) -> Optional[str]:
    """Détecte une adresse IPv4, un hostname ou un nom de site mentionné dans une question libre.

    Respecte l'isolation RBAC : ne consulte `devices` / `declared_sites` que si les vues
    correspondantes sont autorisées dans `allowed`. Retourne `None` si aucune cible n'est reconnue.
    """
    txt = (question or "").strip()
    if not txt:
        return None

    can_devices = can_read_any(allowed, ("parc", "preuves", "pannes"))
    can_sites = can_read_any(allowed, ("cartographie", "pannes", "parc"))
    if not can_devices and not can_sites:
        return None

    # 1) Adresse IPv4 valide dans la question
    if can_devices:
        for m in _IPV4_RE.finditer(txt):
            cand = m.group(1)
            octets = cand.split(".")
            if all(0 <= int(o) <= 255 for o in octets):
                return cand

    # 2) Hostname existant dans l'inventaire (du plus long au plus court pour éviter les faux positifs)
    if can_devices:
        rows = _query_all(
            "SELECT hostname FROM devices WHERE hostname IS NOT NULL AND hostname != ''"
        )
        hostnames = sorted({str(r["hostname"]).strip() for r in rows if r.get("hostname")}, key=len, reverse=True)
        for h in hostnames:
            if len(h) < 3:
                continue
            if re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(h)}(?![A-Za-z0-9_.-])", txt, re.IGNORECASE):
                return h

    # 3) Nom de site existant dans l'inventaire ou les sites déclarés
    if can_sites:
        site_rows = _query_all(
            "SELECT DISTINCT site FROM devices WHERE site IS NOT NULL AND site != ''"
        )
        decl_rows = _query_all(
            "SELECT name AS site FROM declared_sites WHERE name IS NOT NULL AND name != ''"
        )
        sites = sorted(
            {str(r["site"]).strip() for r in (*site_rows, *decl_rows) if r.get("site")},
            key=len,
            reverse=True,
        )
        for s in sites:
            if len(s) < 3:
                continue
            if re.search(rf"(?<![A-Za-z0-9_À-ÿ-]){re.escape(s)}(?![A-Za-z0-9_À-ÿ-])", txt, re.IGNORECASE):
                return s

    return None


# ---------------------------------------------------------------------------
# Registre officiel des 7 outils lecture seule
# ---------------------------------------------------------------------------

TOOL_REGISTRY: List[Dict[str, Any]] = [
    {
        "name": "inspect_fleet_hotspots",
        "label": "Points chauds du parc (vue globale)",
        "description": "Scanne l'ensemble du parc autorisé : équipements hors ligne/injoignables, sites les plus alertés, pires scores de conformité et CVE critiques.",
        "view_required": "parc",
        "views_accepted": ["parc", "preuves", "pannes", "alertes", "conformite", "vulnerabilites"],
        "read_only": True,
        "fn": inspect_fleet_hotspots,
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "resolve_target",
        "label": "Résolution de la cible",
        "description": "Résout un hostname, une adresse IP, un identifiant équipement ou un nom de site dans l'inventaire NAICA.",
        "view_required": "parc",
        "views_accepted": ["parc", "preuves", "cartographie", "pannes"],
        "read_only": True,
        "fn": resolve_target,
        "parameters": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Hostname, adresse IP, identifiant équipement ou nom de site à résoudre.",
                }
            },
            "required": ["target"],
        },
    },
    {
        "name": "inspect_device_reachability",
        "label": "Joignabilité & fraîcheur équipement",
        "description": "Vérifie l'état ping/console, la fraîcheur multi-sources, la latence et l'historique des transitions d'état.",
        "view_required": "parc",
        "views_accepted": ["parc", "preuves", "pannes"],
        "read_only": True,
        "fn": inspect_device_reachability,
        "parameters": {
            "type": "object",
            "properties": {
                "device_id": {
                    "type": "integer",
                    "description": "Identifiant numérique (device_id) de l'équipement retourné par resolve_target ou inspect_fleet_hotspots.",
                }
            },
            "required": ["device_id"],
        },
    },
    {
        "name": "inspect_site_outage_rca",
        "label": "Analyse de panne & isolement du site (RCA)",
        "description": "Exécute l'analyse de localisation de panne (cause probable, aval isolé, nœuds non vérifiés, alive_despite_cut).",
        "view_required": "pannes",
        "views_accepted": ["pannes", "cartographie"],
        "read_only": True,
        "fn": inspect_site_outage_rca,
        "parameters": {
            "type": "object",
            "properties": {
                "site": {
                    "type": "string",
                    "description": "Nom exact du site à analyser (ex. Bonaberi).",
                }
            },
            "required": ["site"],
        },
    },
    {
        "name": "inspect_topology_context",
        "label": "Contexte topologique (CDP/LLDP & L3)",
        "description": "Inspecte les voisins CDP/LLDP observés, les liens amont/aval et le contexte L3/passerelle.",
        "view_required": "cartographie",
        "views_accepted": ["cartographie", "topologie_l3"],
        "read_only": True,
        "fn": inspect_topology_context,
        "parameters": {
            "type": "object",
            "properties": {
                "device_id": {
                    "type": "integer",
                    "description": "Identifiant numérique (device_id) de l'équipement.",
                }
            },
            "required": ["device_id"],
        },
    },
    {
        "name": "inspect_alerts_and_maintenances",
        "label": "Alertes ouvertes & maintenances opérateurs",
        "description": "Collecte les alertes NAICA ouvertes, les alertes externes corrélées et les maintenances opérateurs déclarées.",
        "view_required": "alertes",
        "views_accepted": ["alertes", "maintenances"],
        "read_only": True,
        "fn": inspect_alerts_and_maintenances,
        "parameters": {
            "type": "object",
            "properties": {
                "device_id": {
                    "type": "integer",
                    "description": "Identifiant numérique optionnel de l'équipement.",
                },
                "site": {
                    "type": "string",
                    "description": "Nom optionnel du site.",
                },
            },
            "required": [],
        },
    },
    {
        "name": "inspect_drifts_and_exposure",
        "label": "Dérives de configuration, conformité & CVE",
        "description": "Consulte les snapshots/dérives de configuration, les non-conformités CIS ouvertes et les CVE non résolues.",
        "view_required": "vulnerabilites",
        "views_accepted": ["vulnerabilites", "conformite", "archives_config"],
        "read_only": True,
        "fn": inspect_drifts_and_exposure,
        "parameters": {
            "type": "object",
            "properties": {
                "device_id": {
                    "type": "integer",
                    "description": "Identifiant numérique (device_id) de l'équipement.",
                }
            },
            "required": ["device_id"],
        },
    },
]


def list_tools_metadata() -> List[Dict[str, Any]]:
    """Retourne les métadonnées sérialisables JSON des 7 outils lecture seule."""
    return [
        {
            "name": t["name"],
            "label": t["label"],
            "description": t["description"],
            "view_required": t["view_required"],
            "views_accepted": list(t["views_accepted"]),
            "read_only": True,
        }
        for t in TOOL_REGISTRY
    ]


def ollama_tool_schemas(allowed: Any = None) -> List[Dict[str, Any]]:
    """Retourne les schémas JSON OpenAI/Ollama UNIQUEMENT pour les outils autorisés par RBAC."""
    schemas: List[Dict[str, Any]] = []
    for t in TOOL_REGISTRY:
        if not can_read_any(allowed, t["views_accepted"]):
            continue
        schemas.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["parameters"],
            },
        })
    return schemas
