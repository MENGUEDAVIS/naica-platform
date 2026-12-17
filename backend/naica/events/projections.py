"""
NAICA — Read Models & Deterministic Projection Rebuild Engine (v1).

Implements Sections 13 & 14:
- Maintains `site_assurance_projection`, `fleet_operations_projection`, and `incident_projection`
- Read models are disposable derived projections (never authoritative evidence stores)
- `rebuild_projection(...)` deletes and deterministically reconstructs projections from
  persisted domain state and events.
"""

from datetime import datetime
import json
import sqlite3
from typing import Any, Dict, List, Optional

from naica.database import db
from naica.events.envelope import AssuranceEvent


def _refresh_site_projection_row(
    conn: sqlite3.Connection,
    site: str,
    *,
    source_event_id: Optional[str] = None,
    rebuilt_at: Optional[str] = None,
    event_type: Optional[str] = None,
) -> Dict[str, Any]:
    """Recomputes and upserts `site_assurance_projection` for `site` from persisted domain tables."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    reb_str = rebuilt_at or now_str
    cur = conn.cursor()

    # Alert counters from operational_alerts
    cur.execute(
        """SELECT status, operational_priority, finding_type, COUNT(*)
           FROM operational_alerts
           WHERE site = ?
           GROUP BY status, operational_priority, finding_type""",
        (site,),
    )
    open_cnt = 0
    ack_cnt = 0
    supp_cnt = 0
    crit_cnt = 0
    has_reach_alert = False
    for st, prio, f_type, cnt in cur.fetchall():
        c_val = int(cnt)
        if st in ("OPEN", "REOPENED"):
            open_cnt += c_val
            if prio == "CRITICAL":
                crit_cnt += c_val
            if f_type == "reachability":
                has_reach_alert = True
        elif st == "ACKNOWLEDGED":
            ack_cnt += c_val
        elif st == "SUPPRESSED":
            supp_cnt += c_val

    # Active incident count from operational_incidents
    cur.execute(
        "SELECT COUNT(*) FROM operational_incidents WHERE site = ? AND status = 'OPEN'",
        (site,),
    )
    inc_row = cur.fetchone()
    active_inc_cnt = int(inc_row[0]) if inc_row else 0

    # Site trust & governing coverage: reuse existing row on non-topology incremental updates,
    # otherwise compute from cached site topology.
    trust_state = "UNKNOWN"
    governing_cov = 0
    topology_events = {"TopologyChanged", "NeighborChanged", "InterfaceStateChanged", "DeviceIdentityChanged"}
    if rebuilt_at is None and event_type not in topology_events:
        cur.execute(
            "SELECT trust_state, governing_coverage FROM site_assurance_projection WHERE site = ?",
            (site,),
        )
        existing_proj = cur.fetchone()
        if existing_proj and existing_proj[0] and existing_proj[0] != "UNKNOWN":
            trust_state = str(existing_proj[0])
            governing_cov = int(existing_proj[1] or 0)

    if trust_state == "UNKNOWN":
        try:
            from naica.multisite import classify_site_trust
            from naica.site_intel import build_site_topology

            topo = build_site_topology(site)
            if topo:
                trust_state, _ = classify_site_trust(topo)
                cov = topo.get("coverage", {})
                if cov and cov.get("score") is not None:
                    governing_cov = int(cov.get("score"))
        except Exception:
            pass

    campus_state = (
        "insufficient_knowledge"
        if trust_state == "LIMITED" and governing_cov < 50 and not has_reach_alert
        else "observed"
    )

    # Compliance & vulnerability summary counts for read model
    cur.execute(
        """SELECT pe.state, COUNT(*)
           FROM policy_evaluations pe
           JOIN devices d ON d.id = pe.device_id
           WHERE d.site = ?
           GROUP BY pe.state""",
        (site,),
    )
    comp_counts = {r[0]: int(r[1]) for r in cur.fetchall()}

    cur.execute(
        """SELECT c.applicability, COUNT(*)
           FROM cve_findings c
           JOIN devices d ON d.id = c.device_id
           WHERE d.site = ? AND c.is_resolved = 0
           GROUP BY c.applicability""",
        (site,),
    )
    vuln_counts = {r[0]: int(r[1]) for r in cur.fetchall()}

    if not source_event_id:
        cur.execute(
            "SELECT event_id FROM assurance_outbox WHERE site = ? ORDER BY id DESC LIMIT 1",
            (site,),
        )
        ev_r = cur.fetchone()
        if ev_r:
            source_event_id = ev_r[0]

    projection_payload = {
        "site": site,
        "trust_state": trust_state,
        "governing_coverage": governing_cov,
        "campus_topology_state": campus_state,
        "summary": {
            "open_alerts_count": open_cnt,
            "acknowledged_alerts_count": ack_cnt,
            "suppressed_alerts_count": supp_cnt,
            "active_incidents_count": active_inc_cnt,
            "critical_alerts_count": crit_cnt,
        },
        "compliance_summary": comp_counts,
        "vulnerability_summary": vuln_counts,
        "authoritative_evidence_store": False,
        "source_event_id": source_event_id,
    }

    conn.execute(
        """INSERT INTO site_assurance_projection (
               site, trust_state, governing_coverage, campus_topology_state,
               open_alerts_count, acknowledged_alerts_count, suppressed_alerts_count,
               active_incidents_count, critical_alerts_count,
               projection_json, source_event_id, rebuilt_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(site) DO UPDATE SET
               trust_state = excluded.trust_state,
               governing_coverage = excluded.governing_coverage,
               campus_topology_state = excluded.campus_topology_state,
               open_alerts_count = excluded.open_alerts_count,
               acknowledged_alerts_count = excluded.acknowledged_alerts_count,
               suppressed_alerts_count = excluded.suppressed_alerts_count,
               active_incidents_count = excluded.active_incidents_count,
               critical_alerts_count = excluded.critical_alerts_count,
               projection_json = excluded.projection_json,
               source_event_id = COALESCE(excluded.source_event_id, site_assurance_projection.source_event_id),
               rebuilt_at = excluded.rebuilt_at,
               updated_at = excluded.updated_at""",
        (
            site,
            trust_state,
            governing_cov,
            campus_state,
            open_cnt,
            ack_cnt,
            supp_cnt,
            active_inc_cnt,
            crit_cnt,
            json.dumps(projection_payload, ensure_ascii=False, sort_keys=True),
            source_event_id,
            reb_str,
            now_str,
        ),
    )
    return projection_payload


def _refresh_incident_projections(
    conn: sqlite3.Connection,
    site: Optional[str] = None,
    *,
    source_event_id: Optional[str] = None,
    rebuilt_at: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Recomputes and upserts `incident_projection` rows from persisted `operational_incidents`."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    reb_str = rebuilt_at or now_str
    cur = conn.cursor()

    sql = """SELECT id, incident_number, site, title, kind, status, severity, priority_score,
                    primary_device, scope_json, correlation_state, correlation_confidence,
                    correlation_reason, root_cause, root_cause_state, created_at, updated_at
             FROM operational_incidents WHERE 1=1"""
    params: List[Any] = []
    if site:
        sql += " AND site = ?"
        params.append(site)
    sql += " ORDER BY id ASC"
    cur.execute(sql, params)
    inc_rows = cur.fetchall()

    results: List[Dict[str, Any]] = []
    active_ids = set()
    for r in inc_rows:
        (
            inc_id, inc_num, inc_site, title, kind, status, sev, prio_sc,
            prim_dev, scope_j, corr_st, corr_conf, corr_reason, root_c, root_c_st, c_at, u_at,
        ) = r
        active_ids.add(inc_id)
        cur.execute(
            "SELECT alert_id FROM alert_incident_correlations WHERE incident_id = ? ORDER BY alert_id ASC",
            (inc_id,),
        )
        alert_ids = [ar[0] for ar in cur.fetchall()]
        try:
            scope = json.loads(scope_j) if scope_j else {}
        except Exception:
            scope = {}

        ev_id = source_event_id
        if not ev_id:
            cur.execute(
                "SELECT event_id FROM assurance_outbox WHERE aggregate_id = ? ORDER BY id DESC LIMIT 1",
                (inc_id,),
            )
            er = cur.fetchone()
            if er:
                ev_id = er[0]

        proj_data = {
            "incident_id": inc_id,
            "incident_number": inc_num,
            "site": inc_site,
            "title": title,
            "kind": kind,
            "status": status,
            "severity": sev,
            "priority_score": float(prio_sc or 0.0),
            "primary_device": prim_dev,
            "correlation_state": corr_st or "candidate",
            "correlation_confidence": float(corr_conf if corr_conf is not None else 0.5),
            "correlation_reason": corr_reason,
            "root_cause": root_c,
            "root_cause_state": root_c_st or "unproven",
            "alerts": alert_ids,
            "alert_count": len(alert_ids),
            "scope": scope,
            "created_at": c_at,
            "updated_at": u_at,
            "authoritative_evidence_store": False,
            "source_event_id": ev_id,
        }

        conn.execute(
            """INSERT INTO incident_projection (
                   incident_id, site, title, kind, status, severity, priority_score,
                   primary_device, correlation_state, correlation_confidence,
                   root_cause, root_cause_state, alert_count,
                   projection_json, source_event_id, rebuilt_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(incident_id) DO UPDATE SET
                   site = excluded.site,
                   title = excluded.title,
                   kind = excluded.kind,
                   status = excluded.status,
                   severity = excluded.severity,
                   priority_score = excluded.priority_score,
                   primary_device = excluded.primary_device,
                   correlation_state = excluded.correlation_state,
                   correlation_confidence = excluded.correlation_confidence,
                   root_cause = excluded.root_cause,
                   root_cause_state = excluded.root_cause_state,
                   alert_count = excluded.alert_count,
                   projection_json = excluded.projection_json,
                   source_event_id = COALESCE(excluded.source_event_id, incident_projection.source_event_id),
                   rebuilt_at = excluded.rebuilt_at,
                   updated_at = excluded.updated_at""",
            (
                inc_id,
                inc_site,
                title,
                kind,
                status,
                sev,
                float(prio_sc or 0.0),
                prim_dev,
                corr_st or "candidate",
                float(corr_conf if corr_conf is not None else 0.5),
                root_c,
                root_c_st or "unproven",
                len(alert_ids),
                json.dumps(proj_data, ensure_ascii=False, sort_keys=True),
                ev_id,
                reb_str,
                now_str,
            ),
        )
        results.append(proj_data)

    # Remove stale incident projections for the target site if deleted from operational_incidents
    if site:
        cur.execute("SELECT incident_id FROM incident_projection WHERE site = ?", (site,))
        for (old_id,) in cur.fetchall():
            if old_id not in active_ids:
                conn.execute("DELETE FROM incident_projection WHERE incident_id = ?", (old_id,))

    return results


def _refresh_fleet_projection(
    conn: sqlite3.Connection,
    *,
    source_event_id: Optional[str] = None,
    rebuilt_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Recomputes and upserts `fleet_operations_projection` from site projections / operational tables."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    reb_str = rebuilt_at or now_str
    cur = conn.cursor()

    cur.execute(
        """SELECT site, trust_state, governing_coverage, open_alerts_count,
                  acknowledged_alerts_count, suppressed_alerts_count,
                  active_incidents_count, critical_alerts_count
           FROM site_assurance_projection
           ORDER BY site ASC"""
    )
    rows = cur.fetchall()

    total_open = 0
    total_crit = 0
    total_ack = 0
    total_inc = 0
    degraded_sites: List[str] = []
    by_site: Dict[str, Any] = {}

    for r in rows:
        s_name, t_state, gov_cov, op_c, ack_c, supp_c, inc_c, crit_c = r
        total_open += int(op_c)
        total_crit += int(crit_c)
        total_ack += int(ack_c)
        total_inc += int(inc_c)
        if int(inc_c) > 0 or int(crit_c) > 0:
            degraded_sites.append(s_name)
        by_site[s_name] = {
            "trust_state": t_state,
            "governing_coverage": int(gov_cov),
            "open_alerts_count": int(op_c),
            "acknowledged_alerts_count": int(ack_c),
            "suppressed_alerts_count": int(supp_c),
            "active_incidents_count": int(inc_c),
            "critical_alerts_count": int(crit_c),
        }

    if not source_event_id:
        cur.execute("SELECT event_id FROM assurance_outbox ORDER BY id DESC LIMIT 1")
        er = cur.fetchone()
        if er:
            source_event_id = er[0]

    fleet_payload = {
        "projection_key": "fleet_global",
        "operational_summary": {
            "active_incidents": total_inc,
            "critical_alerts": total_crit,
            "degraded_sites": degraded_sites,
            "degraded_sites_count": len(degraded_sites),
            "acknowledged_alerts": total_ack,
            "total_open_alerts": total_open,
        },
        "by_site": by_site,
        "multi_site_map_authoritative": False,
        "authoritative_evidence_store": False,
        "source_event_id": source_event_id,
    }

    conn.execute(
        """INSERT INTO fleet_operations_projection (
               projection_key, active_incidents, critical_alerts, degraded_sites_count,
               acknowledged_alerts, total_open_alerts, multi_site_map_authoritative,
               projection_json, source_event_id, rebuilt_at, updated_at
           ) VALUES ('fleet_global', ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
           ON CONFLICT(projection_key) DO UPDATE SET
               active_incidents = excluded.active_incidents,
               critical_alerts = excluded.critical_alerts,
               degraded_sites_count = excluded.degraded_sites_count,
               acknowledged_alerts = excluded.acknowledged_alerts,
               total_open_alerts = excluded.total_open_alerts,
               multi_site_map_authoritative = 0,
               projection_json = excluded.projection_json,
               source_event_id = COALESCE(excluded.source_event_id, fleet_operations_projection.source_event_id),
               rebuilt_at = excluded.rebuilt_at,
               updated_at = excluded.updated_at""",
        (
            total_inc,
            total_crit,
            len(degraded_sites),
            total_ack,
            total_open,
            json.dumps(fleet_payload, ensure_ascii=False, sort_keys=True),
            source_event_id,
            reb_str,
            now_str,
        ),
    )
    return fleet_payload


def update_projection_from_event(conn: sqlite3.Connection, event: AssuranceEvent) -> Dict[str, Any]:
    """Updates read-model projections incrementally in response to a processed AssuranceEvent."""
    site = event.site or event.payload.get("site")
    updated: List[str] = []

    if site:
        _refresh_site_projection_row(
            conn,
            site,
            source_event_id=event.event_id,
            event_type=event.event_type,
        )
        updated.append("site_assurance_projection")
        _refresh_incident_projections(conn, site=site, source_event_id=event.event_id)
        updated.append("incident_projection")
    elif event.aggregate_type == "incident":
        _refresh_incident_projections(conn, site=None, source_event_id=event.event_id)
        updated.append("incident_projection")

    _refresh_fleet_projection(conn, source_event_id=event.event_id)
    updated.append("fleet_operations_projection")
    return {"event_id": event.event_id, "updated_projections": updated}


def rebuild_projection(
    projection_name: str = "all",
    *,
    site: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Deletes and deterministically rebuilds read models from persisted domain state and events (Section 14).

    Supported `projection_name` values:
    - 'all'
    - 'site_assurance_projection'
    - 'fleet_operations_projection'
    - 'incident_projection'
    """
    valid_names = {"all", "site_assurance_projection", "fleet_operations_projection", "incident_projection"}
    if projection_name not in valid_names:
        raise ValueError(f"Unknown projection_name={projection_name!r}. Valid: {sorted(valid_names)}")

    def _do(c: sqlite3.Connection) -> Dict[str, Any]:
        rebuilt_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur = c.cursor()

        if site:
            sites = [site]
        else:
            cur.execute("SELECT DISTINCT site FROM devices WHERE site IS NOT NULL AND site != '' ORDER BY site ASC")
            sites = [r[0] for r in cur.fetchall()]

        rebuilt_sites: Dict[str, Any] = {}
        rebuilt_incidents: List[Dict[str, Any]] = []
        fleet_proj: Optional[Dict[str, Any]] = None

        if projection_name in ("all", "site_assurance_projection", "fleet_operations_projection"):
            if site and projection_name == "site_assurance_projection":
                c.execute("DELETE FROM site_assurance_projection WHERE site = ?", (site,))
            else:
                c.execute("DELETE FROM site_assurance_projection")
            for s in sites:
                rebuilt_sites[s] = _refresh_site_projection_row(c, s, rebuilt_at=rebuilt_at)

        if projection_name in ("all", "incident_projection"):
            if site:
                c.execute("DELETE FROM incident_projection WHERE site = ?", (site,))
                rebuilt_incidents = _refresh_incident_projections(c, site=site, rebuilt_at=rebuilt_at)
            else:
                c.execute("DELETE FROM incident_projection")
                rebuilt_incidents = _refresh_incident_projections(c, site=None, rebuilt_at=rebuilt_at)

        if projection_name in ("all", "fleet_operations_projection", "site_assurance_projection"):
            c.execute("DELETE FROM fleet_operations_projection")
            fleet_proj = _refresh_fleet_projection(c, rebuilt_at=rebuilt_at)

        c.commit()
        return {
            "projection_name": projection_name,
            "rebuilt_at": rebuilt_at,
            "sites_rebuilt": sorted(rebuilt_sites.keys()),
            "site_projections": rebuilt_sites,
            "incident_projections_count": len(rebuilt_incidents),
            "incident_projections": rebuilt_incidents,
            "fleet_projection": fleet_proj,
        }

    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)


def get_site_assurance_projection(site: str, conn: Optional[sqlite3.Connection] = None) -> Optional[Dict[str, Any]]:
    def _q(c: sqlite3.Connection) -> Optional[Dict[str, Any]]:
        cur = c.cursor()
        cur.execute(
            """SELECT site, trust_state, governing_coverage, campus_topology_state,
                      open_alerts_count, acknowledged_alerts_count, suppressed_alerts_count,
                      active_incidents_count, critical_alerts_count, projection_json,
                      source_event_id, rebuilt_at, updated_at
               FROM site_assurance_projection WHERE site = ?""",
            (site,),
        )
        row = cur.fetchone()
        if not row:
            return None
        return {
            "site": row[0],
            "trust_state": row[1],
            "governing_coverage": int(row[2]),
            "campus_topology_state": row[3],
            "open_alerts_count": int(row[4]),
            "acknowledged_alerts_count": int(row[5]),
            "suppressed_alerts_count": int(row[6]),
            "active_incidents_count": int(row[7]),
            "critical_alerts_count": int(row[8]),
            "projection": json.loads(row[9]) if row[9] else {},
            "source_event_id": row[10],
            "rebuilt_at": row[11],
            "updated_at": row[12],
        }

    if conn is not None:
        return _q(conn)
    with db.get_conn() as c:
        return _q(c)


def get_fleet_operations_projection(conn: Optional[sqlite3.Connection] = None) -> Optional[Dict[str, Any]]:
    def _q(c: sqlite3.Connection) -> Optional[Dict[str, Any]]:
        cur = c.cursor()
        cur.execute(
            """SELECT projection_key, active_incidents, critical_alerts, degraded_sites_count,
                      acknowledged_alerts, total_open_alerts, multi_site_map_authoritative,
                      projection_json, source_event_id, rebuilt_at, updated_at
               FROM fleet_operations_projection WHERE projection_key = 'fleet_global'"""
        )
        row = cur.fetchone()
        if not row:
            return None
        return {
            "projection_key": row[0],
            "active_incidents": int(row[1]),
            "critical_alerts": int(row[2]),
            "degraded_sites_count": int(row[3]),
            "acknowledged_alerts": int(row[4]),
            "total_open_alerts": int(row[5]),
            "multi_site_map_authoritative": bool(row[6]),
            "projection": json.loads(row[7]) if row[7] else {},
            "source_event_id": row[8],
            "rebuilt_at": row[9],
            "updated_at": row[10],
        }

    if conn is not None:
        return _q(conn)
    with db.get_conn() as c:
        return _q(c)


def get_incident_projection(incident_id: str, conn: Optional[sqlite3.Connection] = None) -> Optional[Dict[str, Any]]:
    def _q(c: sqlite3.Connection) -> Optional[Dict[str, Any]]:
        cur = c.cursor()
        cur.execute(
            """SELECT incident_id, site, title, kind, status, severity, priority_score,
                      primary_device, correlation_state, correlation_confidence,
                      root_cause, root_cause_state, alert_count, projection_json,
                      source_event_id, rebuilt_at, updated_at
               FROM incident_projection WHERE incident_id = ?""",
            (incident_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        return {
            "incident_id": row[0],
            "site": row[1],
            "title": row[2],
            "kind": row[3],
            "status": row[4],
            "severity": row[5],
            "priority_score": float(row[6]),
            "primary_device": row[7],
            "correlation_state": row[8],
            "correlation_confidence": float(row[9]),
            "root_cause": row[10],
            "root_cause_state": row[11],
            "alert_count": int(row[12]),
            "projection": json.loads(row[13]) if row[13] else {},
            "source_event_id": row[14],
            "rebuilt_at": row[15],
            "updated_at": row[16],
        }

    if conn is not None:
        return _q(conn)
    with db.get_conn() as c:
        return _q(c)


def list_incident_projections(site: Optional[str] = None, conn: Optional[sqlite3.Connection] = None) -> List[Dict[str, Any]]:
    def _q(c: sqlite3.Connection) -> List[Dict[str, Any]]:
        cur = c.cursor()
        sql = "SELECT incident_id FROM incident_projection WHERE 1=1"
        params: List[Any] = []
        if site:
            sql += " AND site = ?"
            params.append(site)
        sql += " ORDER BY incident_id ASC"
        cur.execute(sql, params)
        ids = [r[0] for r in cur.fetchall()]
        return [p for i in ids if (p := get_incident_projection(i, conn=c)) is not None]

    if conn is not None:
        return _q(conn)
    with db.get_conn() as c:
        return _q(c)
