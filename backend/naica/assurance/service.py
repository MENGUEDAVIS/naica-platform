"""
Orchestration Infrastructure Assurance : identité → cycle de vie → avis/applicabilité → mise à niveau → renouvellement.
Lecture seule vis-à-vis du réseau : n'utilise que des sorties déjà collectées ; seul accès externe possible = API Cisco (OAuth),
désactivable (`allow_network=False`), avec repli sur le cache périmé.
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from naica.assurance import conflicts, store
from naica.assurance.features import detect_features
from naica.assurance.identity import build_asset_identity
from naica.assurance.lifecycle_model import presentation, worst_status
from naica.assurance.providers import default_registry, resolve_lifecycle
from naica.assurance.renewal import build_plan, score_asset
from naica.assurance.upgrade import recommend_upgrade
from naica.assurance.vulnerability import assess_applicability, summarize
from naica.database import db

IDENTITY_KEYS = ("show_version", "show_inventory", "show_module", "show_switch", "show_license")


def outputs_for(cfg: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Sorties show d'une ligne de configuration → dict de textes (clés du catalogue de commandes)."""
    if not cfg:
        return {}
    try:
        extra = json.loads(cfg.get("extra_shows") or "{}")
    except Exception:
        extra = {}
    out = dict(extra)
    out["show_version"] = cfg.get("show_version")
    out["running_config"] = cfg.get("running_config")
    return out


def compute_identity(device: Dict[str, Any], cfg: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    o = outputs_for(cfg)
    ident = build_asset_identity(device["hostname"], {k: o.get(k) for k in IDENTITY_KEYS},
                                 declared={"model": device.get("model"), "serial": device.get("serial"), "ios_version": device.get("ios_version"),
                                           "role": device.get("role"), "site": device.get("site")},
                                 observed_at=(cfg or {}).get("observed_at") or (cfg or {}).get("collected_at"),
                                 vendor="fortinet" if (device.get("role") == "firewall") else "cisco")
    return ident.to_dict()


def refresh_identity(device_id: int, cfg: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Recalcule et stocke l'identité d'un équipement à partir de sa dernière configuration ; enregistre les conflits."""
    dev = db.get_device(device_id)
    if not dev:
        return None
    cfg = cfg or db.get_latest_config(device_id)
    if not cfg:
        return None
    ident = compute_identity(dev, cfg)
    prev = store.get_identity(device_id)
    conflicts.check_identity(dev["hostname"], ident, prev, {"model": dev.get("model")} if dev.get("model") else None)
    store.save_identity(device_id, ident)
    return ident


def identity_for(device: Dict[str, Any], cfg: Optional[Dict[str, Any]] = None,
                 identities: Optional[Dict[int, Any]] = None) -> Optional[Dict[str, Any]]:
    did = device.get("id")
    if identities and did in identities:
        return identities[did]
    ident = store.get_identity(did) if did else None
    if ident:
        return ident
    cfg = cfg or (db.get_latest_config(did) if did else None)
    return compute_identity(device, cfg) if cfg else None


def lifecycle_view(identity: Dict[str, Any]) -> Dict[str, Any]:
    res = resolve_lifecycle(identity)
    hw, sw = res["hardware"], res["software"]
    hp, sp = presentation(hw), presentation(sw)
    from datetime import datetime, timedelta
    from naica.assurance.providers import _age_s
    pid = ((identity.get("product") or {}).get("exact_pid") or {}).get("value")
    cached = store.cache_get("cisco_eox", pid) if pid else None
    fetched_at = (cached or {}).get("retrieved_at")
    ttl = (cached or {}).get("ttl_s") or 7 * 86400
    age = _age_s(fetched_at)
    has_data = bool(cached and cached.get("payload") is not None)
    freshness = ("CURRENT" if age is not None and age < ttl else "STALE") if has_data else "NO_DATA"
    valid_until = ((datetime.strptime(fetched_at[:19], "%Y-%m-%d %H:%M:%S") + timedelta(seconds=ttl)).isoformat()
                   if fetched_at and age is not None else None)
    return {"hardware": {"record": hw.to_dict() if hw else None, "presentation": hp},
            "software": {"record": sw.to_dict() if sw else None, "presentation": sp,
                         "hints": (sw.hints if sw else [])},
            "overall_status": worst_status(hp["status"], sp["status"]),
            "overall_basis": {"hardware": hp["status"], "software": sp["status"]},
            "sources": res["sources"], "errors": res["errors"],
            "external_evidence": {"source": "cisco_eox", "fetched_at": fetched_at,
                                  "valid_until": valid_until, "freshness": freshness,
                                  "status": freshness if has_data else ("PROVIDER_UNAVAILABLE" if (cached or {}).get("error") else "NO_DATA"),
                                  "provider_status": "NOT_REFRESHED"}}


def refresh_lifecycle(device: Dict[str, Any]) -> Dict[str, Any]:
    """Explicit acquisition only; never called by read projections."""
    from naica.assurance.providers import CiscoEoXLifecycleProvider
    identity = identity_for(device)
    if identity is None:
        return {"status": "NO_DATA", "reason": "identité inconnue"}
    result = CiscoEoXLifecycleProvider().refresh(identity.get("product") or {}, identity.get("software") or {})
    return {"source": result.source.to_dict() if result.source else None,
            "error": result.error, "stale": result.stale}


def assess_device(device: Dict[str, Any], allow_network: bool = False, persist: bool = True) -> Dict[str, Any]:
    """Applicabilité des avis pour un équipement. allow_network=False : cache uniquement (jamais d'appel sortant)."""
    ident = identity_for(device)
    if not ident:
        return {"identity": None, "advisories": {}, "applicability": [], "provider": None, "reason": "aucune configuration collectée"}
    cfg = db.get_latest_config(device["id"])
    o = outputs_for(cfg)
    feats = detect_features(o.get("running_config"), o)
    prov = default_registry().vulnerability[0]
    res = prov.advisories(ident["software"], ident["product"], feats, allow_network=allow_network)
    advs = {a.advisory_id: a.to_dict() for a in res.records}
    rows = [assess_applicability(a, ident, feats, vendor_matched=True) for a in advs.values()]
    if persist and advs:
        store.save_advisories(advs.values())
        store.save_applicability(device["id"], rows)
    return {"identity": ident, "features": feats, "advisories": advs, "applicability": rows,
            "provider": res.source.to_dict() if res.source else None, "stale": res.stale, "error": res.error,
            "summary": summarize(rows)}


def stored_assessment(device: Dict[str, Any]) -> Dict[str, Any]:
    """Applicabilité déjà calculée (base) — aucune requête externe."""
    rows = store.list_applicability(device["id"])
    advs = store.get_advisories([r["advisory_id"] for r in rows])
    return {"applicability": rows, "advisories": advs, "summary": summarize(rows)}


def batch_stored_assessments(device_ids: Any) -> Dict[int, Dict[str, Any]]:
    """Applicabilité en batch pour un ensemble d'équipements (élimine le N+1)."""
    if not device_ids:
        return {}
    out: Dict[int, Dict[str, Any]] = {}
    ids = list(device_ids)
    all_rows: List[Dict[str, Any]] = []
    with db.get_conn() as c:
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            rows = c.execute(f"SELECT * FROM advisory_applicability WHERE device_id IN ({marks})", chunk).fetchall()
            for r in rows:
                d = dict(r)
                d["reasons"], d["conditions"] = store._load(d["reasons"], []), store._load(d["conditions"], [])
                all_rows.append(d)

    advisory_ids = list({r["advisory_id"] for r in all_rows if r.get("advisory_id")})
    all_advs = store.get_advisories(advisory_ids)

    by_dev: Dict[int, List[Dict[str, Any]]] = {}
    for r in all_rows:
        by_dev.setdefault(r["device_id"], []).append(r)

    for did in ids:
        dev_rows = by_dev.get(did, [])
        dev_advs = {r["advisory_id"]: all_advs[r["advisory_id"]] for r in dev_rows if r["advisory_id"] in all_advs}
        out[did] = {"applicability": dev_rows, "advisories": dev_advs, "summary": summarize(dev_rows)}
    return out


def upgrade_for(device: Dict[str, Any], lifecycle: Optional[Dict[str, Any]] = None, assessment: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    ident = identity_for(device)
    if not ident:
        return {"readiness": "insufficient_evidence", "why": ["aucune identité"], "executes_nothing": True}
    lifecycle = lifecycle or lifecycle_view(ident)
    assessment = assessment or stored_assessment(device)
    prov = default_registry().upgrade[0].advise(ident["product"], ident["software"])
    data = prov.records[0] if prov.records else {}
    return recommend_upgrade(ident, assessment["applicability"], assessment["advisories"], lifecycle["software"]["presentation"], data)


_IFACE_SPEED_PREFIXES: Tuple[Tuple[str, float], ...] = (
    ("hundredgigabitethernet", 100e9),
    ("hundredgige", 100e9),
    ("hu", 100e9),
    ("fortygigabitethernet", 40e9),
    ("fortygige", 40e9),
    ("fo", 40e9),
    ("twentyfivegige", 25e9),
    ("twe", 25e9),
    ("tengigabitethernet", 10e9),
    ("tengige", 10e9),
    ("te", 10e9),
    ("gigabitethernet", 1e9),
    ("gi", 1e9),
    ("fastethernet", 100e6),
    ("fa", 100e6),
    ("ethernet", 10e6),
    ("eth", 10e6),
)

_REDUNDANCY_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("HSRP", re.compile(r"(?mi)^\s*standby\s+(?:\d+\s+)?ip\b")),
    ("VRRP", re.compile(r"(?mi)^\s*vrrp\s+(?:\d+\s+)?ip\b")),
    ("GLBP", re.compile(r"(?mi)^\s*glbp\s+(?:\d+\s+)?ip\b")),
    ("vPC", re.compile(r"(?mi)^\s*vpc\s+domain\b")),
    ("HA", re.compile(r"(?ms)config\s+system\s+ha\b.*?set\s+mode\s+(?:a-p|a-a)\b")),
)


def _nominal_speed_bps(interface_name: Optional[str]) -> Optional[float]:
    """Débit nominal (bps) déduit du préfixe d'interface physique standard ; None si non physique / inconnu."""
    if not interface_name:
        return None
    low = interface_name.strip().lower()
    for prefix, speed in _IFACE_SPEED_PREFIXES:
        if low.startswith(prefix) and len(low) > len(prefix) and low[len(prefix)].isdigit():
            return speed
    return None


def _load_business_criticality(conn: Any) -> Tuple[Dict[str, Tuple[str, str]], Dict[str, Tuple[str, str]]]:
    """Charge la table business_criticality (compatible scope_kind/scope_key PG et scope/subject SQLite)."""
    by_device: Dict[str, Tuple[str, str]] = {}
    by_site: Dict[str, Tuple[str, str]] = {}
    try:
        rows = conn.execute("SELECT * FROM business_criticality").fetchall()
    except Exception:
        return by_device, by_site
    for r in rows:
        d = dict(r)
        kind = (d.get("scope_kind") or d.get("scope") or "").strip().lower()
        key = (d.get("scope_key") or d.get("subject") or "").strip()
        val = (d.get("value") or "").strip()
        if not key or not val or val.upper() == "UNKNOWN":
            continue
        if kind in ("device", "asset"):
            by_device[key.lower()] = (val, "équipement")
        elif kind == "site":
            by_site[key.lower()] = (val, f"site {key}")
    return by_device, by_site


def _apply_criticality(
    ctx: Dict[str, Any],
    device: Optional[Dict[str, Any]],
    by_device: Dict[str, Tuple[str, str]],
    by_site: Dict[str, Tuple[str, str]],
) -> None:
    if not device:
        return
    host_key = (device.get("hostname") or "").strip().lower()
    id_key = str(device.get("id")) if device.get("id") is not None else ""
    if host_key and host_key in by_device:
        ctx["criticality"], ctx["criticality_scope"] = by_device[host_key]
        return
    if id_key and id_key in by_device:
        ctx["criticality"], ctx["criticality_scope"] = by_device[id_key]
        return
    site_key = (device.get("site") or "").strip().lower()
    if site_key and site_key in by_site:
        ctx["criticality"], ctx["criticality_scope"] = by_site[site_key]


def _load_fortigate_ha(conn: Any) -> Dict[str, Dict[str, Any]]:
    """Charge l'état HA depuis fortigate_snapshots (1 seule requête batch)."""
    out: Dict[str, Dict[str, Any]] = {}
    try:
        rows = conn.execute("SELECT hostname, data FROM fortigate_snapshots").fetchall()
    except Exception:
        return out
    for r in rows:
        host = (r["hostname"] or "").strip().lower()
        if not host:
            continue
        try:
            payload = json.loads(r["data"] or "{}")
        except Exception:
            continue
        ha = payload.get("ha")
        if isinstance(ha, dict):
            out[host] = ha
    return out


def _detect_redundancy(
    ident: Optional[Dict[str, Any]],
    running_config: Optional[str],
    fg_ha: Optional[Dict[str, Any]] = None,
) -> Optional[Tuple[str, str]]:
    """Détecte une redondance réellement observée (pile matérielle, HSRP/VRRP/GLBP/vPC, FortiGate HA). Ne jamais inventer single_declared."""
    stack_members = (ident or {}).get("stack_members") or []
    if len(stack_members) > 1:
        return ("redundant_observed", f"Pile matérielle observée ({len(stack_members)} membres)")

    if running_config:
        protos = [name for name, pat in _REDUNDANCY_PATTERNS if pat.search(running_config)]
        if protos:
            return ("redundant_observed", f"Redondance protocole observée ({'/'.join(protos)})")

    if isinstance(fg_ha, dict):
        mode = (fg_ha.get("mode") or "").strip().lower()
        peers = fg_ha.get("peers") or []
        ev_state = ((fg_ha.get("evidence") or {}).get("state") or "").lower()
        if mode in ("a-p", "a-a") and (len(peers) > 1 or ev_state == "confirmed"):
            mode_label = "actif/passif" if mode == "a-p" else "actif/actif"
            detail = f"{mode_label}, {len(peers)} nœuds" if len(peers) > 1 else mode_label
            return ("redundant_observed", f"Redondance protocole observée (HA FortiGate {detail})")

    return None


def _ctx_for(device: Dict[str, Any]) -> Dict[str, Any]:
    ctx: Dict[str, Any] = {}
    try:
        since_7d = db._since(days=7)
        with db.get_conn() as c:
            r = c.execute(
                "SELECT COUNT(*) n, MIN(created_at) first FROM alerts WHERE device_id=? "
                "AND alert_type IN ('device_down','console_unreachable') AND created_at >= ?",
                (device["id"], db._since(days=90)),
            ).fetchone()
            first = c.execute("SELECT MIN(created_at) m FROM alerts WHERE device_id=?", (device["id"],)).fetchone()["m"]
            cpu = c.execute(
                "SELECT AVG(cpu_pct) a, COUNT(*) n FROM snmp_metrics WHERE device_id=? AND cpu_pct IS NOT NULL "
                "AND collected_at >= ?",
                (device["id"], since_7d),
            ).fetchone()
            by_device, by_site = _load_business_criticality(c)
            _apply_criticality(ctx, device, by_device, by_site)
            if not (cpu and cpu["n"] and cpu["a"] is not None):
                bw_rows = c.execute(
                    "SELECT interface_name, "
                    "MAX(CASE WHEN COALESCE(in_bps,0) >= COALESCE(out_bps,0) THEN COALESCE(in_bps,0) ELSE COALESCE(out_bps,0) END) max_bps "
                    "FROM snmp_metrics WHERE device_id=? AND collected_at >= ? "
                    "AND (in_bps IS NOT NULL OR out_bps IS NOT NULL) GROUP BY interface_name",
                    (device["id"], since_7d),
                ).fetchall()
                max_util: Optional[float] = None
                for br in bw_rows:
                    spd = _nominal_speed_bps(br["interface_name"])
                    if spd and br["max_bps"] is not None:
                        u = min(100.0, (float(br["max_bps"]) / spd) * 100.0)
                        if max_util is None or u > max_util:
                            max_util = u
                if max_util is not None:
                    ctx["iface_util_pct"] = round(max_util, 1)
            fg_ha = _load_fortigate_ha(c).get((device.get("hostname") or "").strip().lower())
        if first:
            from naica.netmodel.evidence import age_hours
            ctx["monitoring_days"] = int((age_hours(first) or 0) / 24)
            ctx["outages_90d"] = r["n"]
        if cpu and cpu["n"] and cpu["a"] is not None:
            ctx["cpu_avg_pct"] = round(float(cpu["a"]), 1)
        cfg = db.get_latest_config(device["id"]) if device.get("id") else None
        ident = store.get_identity(device["id"]) if device.get("id") else None
        red = _detect_redundancy(ident, (cfg or {}).get("running_config"), fg_ha)
        if red:
            ctx["redundancy"], ctx["redundancy_basis"] = red
    except Exception:
        pass
    return ctx


def batch_ctx_for_devices(device_ids: Any, devices: Optional[List[Dict[str, Any]]] = None) -> Dict[int, Dict[str, Any]]:
    """Contexte opérationnel (alertes, métriques, criticité déclarée) en batch pour un ensemble d'équipements."""
    if not device_ids:
        return {}
    out: Dict[int, Dict[str, Any]] = {did: {} for did in device_ids}
    ids = list(device_ids)
    dev_by_id: Dict[int, Dict[str, Any]] = {d["id"]: d for d in (devices or []) if d.get("id") is not None}
    try:
        from naica.netmodel.evidence import age_hours
        since_90d = db._since(days=90)
        since_7d = db._since(days=7)
        with db.get_conn() as c:
            by_device, by_site = _load_business_criticality(c)
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                marks = ",".join("?" * len(chunk))
                # 0. Declared business criticality (device/asset > site)
                if by_device or by_site:
                    missing_meta = [did for did in chunk if did not in dev_by_id]
                    if missing_meta:
                        m_marks = ",".join("?" * len(missing_meta))
                        for dr in c.execute(
                            f"SELECT id, hostname, site FROM devices WHERE id IN ({m_marks})",
                            missing_meta,
                        ).fetchall():
                            dev_by_id[dr["id"]] = dict(dr)
                    for did in chunk:
                        _apply_criticality(out[did], dev_by_id.get(did), by_device, by_site)

                # 1. First alert (monitoring days) + Outages 90d in a single pass
                a_rows = c.execute(
                    f"SELECT device_id, MIN(created_at) m, "
                    f"SUM(CASE WHEN alert_type IN ('device_down','console_unreachable') "
                    f"AND created_at >= ? THEN 1 ELSE 0 END) n "
                    f"FROM alerts WHERE device_id IN ({marks}) GROUP BY device_id",
                    [since_90d, *chunk],
                ).fetchall()
                for r in a_rows:
                    did = r["device_id"]
                    if r["n"]:
                        out[did]["outages_90d"] = r["n"]
                    first = r["m"]
                    if first:
                        out[did]["monitoring_days"] = int((age_hours(first) or 0) / 24)

                # 2. CPU metrics 7d (any row with cpu_pct IS NOT NULL)
                cpu_rows = c.execute(
                    f"SELECT device_id, AVG(cpu_pct) a, COUNT(*) n FROM snmp_metrics "
                    f"WHERE device_id IN ({marks}) AND cpu_pct IS NOT NULL "
                    f"AND collected_at >= ? GROUP BY device_id",
                    [*chunk, since_7d],
                ).fetchall()
                for r in cpu_rows:
                    did = r["device_id"]
                    if r["n"] and r["a"] is not None:
                        out[did]["cpu_avg_pct"] = round(float(r["a"]), 1)

                # 3. Interface bandwidth utilization fallback (7d) for devices without CPU
                no_cpu = [did for did in chunk if "cpu_avg_pct" not in out[did]]
                if no_cpu:
                    nc_marks = ",".join("?" * len(no_cpu))
                    bw_rows = c.execute(
                        f"SELECT device_id, interface_name, "
                        f"MAX(CASE WHEN COALESCE(in_bps,0) >= COALESCE(out_bps,0) THEN COALESCE(in_bps,0) ELSE COALESCE(out_bps,0) END) max_bps "
                        f"FROM snmp_metrics WHERE device_id IN ({nc_marks}) AND collected_at >= ? "
                        f"AND (in_bps IS NOT NULL OR out_bps IS NOT NULL) "
                        f"GROUP BY device_id, interface_name",
                        [*no_cpu, since_7d],
                    ).fetchall()
                    max_util_by_dev: Dict[int, float] = {}
                    for br in bw_rows:
                        spd = _nominal_speed_bps(br["interface_name"])
                        if spd and br["max_bps"] is not None:
                            did = br["device_id"]
                            u = min(100.0, (float(br["max_bps"]) / spd) * 100.0)
                            if did not in max_util_by_dev or u > max_util_by_dev[did]:
                                max_util_by_dev[did] = u
                    for did, u in max_util_by_dev.items():
                        out[did]["iface_util_pct"] = round(u, 1)
    except Exception:
        pass
    return out


def renewal_plan(
    site: Optional[str] = None,
    devices: Optional[List[Dict[str, Any]]] = None,
    identities: Optional[Dict[int, Any]] = None,
    lifecycles: Optional[Dict[int, Any]] = None,
    assessments: Optional[Dict[int, Any]] = None,
    contexts: Optional[Dict[int, Any]] = None,
    identities_complete: bool = False,
) -> Dict[str, Any]:
    """Construit le plan avec les lectures d'identité et de cache fournisseur regroupées."""
    if identities is None:
        dev_list = devices if devices is not None else db.list_devices(site=site)
        dev_ids = [
            d["id"] for d in dev_list
            if d.get("id") and (d.get("role") or "") != "server"
        ]
        identities = store.get_identities_by_device_ids(dev_ids)
        identities_complete = True
        pids = [
            ((i.get("product") or {}).get("exact_pid") or {}).get("value")
            for i in identities.values()
            if i
        ]
        with store.cache_memo():
            store.prefetch_cache("cisco_eox", pids)
            return renewal_plan(
                site=site,
                devices=dev_list,
                identities=identities,
                lifecycles=lifecycles,
                assessments=assessments,
                contexts=contexts,
                identities_complete=identities_complete,
            )

    items = []
    dev_list = devices if devices is not None else db.list_devices(site=site)
    non_server_devs = [d for d in dev_list if (d.get("role") or "") != "server"]
    dev_ids = [d["id"] for d in non_server_devs if d.get("id")]
    latest_cfgs: Dict[int, Any] = db.get_latest_configs_by_device_ids(dev_ids) if dev_ids else {}
    fg_ha_by_host: Dict[str, Dict[str, Any]] = {}
    try:
        with db.get_conn() as c:
            fg_ha_by_host = _load_fortigate_ha(c)
    except Exception:
        pass

    if contexts is None:
        contexts = batch_ctx_for_devices(dev_ids, devices=non_server_devs)
    if assessments is None:
        assessments = batch_stored_assessments(dev_ids)

    for d in non_server_devs:
        did = d.get("id")
        cfg_row = latest_cfgs.get(did)
        if identities is not None and did in identities:
            ident = identities[did]
        elif identities_complete and identities is not None:
            ident = compute_identity(d, cfg_row) if cfg_row else None          # même résultat que identity_for, sans relecture
        else:
            ident = identity_for(d, cfg=cfg_row)
        ctx = dict(contexts.get(did, {}))
        if "redundancy" not in ctx:
            red = _detect_redundancy(
                ident,
                (cfg_row or {}).get("running_config"),
                fg_ha_by_host.get((d.get("hostname") or "").strip().lower()),
            )
            if red:
                ctx["redundancy"], ctx["redundancy_basis"] = red
        if ident is None:
            items.append(score_asset({"device": d, "hw_presentation": None, "sw_presentation": None, "applicability": None, "advisories": {},
                                      "upgrade": None, "ctx": ctx}))
            continue
        lc = lifecycles.get(did) if lifecycles is not None and did in lifecycles else lifecycle_view(ident)
        st = assessments.get(did) if assessments is not None and did in assessments else stored_assessment(d)
        app = st["applicability"] if st and st.get("applicability") else None
        advs = st["advisories"] if st and st.get("advisories") else {}
        up = recommend_upgrade(ident, app, advs, lc["software"]["presentation"],
                               (default_registry().upgrade[0].advise(ident["product"], ident["software"]).records or [{}])[0]) if app else None
        it = score_asset({"device": d, "hw_presentation": lc["hardware"]["presentation"], "sw_presentation": lc["software"]["presentation"],
                          "applicability": app, "advisories": advs, "upgrade": up, "ctx": ctx})
        it["identity_state"] = ident["identity_state"]
        items.append(it)
    return build_plan(items)


def sources_status() -> Dict[str, Any]:
    reg = default_registry()
    cache = {c["provider"]: c for c in store.cache_summary()}
    provs = []
    for p in reg.providers():
        c = cache.get(p.info.id, {})
        provs.append({**p.describe(), "last_success": c.get("last_success"), "last_attempt": c.get("last_attempt"),
                      "cached_entries": c.get("entries", 0), "last_error": c.get("last_error"), "degraded": bool(c.get("not_ok"))})
    return {"providers": provs, "lifecycle_entries_imported": len(store.list_lifecycle_entries()),
            "priority": ["official_api", "customer_export", "curated_table", "heuristic(fallback, never a date)", "unknown"]}


# ---------------------------------------------------------------------------------------------
# Couverture de découverte, lacunes, couches
# ---------------------------------------------------------------------------------------------

_SITE_CACHE: Dict[str, Any] = {}
_SITE_TTL_S = 45


def read_site_knowledge(site: str) -> Optional[Dict[str, Any]]:
    """Read a materialized projection, including stale evidence; never evaluate."""
    from naica.assurance.providers import _age_s
    row = store.cache_get("discovery_projection", site)
    if row and row.get("payload") is not None:
        age = _age_s(row.get("retrieved_at"))
        return {**row["payload"], "state": "CURRENT" if age is not None and age < row["ttl_s"] else "STALE",
                "computed_at": row["retrieved_at"]}
    if not db.list_devices(site=site):
        return None
    return {"site": site, "state": "NO_DATA", "computed_at": None, "gaps": [],
            "gap_summary": None, "coverage": {"score": None, "components": [], "by_layer": [],
            "caveat": "Projection non évaluée."}, "note": "Aucune projection Discovery enregistrée."}


def site_knowledge(site: str, sync: bool = False, fresh: bool = False) -> Optional[Dict[str, Any]]:
    """Compatibility read API. fresh never authorizes synchronization."""
    if sync:
        return recompute_site_knowledge(site)
    return read_site_knowledge(site)


def recompute_site_knowledge(site: str) -> Optional[Dict[str, Any]]:
    """Couverture de connaissance + lacunes d'un site. Mémoïsé 45 s (l'assemblage de site est coûteux)."""
    import time
    from naica.assurance.knowledge import assurance_gaps, discovery_coverage, normalize_gaps
    from naica.site_intel import _assemble
    out = _assemble(site)
    if out is None:
        return None
    devices = db.list_devices(site=site)
    identities, apps = {}, {}
    lifecycle_missing = {}
    for d in devices:
        ident = identity_for(d) if (d.get("role") or "") != "server" else None
        if ident:
            identities[d["hostname"]] = ident
            lc = lifecycle_view(ident)
            lifecycle_missing[d["hostname"]] = (lc["hardware"]["presentation"]["status"] == "unknown" or lc["software"]["presentation"]["status"] == "unknown")
        apps[d["hostname"]] = store.list_applicability(d["id"])
    parsed = out.get("_ctx", {}).get("parsed", {})
    conflicts_open = [c for c in store.list_conflicts(status="open") if c["subject"].split("/")[0] in {d["hostname"] for d in devices} | {site}]
    gaps = normalize_gaps(out) + assurance_gaps(site, devices, identities, parsed, lifecycle_missing, apps, conflicts_open)
    coverage = discovery_coverage(out, devices, identities, apps)
    try:
        conflicts.check_site(site, out)
    except Exception:
        pass
    sync_res = store.sync_gaps(site, gaps)
    res = {"site": site, "coverage": coverage, "gaps": gaps, "gap_registry": sync_res,
           "gap_summary": {"total": len(gaps), "limits_analysis": sum(1 for g in gaps if g["impact"] == "limits_analysis"),
                           "by_layer": {str(k): sum(1 for g in gaps if g["layer"] == k) for k in sorted({g["layer"] for g in gaps})}},
           "note": "Les lacunes de connaissance ne sont pas des alertes : aucune notification n'est émise."}
    _SITE_CACHE[site] = (time.time(), res)
    store.cache_put("discovery_projection", site, res, _SITE_TTL_S)
    return read_site_knowledge(site)


LAYER_ACCESS = {
    0: ("inventaire (config.yaml / UI)", "aucun"), 1: ("ping ICMP + TCP 22/23", "réseau"), 2: ("show version / inventory / module / switch / license summary", "SSH/Telnet lecture"),
    3: ("show interfaces status / description / ip interface brief", "SSH/Telnet lecture"), 4: ("show cdp/lldp neighbors detail", "SSH/Telnet lecture"),
    5: ("show vlan / trunk / etherchannel / lacp / mac", "SSH/Telnet lecture"), 6: ("running-config, show ip arp / standby / vrrp / vrf + API FortiGate", "SSH/Telnet lecture, jeton API FortiGate"),
    7: ("show ip route / ospf / bgp", "SSH/Telnet lecture"), 8: ("API FortiGate (GET) interfaces, routes, SD-WAN, HA, ARP, LLDP, DHCP", "jeton API FortiGate lecture"),
    9: ("table MAC + ARP + CDP/LLDP-MED", "SSH/Telnet lecture"), 10: ("API Cisco PSIRT/EoX (optionnelle), tables curées, exports", "identifiants API Cisco (optionnels)"),
}


def layers_status(site: str) -> Optional[Dict[str, Any]]:
    from naica.assurance.commands import LAYERS
    k = site_knowledge(site)
    if k is None:
        return None
    if k["state"] == "NO_DATA":
        return {"site": site, "state": "NO_DATA", "computed_at": None, "layers": [],
                "caveat": "Projection non évaluée."}
    devs = db.list_devices(site=site)
    last = {}
    for d in devs:
        cfg = db.get_latest_config(d["id"])
        if cfg:
            last[d["hostname"]] = cfg.get("observed_at") or cfg.get("collected_at")
    latest = max(last.values()) if last else None
    comp = {c["layer"]: c for c in []}
    by_layer = {b["layer"]: b for b in k["coverage"]["by_layer"]}
    out = []
    for n, name in LAYERS.items():
        src, access = LAYER_ACCESS[n]
        gaps = [g["code"] for g in k["gaps"] if g["layer"] == n]
        b = by_layer.get(n)
        if n == 0:
            last_status = "inventaire"
        elif n == 1:
            reach = [d for d in devs if d.get("is_reachable")]
            b = {"num": len(reach), "den": len(devs), "ratio": round(len(reach) / len(devs), 3) if devs else None}
            last_status = f"{len(reach)}/{len(devs)} joignables"
        else:
            last_status = f"{b['num']}/{b['den']} faits couverts" if b else "non applicable / non mesuré"
        out.append({"layer": n, "name": name, "evidence_source": src, "required_access": access, "last_collection": latest if n >= 2 else None,
                    "status": last_status, "coverage_ratio": (b or {}).get("ratio"), "gap_codes": sorted(set(gaps)), "gap_count": len(gaps)})
    return {"site": site, "state": k["state"], "computed_at": k["computed_at"],
            "layers": out, "caveat": k["coverage"]["caveat"]}
