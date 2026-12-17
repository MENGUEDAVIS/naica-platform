"""
WAN dans le modèle opérationnel canonique (RC2 Phase 1) : Observation -> Événement -> Constat -> Alerte.

Une sonde WAN (FortiGate SD-WAN / ICMP) produit des OBSERVATIONS brutes par lien. Ce module les transforme
de façon déterministe en transitions d'état CONFIRMÉES (hystérésis), enregistre une transition dans
`operational_events` (jamais un doublon si l'état confirmé est inchangé) et, pour une panne confirmée,
crée/réouvre une alerte canonique dédoublonnée (`finding_type='wan_link'`).

Identité d'un lien : (site, fournisseur/opérateur, identifiant de lien). Clé d'entité :
`wan:<site>:<provider>:<link_id>`.

États confirmés : UP | DEGRADED | DOWN | UNKNOWN. Transitions déterministes :
    UP -> DOWN        panne confirmée (après N observations DOWN consécutives)
    DOWN -> DOWN      inchangé : AUCUN événement (compteur d'observations seulement)
    DOWN -> UP        rétablissement confirmé (après M observations UP consécutives)
    UNKNOWN -> DOWN   première panne confirmée d'un lien jamais vu UP
Règles de sûreté :
  - une observation UNKNOWN ne confirme JAMAIS UP / sain / résolu : elle est ignorée (état conservé) ;
  - un rétablissement confirmé est ENREGISTRÉ (événement + `recovery_proven_at` sur l'alerte) mais ne
    résout PAS l'alerte à la place de l'opérateur (règle 14 : pas de résolution automatique sans preuve
    vérifiée par un acteur) ;
  - une fenêtre de maintenance conserve observation, événement et constat, mais supprime l'alerte
    (statut SUPPRESSED) : aucune résolution fabriquée.

Fournisseur (MTN / Orange) : représentation STRUCTURÉE avec provenance —
`provider`, `provider_source` (configured | collector | normalized_alias | heuristic | unknown) et
`provider_confidence`. Précédence : lien déclaré dans `wan_links` (cible identique) > métadonnée
d'un collecteur faisant autorité > alias normalisé > inférence heuristique (nom d'interface,
convention ISP1/ISP2, préfixe IP). Une inférence heuristique n'est JAMAIS promue en identité confirmée :
elle garde sa source `heuristic` jusque dans le ticket.

Seuils (configurables, défauts SÛRS pour la validation hors ligne ; les valeurs réelles CFAO restent
LIVE_VALIDATION_REQUIRED) : `operational.wan.down_confirm_observations` (2), `up_confirm_observations` (2),
`degraded_confirm_observations` (3).
"""

import json
import sqlite3
from datetime import datetime
from typing import Any, Dict, Optional

from naica.database import db
from naica.events.envelope import build_event
from naica.operational import events as ev_engine

STATES = ("UP", "DEGRADED", "DOWN", "UNKNOWN")
DEFAULT_THRESHOLDS = {"DOWN": 2, "UP": 2, "DEGRADED": 3}
ACTOR = "monitor:wan"


def thresholds(override: Optional[Dict[str, int]] = None) -> Dict[str, int]:
    t = dict(DEFAULT_THRESHOLDS)
    try:
        from config.loader import load_settings
        cfg = ((load_settings().raw().get("operational") or {}).get("wan") or {})
        t["DOWN"] = int(cfg.get("down_confirm_observations", t["DOWN"]))
        t["UP"] = int(cfg.get("up_confirm_observations", t["UP"]))
        t["DEGRADED"] = int(cfg.get("degraded_confirm_observations", t["DEGRADED"]))
    except Exception:
        pass
    if override:
        t.update({k: int(v) for k, v in override.items()})
    return {k: max(1, v) for k, v in t.items()}


PROVIDER_CONFIDENCE = {"configured": 1.0, "collector": 0.9, "normalized_alias": 0.7, "heuristic": 0.5, "unknown": 0.0}
_PROVIDER_ALIASES = {
    "MTN": ("mtn", "camtel-mtn", "mtn cameroon", "mtn cameroun"),
    "Orange": ("orange", "ocm", "orange cameroun", "orange cameroon"),
}


def normalize_provider_alias(raw: Any) -> Optional[str]:
    """Nom canonique d'un fournisseur à partir d'un alias exact (pas de recherche de sous-chaîne)."""
    v = str(raw or "").strip().lower()
    for canon, aliases in _PROVIDER_ALIASES.items():
        if v == canon.lower() or v in aliases:
            return canon
    return None


def resolve_provider(site: str, raw: Any, target: Optional[str], hint: Optional[str] = None,
                     conn: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
    """{provider, provider_source, provider_confidence}. Voir la précédence dans l'en-tête du module."""
    raw_s = str(raw or "").strip()
    if not raw_s or raw_s.lower() in ("unknown", "inconnu", "none"):
        return {"provider": "unknown", "provider_source": "unknown", "provider_confidence": 0.0}

    def _row_configured(c) -> Optional[str]:
        try:
            r = c.execute("SELECT operator FROM wan_links WHERE site = ? AND target = ? AND enabled = 1",
                          (site, target)).fetchone()
        except sqlite3.OperationalError:
            return None
        return r[0] if r else None

    cfg_op = None
    if target:
        if conn is not None:
            cfg_op = _row_configured(conn)
        else:
            with db.get_conn() as c:
                cfg_op = _row_configured(c)
    if cfg_op:
        prov = normalize_provider_alias(cfg_op) or str(cfg_op)
        return {"provider": prov, "provider_source": "configured", "provider_confidence": PROVIDER_CONFIDENCE["configured"]}
    canon = normalize_provider_alias(raw_s)
    if hint == "configured":  # lien issu de la table déclarée (sonde ICMP) mais cible non retrouvée
        return {"provider": canon or raw_s, "provider_source": "configured",
                "provider_confidence": PROVIDER_CONFIDENCE["configured"]}
    if hint == "collector":
        return {"provider": canon or raw_s, "provider_source": "collector",
                "provider_confidence": PROVIDER_CONFIDENCE["collector"]}
    if hint == "heuristic":
        return {"provider": canon or raw_s, "provider_source": "heuristic",
                "provider_confidence": PROVIDER_CONFIDENCE["heuristic"]}
    if canon:
        return {"provider": canon, "provider_source": "normalized_alias",
                "provider_confidence": PROVIDER_CONFIDENCE["normalized_alias"]}
    return {"provider": raw_s, "provider_source": "heuristic", "provider_confidence": PROVIDER_CONFIDENCE["heuristic"]}


def wan_settings() -> Dict[str, Any]:
    try:
        from config.loader import load_settings
        return ((load_settings().raw().get("operational") or {}).get("wan") or {})
    except Exception:
        return {}


def normalize_state(raw: Any) -> str:
    v = str(raw or "").strip().lower()
    if v in ("ok", "up", "online", "alive"):
        return "UP"
    if v in ("down", "offline", "dead"):
        return "DOWN"
    if v in ("degraded", "warn", "warning"):
        return "DEGRADED"
    return "UNKNOWN"


def entity_key(site: str, provider: str, link_id: str) -> str:
    return f"wan:{site}:{provider}:{link_id}"


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _maintenance(conn: sqlite3.Connection, site: str, now: str) -> Optional[str]:
    times_to_check = [now]
    curr = _now()
    if curr not in times_to_check:
        times_to_check.append(curr)
    for t in times_to_check:
        rows = conn.execute(
            """SELECT name, scope_type, scope_value FROM alert_suppression_rules
               WHERE active = 1 AND starts_at <= ? AND (expires_at IS NULL OR expires_at >= ?)""", (t, t)).fetchall()
        for name, st, sv in rows:
            st, sv = (st or "").lower(), (sv or "").lower()
            if (st == "fleet" and sv == "*") or (st == "site" and sv == site.lower()):
                return name
    return None


def _emit(conn, event_type: str, alert_id: str, site: str, now: str, payload: Dict[str, Any]) -> None:
    from naica.events.outbox import emit_outbox_event
    ev = build_event(event_type=event_type, aggregate_type="alert", aggregate_id=alert_id, site=site,
                     occurred_at=now, payload={"alert_id": alert_id, "site": site, **payload})
    try:
        emit_outbox_event(conn, ev)
    except sqlite3.OperationalError as exc:
        if "no such table: assurance_outbox" not in str(exc):
            raise


def _audit(conn, alert_id, action, prev, new, reason, now) -> None:
    conn.execute(
        """INSERT INTO operational_audit_log
           (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, timestamp)
           VALUES ('alert', ?, ?, ?, ?, ?, ?, NULL, ?)""", (alert_id, action, ACTOR, prev, new, reason, now))


def _alert_on_outage(conn, site, provider, link_id, ev_payload, now, state: str = "DOWN") -> Optional[str]:
    from naica.operational.priority import compute_operational_priority
    from naica.operational.service import _compute_alert_fingerprint
    degraded = state == "DEGRADED"
    fp = _compute_alert_fingerprint(site, f"{provider}:{link_id}", "wan_link", "connectivity")
    maint = _maintenance(conn, site, now)
    supp = "maintenance_window" if maint else None
    ex = conn.execute("SELECT id, status FROM operational_alerts WHERE fingerprint = ?", (fp,)).fetchone()
    payload_json = json.dumps(ev_payload, ensure_ascii=False)
    if ex is None:
        prio = _wan_priority(degraded)
        a_id = "ALT-WAN-" + fp[:10].upper()
        status = "SUPPRESSED" if supp else "OPEN"
        conn.execute(
            """INSERT INTO operational_alerts
               (id, fingerprint, site, device_hostname, device_role, finding_type, target, title, description,
                source_severity, operational_priority, priority_score, priority_components_json, status,
                evidence_state, evidence_timestamp, evidence_freshness, site_trust, eligibility_reason,
                suppression_reason, suppression_note, first_seen, last_seen, occurrence_count, evidence_payload_json)
               VALUES (?, ?, ?, ?, 'wan_link', 'wan_link', ?, ?, ?, ?, ?, ?, ?, ?, 'confirmed', ?, 'fresh',
                       'UNKNOWN', ?, ?, ?, ?, ?, 1, ?)""",
            (a_id, fp, site, f"{provider}:{link_id}", link_id,
             (f"Lien WAN dégradé : {site} / {provider}" if degraded else f"Lien WAN hors service : {site} / {provider}"),
             (f"Dégradation confirmée du lien {link_id} ({provider}) du site {site}." if degraded
              else f"Panne confirmée du lien {link_id} ({provider}) du site {site}."),
             prio["source_severity"], prio["level"], prio["score"], json.dumps(prio["components"]), status, ev_payload.get("observed_at"),
             "Panne WAN confirmée par observations consécutives (hystérésis)." if not supp
             else "Symptôme observé durant une fenêtre de maintenance : constat et événement préservés, alerte supprimée.",
             supp, f"Fenêtre de maintenance active ({maint})" if supp else None, now, now, payload_json))
        _audit(conn, a_id, "create", None, status, "wan_outage_confirmed", now)
        _emit(conn, "AlertOpened", a_id, site, now, {"previous_state": None, "current_state": status,
                                                     "finding_type": "wan_link", **ev_payload})
        return a_id
    a_id, st = ex
    if st == "RESOLVED":
        new = "SUPPRESSED" if supp else "REOPENED"
        conn.execute("UPDATE operational_alerts SET status=?, resolved_at=NULL, resolved_by=NULL, resolution_reason=NULL, "
                     "last_seen=?, occurrence_count=occurrence_count+1, evidence_payload_json=?, updated_at=? WHERE id=?",
                     (new, now, payload_json, now, a_id))
        _audit(conn, a_id, "reopen", "RESOLVED", new, "wan_outage_confirmed_again", now)
        _emit(conn, "AlertReopened", a_id, site, now, {"previous_state": "RESOLVED", "current_state": new, **ev_payload})
    else:
        prio = _wan_priority(degraded)
        title = f"Lien WAN dégradé : {site} / {provider}" if degraded else f"Lien WAN hors service : {site} / {provider}"
        conn.execute("UPDATE operational_alerts SET last_seen=?, occurrence_count=occurrence_count+1, "
                     "evidence_payload_json=?, title=?, source_severity=?, operational_priority=?, priority_score=?, "
                     "priority_components_json=?, updated_at=? WHERE id=?",
                     (now, payload_json, title, prio["source_severity"], prio["level"], prio["score"],
                      json.dumps(prio["components"]), now, a_id))
    return a_id


def _wan_priority(degraded: bool) -> Dict[str, Any]:
    from naica.operational.priority import compute_operational_priority
    src = "MEDIUM" if degraded else "HIGH"
    p = compute_operational_priority(source_severity=src, device_role="wan_link", site_trust="UNKNOWN",
                                     evidence_confidence=1.0, is_redundant=False,
                                     blast_radius_scope="site_wide", persistence="persistent",
                                     exploitability="confirmed")
    return {**p, "source_severity": src}


def observe_link(site: str, provider: str, link_id: str, raw_state: Any, observed_at: Optional[str] = None,
                 source: str = "wan_probe", evidence: Optional[Dict[str, Any]] = None,
                 conn: Optional[sqlite3.Connection] = None,
                 thresholds_override: Optional[Dict[str, int]] = None,
                 provider_source: Optional[str] = None,
                 provider_confidence: Optional[float] = None) -> Dict[str, Any]:
    """Applique UNE observation brute à la machine d'états du lien. Retourne le résultat déterministe :
    {outcome: baseline|unchanged|transient|ignored_unknown|transition, classification, previous, current, ...}."""
    def _do(c: sqlite3.Connection) -> Dict[str, Any]:
        obs = normalize_state(raw_state)
        now = observed_at or _now()
        key = entity_key(site, provider, link_id)
        th = thresholds(thresholds_override)
        row = c.execute("SELECT last_state, evidence_json, observation_count FROM operational_entity_states "
                        "WHERE entity_key = ?", (key,)).fetchone()
        psrc = provider_source or ("unknown" if provider in ("unknown", "inconnu") else "normalized_alias")
        pconf = provider_confidence if provider_confidence is not None else PROVIDER_CONFIDENCE.get(psrc, 0.0)
        base_ev = {"provider": provider, "provider_source": psrc, "provider_confidence": pconf,
                   "site": site, "link_id": link_id, "source": source, "observed_at": now, **(evidence or {})}

        def _store(confirmed: str, pending: Optional[Dict[str, Any]], count_inc: bool = True):
            ev_json = json.dumps({**base_ev, "pending": pending}, ensure_ascii=False)
            if row is None:
                c.execute("""INSERT INTO operational_entity_states
                             (entity_key, site, hostname, event_type, last_state, last_transition_at, last_observed_at,
                              observation_count, evidence_json) VALUES (?, ?, ?, 'wan_link_state', ?, ?, ?, 1, ?)""",
                          (key, site, f"{provider}:{link_id}", confirmed, now, now, ev_json))
            else:
                c.execute("UPDATE operational_entity_states SET last_observed_at=?, observation_count=observation_count+?, "
                          "evidence_json=? WHERE entity_key=?", (now, 1 if count_inc else 0, ev_json, key))

        # Première observation : base de référence (jamais une alerte à elle seule).
        if row is None:
            if obs == "DOWN":
                _store("UNKNOWN", {"state": "DOWN", "count": 1})
                res = {"outcome": "transient", "classification": "transient_observation", "previous": None,
                       "current": "UNKNOWN", "pending": {"state": "DOWN", "count": 1}}
                if th["DOWN"] <= 1:
                    return _confirm(c, key, site, provider, link_id, "UNKNOWN", "DOWN", now, base_ev, row_exists=True)
                return res
            _store(obs, None)
            return {"outcome": "baseline", "classification": "baseline", "previous": None, "current": obs}

        confirmed = row["last_state"] if isinstance(row, sqlite3.Row) else row[0]
        prev_ev = json.loads((row["evidence_json"] if isinstance(row, sqlite3.Row) else row[1]) or "{}")
        pending = prev_ev.get("pending") or None

        if obs == "UNKNOWN":
            # L'absence de preuve ne confirme rien : ni rétablissement, ni panne.
            _store(confirmed, pending, count_inc=False)
            return {"outcome": "ignored_unknown", "classification": "no_evidence", "previous": confirmed,
                    "current": confirmed}
        if obs == confirmed:
            _store(confirmed, None)
            return {"outcome": "unchanged", "classification": "unchanged", "previous": confirmed, "current": confirmed}

        n = (pending["count"] + 1) if pending and pending.get("state") == obs else 1
        if n >= th[obs]:
            return _confirm(c, key, site, provider, link_id, confirmed, obs, now, base_ev, row_exists=True)
        _store(confirmed, {"state": obs, "count": n})
        return {"outcome": "transient", "classification": "transient_observation", "previous": confirmed,
                "current": confirmed, "pending": {"state": obs, "count": n}, "needed": th[obs]}

    def _confirm(c, key, site, provider, link_id, previous, new, now, base_ev, row_exists):
        c.execute("UPDATE operational_entity_states SET evidence_json=? WHERE entity_key=?",
                  (json.dumps({**base_ev, "pending": None}, ensure_ascii=False), key))
        existing = {key: (previous, now, 0)}
        tr = ev_engine.record_event(c, event_key=key, site=site, hostname=f"{provider}:{link_id}",
                                    event_type="wan_link_state", current_state=new,
                                    evidence={**base_ev, "previous_state": previous, "new_state": new},
                                    confidence=1.0, transition_time=datetime.strptime(now, "%Y-%m-%d %H:%M:%S")
                                    if len(now) == 19 else None, existing_states=existing)
        classification = {"DOWN": "confirmed_outage", "DEGRADED": "confirmed_degradation", "UP": "recovery"}[new]
        alert_id = None
        if new == "DOWN":
            alert_id = _alert_on_outage(c, site, provider, link_id,
                                        {**base_ev, "previous_state": previous, "new_state": new}, now)
        elif new == "DEGRADED" and wan_settings().get("alert_on_degraded", False):
            alert_id = _alert_on_outage(c, site, provider, link_id,
                                        {**base_ev, "previous_state": previous, "new_state": new}, now,
                                        state="DEGRADED")
        elif new == "UP":
            from naica.operational.service import _compute_alert_fingerprint
            fp = _compute_alert_fingerprint(site, f"{provider}:{link_id}", "wan_link", "connectivity")
            ex = c.execute("SELECT id, evidence_payload_json, status FROM operational_alerts WHERE fingerprint=?",
                           (fp,)).fetchone()
            if ex and ex[2] in ("OPEN", "REOPENED", "ACKNOWLEDGED", "SUPPRESSED"):
                pl = json.loads(ex[1] or "{}")
                pl["recovery_proven_at"] = now
                pl["recovery_source"] = base_ev.get("source")
                c.execute("UPDATE operational_alerts SET evidence_payload_json=?, updated_at=? WHERE id=?",
                          (json.dumps(pl, ensure_ascii=False), now, ex[0]))
                _audit(c, ex[0], "recovery_observed", ex[2], ex[2], "wan_recovery_confirmed", now)
                alert_id = ex[0]
                # Cycle de vie LOCAL des tickets : rétablissement observé (jamais une clôture GLPI)
                try:
                    from naica.operational import tickets as _tk
                    _tk.mark_recovery_observed("alert", ex[0], conn=c)
                except Exception:  # noqa: BLE001 — l'observation WAN ne dépend pas de la billetterie
                    pass
                # Rétablissement CONFIRMÉ par hystérésis = preuve positive : résolution par le moniteur (auditée).
                if wan_settings().get("auto_resolve_on_recovery", True):
                    from naica.operational.service import resolve_alert
                    resolve_alert(ex[0], ACTOR, "fixed",
                                  note="Rétablissement confirmé par observations consécutives (hystérésis).",
                                  verification_source="persisted_evidence", conn=c)
        return {"outcome": "transition", "classification": classification, "previous": previous, "current": new,
                "event_recorded": tr is not None, "alert_id": alert_id}

    if conn is not None:
        out = _do(conn)
        conn.commit()
        return out
    with db.get_conn() as c:
        c.row_factory = sqlite3.Row
        out = _do(c)
        c.commit()
        return out


def ingest_probe_result(res: Dict[str, Any], evaluate: bool = True) -> Dict[str, int]:
    """Transforme le résultat de `wan_monitor.probe_sites()` en observations canoniques.

    Le fournisseur est résolu avec sa provenance (`resolve_provider`) à partir de métadonnées structurées de la
    sonde (`operator`, `provider_source`), jamais d'un texte libre. Si des transitions ont été confirmées, le
    cycle d'évaluation des sites concernés est lancé immédiatement (hors ligne : aucune collecte) pour que
    l'incident canonique, la notification et la politique de ticket suivent sans attendre le prochain cycle."""
    counts = {"observed": 0, "transitions": 0, "transient": 0, "errors": 0}
    observed_at = res.get("generated_at")
    touched = set()
    for s_ in res.get("sites", []) or []:
        for l in s_.get("links", []) or []:
            try:
                target = l.get("target") or l.get("iface") or l.get("interface") or "lien"
                prov = resolve_provider(s_["site"], l.get("operator"), str(target), l.get("provider_source"))
                r = observe_link(s_["site"], prov["provider"], str(target), l.get("status"), observed_at,
                                 source=l.get("probe_source") or "wan_probe",
                                 evidence={"latency_ms": l.get("latency_ms"), "loss_pct": l.get("loss_pct"),
                                           "interface": l.get("iface") or l.get("interface")},
                                 provider_source=prov["provider_source"],
                                 provider_confidence=prov["provider_confidence"])
                counts["observed"] += 1
                counts["transitions"] += int(r["outcome"] == "transition")
                counts["transient"] += int(r["outcome"] == "transient")
                if r["outcome"] == "transition":
                    touched.add(s_["site"])
            except Exception:  # noqa: BLE001 — une sonde défaillante ne doit pas interrompre la supervision
                counts["errors"] += 1
    if evaluate and touched:
        try:
            from naica.operational.runner import run_operational_cycle
            run_operational_cycle("wan", sites=sorted(touched))
        except Exception:  # noqa: BLE001
            counts["errors"] += 1
    return counts
