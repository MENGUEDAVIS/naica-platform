"""
Preuves contradictoires — jamais d'écrasement silencieux.

Quand une nouvelle observation contredit un fait établi (site, rôle, modèle, PID, VLAN, passerelle, lien, opérateur WAN,
rôle FHRP), l'ancienne ET la nouvelle valeur sont conservées avec horodatage, source et état dans `evidence_conflicts`
(statut open → acknowledged | resolved). La valeur « courante » affichée peut suivre l'observation la plus récente, mais le
conflit reste visible tant qu'un humain ne l'a pas traité. Un conflit est une lacune de connaissance, pas une alerte.
"""

from typing import Any, Dict, List, Optional

from naica.assurance import store

_RANK = {"unknown": 0, "inferred": 1, "declared": 2, "confirmed": 3}


def _norm(v: Any) -> str:
    return str(v).strip().upper() if v is not None else ""


def record_if_conflicting(subject: str, field: str, previous: Dict[str, Any], new: Dict[str, Any], note: Optional[str] = None) -> Optional[int]:
    """previous/new : {value, state, source, observed_at}. Conflit si les deux ont une valeur, qu'elles diffèrent, et que
    l'ancienne reposait sur une preuve au moins `declared` (une valeur `unknown`/vide n'est jamais « contredite »)."""
    pv, nv = previous.get("value"), new.get("value")
    if pv in (None, "") or nv in (None, ""):
        return None
    if _norm(pv) == _norm(nv):
        return None
    if _RANK.get(previous.get("state", "unknown"), 0) < _RANK["declared"]:
        return None
    return store.add_conflict(subject, field, previous, new, note)


def check_identity(hostname: str, new_identity: Dict[str, Any], previous_identity: Optional[Dict[str, Any]],
                   declared: Optional[Dict[str, Any]]) -> List[int]:
    """Compare la nouvelle identité (observée) à l'ancienne observation ET à l'inventaire déclaré."""
    ids: List[int] = []
    npid = (new_identity.get("product") or {}).get("exact_pid") or {}
    nrow = {"value": npid.get("value"), "state": npid.get("state"), "source": npid.get("source"), "observed_at": new_identity.get("observed_at")}
    if previous_identity:
        ppid = (previous_identity.get("product") or {}).get("exact_pid") or {}
        r = record_if_conflicting(hostname, "pid", {"value": ppid.get("value"), "state": ppid.get("state"), "source": ppid.get("source"),
                                                    "observed_at": previous_identity.get("observed_at")}, nrow,
                                  "le PID observé a changé (remplacement matériel, mauvais équipement, ou erreur d'analyse)")
        if r:
            ids.append(r)
        pser = (previous_identity.get("chassis_serial") or {})
        nser = (new_identity.get("chassis_serial") or {})
        r = record_if_conflicting(hostname, "serial", {**pser, "observed_at": previous_identity.get("observed_at")},
                                  {**nser, "observed_at": new_identity.get("observed_at")}, "le numéro de série du châssis a changé")
        if r:
            ids.append(r)
    if declared and declared.get("model") and nrow["state"] == "confirmed":
        r = record_if_conflicting(hostname, "model", {"value": declared["model"], "state": "declared", "source": "inventory", "observed_at": None}, nrow,
                                  "le modèle déclaré dans l'inventaire diffère du PID lu sur l'équipement")
        if r and _norm(declared["model"]) not in _norm(nrow["value"]) and _norm(nrow["value"]) not in _norm(declared["model"]):
            ids.append(r)
    return ids


def site_digest(site_model: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Faits de site comparables d'une collecte à l'autre : {clé: {value, state, source, observed_at}}."""
    d: Dict[str, Dict[str, Any]] = {}
    role = site_model.get("role") or {}
    d["site:role"] = {"value": role.get("role") if isinstance(role, dict) else role, "state": (role.get("evidence") or {}).get("state", "declared") if isinstance(role, dict) else "declared",
                      "source": "inventory", "observed_at": None}
    for v in site_model.get("vlans", []):
        if v.get("name"):
            ev = v.get("evidence") or {}
            d[f"vlan:{v['id']}:name"] = {"value": v["name"], "state": ev.get("state", "unknown"), "source": ev.get("source"), "observed_at": ev.get("observed_at")}
        gw = v.get("gateway")
        if gw:
            ev = gw.get("evidence") or {}
            d[f"vlan:{v['id']}:gateway"] = {"value": gw.get("ip"), "state": ev.get("state", "unknown"), "source": ev.get("source"), "observed_at": ev.get("observed_at")}
    for l in site_model.get("links", []):
        ev = l.get("evidence") or {}
        key = f"link:{l['from']}|{l['to']}"
        d[key] = {"value": f"{l.get('from_port','')}<>{l.get('to_port','')}", "state": ev.get("state", "unknown"), "source": ev.get("source"), "observed_at": ev.get("observed_at")}
    for g in site_model.get("fhrp", []):
        act = g.get("active") or {}
        if act.get("device"):
            ev = act.get("evidence") or {}
            d[f"fhrp:{g['interface']}/{g['group']}:active"] = {"value": act["device"], "state": ev.get("state", "unknown"), "source": ev.get("source"),
                                                              "observed_at": ev.get("observed_at")}
    for lk in (site_model.get("wan") or {}).get("links", []):
        if lk.get("operator"):
            ev = (site_model.get("wan") or {}).get("evidence") or {}
            d[f"wan:{lk.get('local_interface')}:operator"] = {"value": lk["operator"], "state": ev.get("state", "unknown"), "source": ev.get("source"),
                                                            "observed_at": ev.get("observed_at")}
    return d


_FIELD_OF = {"site": "site", "vlan": None, "link": "link", "fhrp": "fhrp_role", "wan": "wan_provider"}


def check_site(site: str, site_model: Dict[str, Any]) -> List[int]:
    """Compare le digest du site au précédent (stocké dans assurance_cache) ; enregistre les contradictions ; stocke le nouveau digest."""
    new = site_digest(site_model)
    prev_row = store.cache_get("site_digest", site)
    ids: List[int] = []
    if prev_row and prev_row.get("payload"):
        prev = prev_row["payload"]
        for key, nv in new.items():
            pv = prev.get(key)
            if not pv:
                continue
            kind = key.split(":")[0]
            if kind == "vlan":
                field = "vlan" if key.endswith(":name") else "gateway"
            else:
                field = _FIELD_OF.get(kind, kind)
            r = record_if_conflicting(f"{site}/{key}", field, pv, nv,
                                      "changement opérationnel (bascule) ou contradiction à instruire" if field == "fhrp_role" else None)
            if r:
                ids.append(r)
    store.cache_put("site_digest", site, new, ttl_s=10 * 365 * 86400)
    return ids
