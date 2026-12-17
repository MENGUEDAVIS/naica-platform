"""
NAICA — Collecte des faits réseau FortiGate (Network Truth v2).

Pour chaque pare-feu de l'inventaire (rôle firewall, IP renseignée) : lit via l'API FortiOS
(GET uniquement — aucune écriture de configuration) interfaces, VLAN/sous-interfaces, routes,
SD-WAN, HA et ARP, les normalise (netmodel.firewall) et enregistre le dernier instantané.
Un échec complet conserve le dernier bon instantané.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from naica.database import db
from naica.netmodel.firewall import normalize_fortigate

_TS = "%Y-%m-%d %H:%M:%S"


def _enabled() -> bool:
    try:
        from config.loader import load_settings
        return bool(load_settings().raw().get("fortigate", {}).get("enabled", True))
    except Exception:
        return True


def collect_fortigate_networks(site: Optional[str] = None,
                               fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
                               workers: int = 4) -> Dict[str, Any]:
    """Retourne {collected: [hostname], failed: {hostname: erreur}, skipped: raison|None}."""
    if fetch is None:
        if not _enabled():
            return {"collected": [], "failed": {}, "skipped": "fortigate.enabled=false"}
        from naica.collect.fortigate_api import collection_available, fetch_network_snapshot
        gate_open = collection_available()

        def fetch(ip: str) -> Dict[str, Any]:       # chemin RC2 : lecture seule demandée EXPLICITEMENT
            return fetch_network_snapshot(ip, read_only=True)
    else:
        gate_open = True
    fws = [d for d in db.list_devices()
           if (d.get("role") or "") == "firewall" and d.get("ip") and (site is None or d.get("site") == site)]
    res: Dict[str, Any] = {"collected": [], "failed": {}, "skipped": None}
    if not fws:
        res["skipped"] = "aucun équipement role=firewall avec IP dans l'inventaire"
        return res
    if not gate_open:
        # Garde lecture seule : ni jeton ni opt-in -> AUCUNE requête (pas de repli mot de passe) ; preuve « indisponible ».
        err = "FORTIGATE_TOKEN_REQUIRED: jeton d'API lecture seule absent — collecte FortiGate ignorée"
        for d in fws:
            db.mark_fortigate_snapshot_failed(d["hostname"], d.get("site") or "Inconnu", d["ip"], err)
            res["failed"][d["hostname"]] = err
        res["skipped"] = "fortigate_token absent (mode lecture seule) — collecte FortiGate ignorée"
        return res

    def one(d: Dict[str, Any]):
        try:
            raw = fetch(d["ip"])
            now = datetime.now().strftime(_TS)
            facts = normalize_fortigate(raw, d["hostname"], d.get("site") or "Inconnu", now)
            return d, facts, None
        except Exception as e:      # FortiGateError ou réseau : on garde le dernier bon instantané
            return d, None, str(e)

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(fws)))) as ex:
        for d, facts, err in ex.map(one, fws):
            if facts is not None:
                db.save_fortigate_snapshot(d["hostname"], d.get("site") or "Inconnu", d["ip"],
                                           facts["collected_at"], facts, facts.get("errors"))
                # Mettre à jour l'état de l'équipement dans l'inventaire devices (Network Truth)
                try:
                    dev_update: Dict[str, Any] = {
                        "id": d["id"],
                        "last_seen": facts["collected_at"],
                        "is_reachable": 1,
                        "is_online": 1,
                    }
                    if facts.get("version"):
                        dev_update["ios_version"] = facts["version"]
                    if facts.get("model"):
                        dev_update["model"] = facts["model"]
                    if facts.get("serial"):
                        dev_update["serial_number"] = facts["serial"]
                    db.upsert_device(dev_update)
                except Exception:
                    pass
                res["collected"].append(d["hostname"])
            else:
                db.mark_fortigate_snapshot_failed(d["hostname"], d.get("site") or "Inconnu", d["ip"], err or "erreur inconnue")
                res["failed"][d["hostname"]] = err
    return res
