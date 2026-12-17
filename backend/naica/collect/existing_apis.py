"""
NAICA Collector for existing tools (OpenNMS)
Read-only. Goal: enrich the unified view in NAICA without duplicating collection.
"""

import re
import requests
from typing import Dict, List, Any

from config.loader import load_settings
from naica.database import db

# ---------------- OpenNMS ----------------

def _onms_get(endpoint: str, params: Dict[str, Any] = None) -> Dict[str, Any]:
    """
    GET helper for the OpenNMS REST API.
    Builds {base_url}{api_path}/{endpoint} — api_path defaults to /api/v2.
    Returns parsed JSON dict (or {} on failure).
    """
    settings = load_settings().raw().get("opennms", {})
    base = settings.get("base_url", "").rstrip("/")
    api_path = settings.get("api_path", "/api/v2").strip("/")
    user = settings.get("username")
    if not base or not user:
        return {}

    # Résoudre le mot de passe depuis le vault (VAULT:opennms_pass)
    pwd = settings.get("password", "")
    if isinstance(pwd, str) and pwd.startswith("VAULT:"):
        try:
            from config.vault import Vault
            pwd = Vault().resolve(pwd)
        except Exception as e:
            print(f"[OpenNMS] résolution mot de passe vault échouée: {e}")
            pwd = ""

    url = f"{base}/{api_path}/{endpoint.lstrip('/')}"
    try:
        r = requests.get(
            url,
            auth=(user, pwd),
            headers={"Accept": "application/json"},
            params=params or {},
            # Timeout court : si OpenNMS est injoignable, ne pas faire attendre
            # l'appelant 15 s par requête (3 appels par rapport météo).
            timeout=5,
        )
        r.raise_for_status()
        if not r.content:
            return {}
        return r.json()
    except Exception as e:
        print(f"[OpenNMS] {endpoint} failed: {e} (URL: {url} — vérifier opennms_pass dans le vault + droits REST)")
        return {}


def fetch_opennms_nodes(limit: int = 200) -> List[Dict[str, Any]]:
    data = _onms_get("nodes", {"limit": limit})
    nodes = data.get("node", [])
    if isinstance(nodes, dict):
        nodes = [nodes]
    result = []
    for n in nodes:
        # v2 may expose ipInterfaces; v1 exposed ipInterface — on tente les deux
        ip = None
        ifaces = n.get("ipInterfaces") or n.get("ipInterface")
        if isinstance(ifaces, list) and ifaces:
            ip = ifaces[0].get("ipAddress")
        elif isinstance(ifaces, dict):
            ip = ifaces.get("ipAddress")
        result.append({"id": n.get("id"), "label": n.get("label"), "ip": ip})
    return result


def fetch_opennms_alarms(limit: int = 50) -> List[Dict[str, Any]]:
    data = _onms_get("alarms", {"limit": limit, "orderBy": "lastEventTime", "order": "desc"})
    alarms = data.get("alarm", [])
    if isinstance(alarms, dict):
        alarms = [alarms]
    return alarms or []


def fetch_opennms_outages(current_only: bool = True, limit: int = 100) -> List[Dict[str, Any]]:
    """Current outages = WAN links / services currently DOWN. Basis for 'météo de ligne'."""
    data = _onms_get("outages", {"limit": limit})
    outages = data.get("outage", [])
    if isinstance(outages, dict):
        outages = [outages]
    outages = outages or []
    if current_only:
        # Un outage est "courant" tant que le service n'a pas été rétabli (pas de ifRegainedService)
        outages = [o for o in outages if not o.get("ifRegainedService")]
    return outages


# Nœuds/alarmes internes OpenNMS à ignorer (supervision de l'outil lui-même)
_OPENNMS_INTERNAL = {"localhost", "127.0.0.1"}


def _clean_text(s: str) -> str:
    """Retire les balises HTML et normalise les espaces."""
    if not s:
        return ""
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def _map_onms_severity(sev: Any) -> str:
    """OpenNMS severity (str ou int) → niveau NAICA."""
    s = str(sev).lower()
    if s in ("critical", "6") or "critical" in s:
        return "CRITIQUE"
    if s in ("major", "5") or "major" in s:
        return "HAUTE"
    if s in ("minor", "warning", "4", "3") or "minor" in s or "warning" in s:
        return "MOYENNE"
    return "MOYENNE"


def sync_existing_to_naica() -> Dict[str, int]:
    """
    Importe les alarmes OpenNMS pertinentes comme alertes NAICA (pour visibilité).
    - Filtre le bruit interne (localhost, 127.0.0.1, services OpenNMS-*).
    - Nettoie le HTML, formate un titre lisible.
    - N'importe PAS les nœuds OpenNMS comme équipements (évite de polluer l'inventaire).
    """
    db.init_db()
    count = {"opennms_alarms": 0, "skipped": 0, "cleaned_legacy": 0}

    # === Purge agressive des anciennes alertes mal formatées (legacy raw dict / HTML) ===
    try:
        with db.get_conn() as conn:
            # Supprime les anciens types "existing" non acquittés
            conn.execute("DELETE FROM alerts WHERE alert_type = 'existing' AND is_acked = 0")
            # Supprime aussi les alertes "opennms" ou "existing" qui contiennent encore du bruit legacy
            # (description qui commence par '{' ou contient du HTML brut)
            conn.execute("""
                DELETE FROM alerts 
                WHERE alert_type IN ('opennms', 'existing')
                  AND is_acked = 0
                  AND (
                      description LIKE '{%' 
                      OR description LIKE '<p>%' 
                      OR description LIKE 'OpenNMS: <p>%'
                      OR title LIKE '%<p>%'
                  )
            """)
            count["cleaned_legacy"] = conn.execute("SELECT changes()").fetchone()[0] or 0
    except Exception as e:
        print(f"[OpenNMS] purge legacy alerts échouée: {e}")

    for alarm in fetch_opennms_alarms(80):
        node_label = (alarm.get("nodeLabel") or "").strip()
        ip = (alarm.get("ipAddress") or "").strip()
        svc = (alarm.get("serviceType") or {}).get("name", "") or ""
        uei = alarm.get("uei", "")

        # Filtrer le bruit interne / auto-supervision OpenNMS
        if (node_label.lower() in _OPENNMS_INTERNAL or ip in _OPENNMS_INTERNAL
                or svc.lower().startswith("opennms") or "DB-Stats" in svc):
            count["skipped"] += 1
            continue
        if not node_label:
            count["skipped"] += 1
            continue

        severity = _map_onms_severity(alarm.get("severity"))

        # Titre lisible selon le type d'événement
        if "LostService" in uei or "nodeDown" in uei or "interfaceDown" in uei:
            title = f"OpenNMS — {svc or 'service'} perdu sur {node_label}"
        else:
            title = f"OpenNMS — {node_label} ({svc})" if svc else f"OpenNMS — {node_label}"

        desc = _clean_text(alarm.get("logMessage") or alarm.get("description") or uei)
        if ip:
            desc = f"{node_label} ({ip}) — {desc}"

        db.insert_alert(
            device_id=None,
            alert_type="opennms",
            severity=severity,
            title=title[:120],
            description=desc[:400],
        )
        count["opennms_alarms"] += 1

    return count


def cleanup_legacy_opennms_alerts() -> int:
    """One-shot cleanup of old badly formatted OpenNMS alerts (raw dicts, HTML in title, etc.).
    Can be called manually or from CLI."""
    db.init_db()
    try:
        with db.get_conn() as conn:
            conn.execute("""
                DELETE FROM alerts 
                WHERE alert_type IN ('opennms', 'existing')
                  AND (
                      description LIKE '{%' 
                      OR description LIKE '<p>%' 
                      OR title LIKE '%<p>%'
                      OR description LIKE '%uei.opennms.org%'
                  )
            """)
            deleted = conn.execute("SELECT changes()").fetchone()[0] or 0
        return deleted
    except Exception as e:
        print(f"[OpenNMS] cleanup_legacy failed: {e}")
        return 0
