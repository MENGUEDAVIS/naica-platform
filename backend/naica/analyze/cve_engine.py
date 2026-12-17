"""
NAICA CVE Engine — Cisco PSIRT openVuln API
OAuth2 client credentials flow. Results cached 24h in DB (cve_findings).
"""

import re
import time
import requests
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any

from config.loader import load_settings
from naica.database import db

PSIRT_TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
# API openVuln v2 : le type d'OS est sous /OSType/ (l'ancien /v2/ios renvoyait 404).
PSIRT_ADVISORY_URL = "https://apix.cisco.com/security/advisories/v2/OSType/ios"
# Cisco expose un catalogue d'avis DISTINCT par famille de système : « ios » pour l'IOS
# classique, « iosxe » pour IOS-XE. Interroger « ios » avec une version IOS-XE (17.9.8)
# ne renvoie aucun avis : les équipements récents (Catalyst 9200/9300…) paraissaient
# alors exempts de vulnérabilité, ce qui est une FAUSSE absence de CVE.
PSIRT_ADVISORY_URL_TMPL = "https://apix.cisco.com/security/advisories/v2/OSType/{ostype}"


def _os_type(ios_version: str) -> str:
    """OBSOLÈTE (non utilisée par le pipeline v4 : la famille d'OS vient de `show version`). Conservée pour compatibilité.
    Famille de système déduite du format de version.

    IOS classique  : version parenthésée   -> 15.2(7)E4, 12.2(55)SE7
    IOS-XE         : version pointée       -> 17.9.8, 16.12.5a
    """
    v = (ios_version or "").strip()
    if "(" in v:
        return "ios"
    if re.match(r"^\d+\.\d+(\.\d+)*[a-z]?$", v, re.IGNORECASE):
        return "iosxe"
    return "ios"

# In-memory short cache for the current run (in addition to DB)
_token_cache: Dict[str, Any] = {}
_advisory_cache: Dict[str, List[Dict]] = {}
# Code diagnostique (sûr : jamais de secret, d'URL ni de message brut) du dernier échec d'obtention du jeton.
_last_token_failure: Dict[str, str] = {"code": ""}


def classify_psirt_error(err: Any) -> str:
    """Traduit une erreur de fournisseur en code diagnostique stable et SÛR (aucun secret, chemin ni message brut).
    Codes : no_credentials | provider_disabled | rate_limited | network_blocked | timeout | auth_error | http_error |
    invalid_payload | unknown_error."""
    t = str(err or "")
    low = t.lower()
    for code in ("no_credentials", "provider_disabled", "rate_limited", "network_blocked", "timeout",
                 "auth_error", "http_error", "invalid_payload"):
        if code in low:
            return code
    if "timed out" in low or "timeout" in low:
        return "timeout"
    if "connectionerror" in low or "proxyerror" in low or "name resolution" in low or "max retries" in low or "unreachable" in low:
        return "network_blocked"
    if "httperror" in low:
        return "auth_error" if any(c in low for c in ("401", "403")) else "http_error"
    if "jsondecode" in low or "invalid" in low or "keyerror" in low:
        return "invalid_payload"
    return "unknown_error"


# état du scan -> (status, reason) ; un échec n'est JAMAIS un zéro
_NOT_RUN_REASONS = {"no_credentials", "provider_disabled"}
_UNAVAILABLE_REASONS = {"network_blocked", "timeout", "rate_limited"}


def _get_token(client_id: str, client_secret: str) -> Optional[str]:
    _last_token_failure["code"] = ""
    if not client_id or not client_secret:
        _last_token_failure["code"] = "no_credentials"
        return None

    cache_key = f"{client_id[:6]}..."
    if cache_key in _token_cache:
        exp = _token_cache[cache_key].get("expires_at", 0)
        if time.time() < exp:
            return _token_cache[cache_key]["access_token"]

    try:
        resp = requests.post(
            PSIRT_TOKEN_URL,
            data={"grant_type": "client_credentials"},
            auth=(client_id, client_secret),
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        token = data["access_token"]
        expires_in = int(data.get("expires_in", 3600))
        _token_cache[cache_key] = {
            "access_token": token,
            "expires_at": time.time() + expires_in - 60,
        }
        return token
    except Exception as e:
        _last_token_failure["code"] = classify_psirt_error(f"{type(e).__name__}: {e}")
        print(f"[CVE] Failed to obtain PSIRT token: {e}")
        return None


def _fetch_advisories(ios_version: str, token: str, min_cvss: float) -> List[Dict[str, Any]]:
    """Call Cisco PSIRT for a given IOS version string (e.g. 12.2(25)SEE1)."""
    ostype = _os_type(ios_version)
    cache_key = f"{ostype}:{ios_version}:{min_cvss}"
    if cache_key in _advisory_cache:
        return _advisory_cache[cache_key]

    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    params = {"version": ios_version}
    url = PSIRT_ADVISORY_URL_TMPL.format(ostype=ostype)

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=20)
        resp.raise_for_status()
        data = resp.json()
        advisories = data.get("advisories", []) or []
        filtered = []
        for adv in advisories:
            cvss = adv.get("cvssBaseScore") or adv.get("cvss_score") or 0.0
            try:
                cvss = float(cvss)
            except Exception:
                cvss = 0.0
            if cvss < min_cvss:
                continue
            # v2 : 'cves' est une liste ; 'advisoryTitle' est le titre lisible
            title = (adv.get("advisoryTitle") or adv.get("summary") or "")[:500]
            url = adv.get("publicationUrl") or adv.get("url", "")
            cve_list = adv.get("cves") or []
            if not cve_list:
                cve_list = [adv.get("advisoryId", "UNKNOWN")]
            for cve_id in cve_list:
                filtered.append({
                    "cve_id": cve_id,
                    "cvss_score": cvss,
                    "cvss_vector": adv.get("cvssVector", ""),
                    "description": title,
                    "advisory_url": url,
                    "ios_version": ios_version,
                })
        _advisory_cache[cache_key] = filtered
        return filtered
    except Exception as e:
        print(f"[CVE] PSIRT query failed for {ios_version} (OSType={ostype}): {e}")
        return []


def analyze_device_cves(device_id: int, ios_version: str) -> List[Dict[str, Any]]:
    """Compatibilité : retourne seulement les nouveaux findings (liste vide si le scan n'a pas pu s'exécuter).
    Pour distinguer « 0 résultat » de « scan indisponible », utiliser `analyze_device_cves_status`."""
    return analyze_device_cves_status(device_id, ios_version)["new"]


def _scan(status: str, count: Optional[int], reason: str, new: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    return {"status": status, "count": count, "reason": reason, "new": new or []}


def analyze_device_cves_status(device_id: int, ios_version: str) -> Dict[str, Any]:
    """Interroge Cisco PSIRT pour l'équipement et évalue l'APPLICABILITÉ de chaque avis (voir naica.assurance.vulnerability).

    Pipeline : identité (PID, famille d'OS issue de `show version`, version normalisée) → avis du catalogue pour CETTE version
    → croisement avec la configuration (fonction exigée activée ?) → confirmed | possible | not_applicable | unknown.
    - tous les avis sont conservés (tables psirt_advisories / advisory_applicability) y compris les non applicables ;
    - cve_findings (historique, lu par /cves) ne reçoit que confirmed/possible ; les lignes existantes sont mises à jour ;
    - alerte CRITIQUE uniquement pour une exposition CONFIRMÉE (CVSS ≥ 9), plus pour une simple version listée.
    Retourne un état EXPLICITE : {status: success|unavailable|error|not_run, count: int|None, reason: code sûr, new: [...]}.
    `count` vaut un entier UNIQUEMENT si le scan a réellement abouti (0 est alors un vrai « aucun nouveau finding ») ;
    un scan indisponible, en erreur ou non lancé donne `count=None` — jamais 0."""
    from naica.assurance import service
    if not ios_version:
        return _scan("not_run", None, "no_ios_version")
    settings = load_settings()
    min_cvss = float(settings.get("cisco_psirt.min_cvss_score", 7.0))
    dev = db.get_device(device_id)
    if not dev:
        return _scan("not_run", None, "device_not_found")
    res = service.assess_device(dev, allow_network=True)
    if res.get("identity") is None:
        print(f"[CVE] {dev.get('hostname')}: identité indisponible — avis non évalués")
        return _scan("not_run", None, "identity_unavailable")
    if res.get("error") and not res["advisories"]:
        code = classify_psirt_error(res["error"])
        print(f"[CVE] PSIRT indisponible pour {dev.get('hostname')} ({code}) — aucune donnée, dernière valeur conservée si elle existe")
        status = "not_run" if code in _NOT_RUN_REASONS else ("unavailable" if code in _UNAVAILABLE_REASONS else "error")
        return _scan(status, None, code)
    app = {a["advisory_id"]: a for a in res["applicability"]}
    existing_ids = {a["cve_id"] for a in db.list_active_cves(device_id, min_cvss=0, include_not_applicable=True)}
    inserted = []
    for aid, adv in res["advisories"].items():
        a = app[aid]
        cves = adv.get("cve_ids") or [aid]
        for cve_id in cves:
            if cve_id in existing_ids:
                db.set_cve_applicability(device_id, cve_id, a["state"], aid)
        if a["state"] not in ("confirmed", "possible") or (adv.get("cvss") or 0) < min_cvss:
            continue
        for cve_id in cves:
            if cve_id in existing_ids:
                continue
            existing_ids.add(cve_id)
            db.insert_cve_finding(device_id, cve_id, adv.get("cvss") or 0.0, "", adv.get("title", ""), adv.get("url") or "", ios_version,
                                  applicability=a["state"], advisory_id=aid)
            row = {"cve_id": cve_id, "cvss_score": adv.get("cvss"), "advisory_id": aid, "applicability": a["state"]}
            inserted.append(row)
            if a["state"] == "confirmed" and (adv.get("cvss") or 0) >= 9.0:
                db.insert_alert(device_id=device_id, alert_type="cve", severity="CRITIQUE",
                                title=f"CVE {cve_id} (CVSS {adv.get('cvss')}) — exposition confirmée sur {ios_version}",
                                description=(adv.get("title") or "")[:300], remediation=f"Voir {adv.get('url')}")
    return _scan("success", len(inserted), "stale_cache" if res.get("error") else "ok", inserted)


def _resolve_ios_version(device: Dict[str, Any]) -> str:
    """IOS version depuis la fiche équipement, sinon reparse du dernier `show version`.

    Les équipements ajoutés manuellement (ou mal renseignés) peuvent avoir
    `devices.ios_version` vide alors que la collecte a bien stocké un show version.
    Sans ce repli, le scan PSIRT les ignore silencieusement.
    """
    ios = (device.get("ios_version") or "").strip()
    if ios:
        return ios
    try:
        latest = db.get_latest_config(device["id"])
    except Exception:
        latest = None
    if not latest or not latest.get("show_version"):
        return ""
    try:
        from naica.parsers import parse_show_version
        parsed = parse_show_version(latest["show_version"])
        ios = (parsed.get("ios_version") or "").strip()
    except Exception:
        return ""
    if ios:
        # Persister pour les prochains scans (évite de reparser à chaque fois)
        try:
            db.upsert_device({
                "hostname": device["hostname"],
                "ip": device.get("ip") or "",
                "site": device.get("site") or "",
                "role": device.get("role"),
                "ios_version": ios,
                "model": device.get("model") or None,
                "is_reachable": device.get("is_reachable"),
            })
        except Exception:
            pass
    return ios


def run_cve_analysis(device_id: Optional[int] = None, log_callback=None, site: Optional[str] = None,
                     fleet: bool = False) -> int:
    """Compatibilité : nombre de nouveaux findings (0 si le scan n'a rien pu faire). Voir `run_cve_analysis_detailed`."""
    return run_cve_analysis_detailed(device_id, log_callback, site=site, fleet=fleet)["new_count"] or 0


def run_cve_analysis_detailed(device_id: Optional[int] = None, log_callback=None, site: Optional[str] = None,
                              fleet: bool = False) -> Dict[str, Any]:
    """Run CVE lookup for the REQUESTED scope only (jamais d'escalade silencieuse).

    Périmètre : `device_id` -> cet équipement seul ; `site` -> les équipements de CE site seulement ;
    `fleet=True` -> tout le parc, uniquement sur demande explicite. Sans aucun périmètre : rien n'est interrogé
    (status not_run, reason no_scope). Le périmètre exécuté est rapporté dans `scope`.

    Retourne {status, new_count, reason, scanned, unavailable, skipped_no_ios, devices:[...]}.
    status = success | partial | unavailable | error | not_run ; `new_count` est None quand AUCUN scan n'a abouti :
    un scan indisponible n'est pas un zéro.

    Si `device_id` est fourni, on cible cet équipement même s'il était marqué
    injoignable avant la collecte qui vient de réussir.
    """
    db.init_db()
    if device_id is not None:
        scope = "device"
        dev = db.get_device(device_id)
        devices = [dev] if dev else []
    elif site:
        scope = "site"
        devices = [d for d in db.list_devices(reachable_only=True) if d.get("site") == site]
    elif fleet:
        scope = "fleet"
        devices = db.list_devices(reachable_only=True)
    else:
        scope = "none"
        devices = []
        if log_callback:
            log_callback("Scan CVE : aucun périmètre demandé (équipement, site ou parc) — rien n'a été interrogé")

    total_new = 0
    scanned = 0
    skipped_no_ios = 0
    results: List[Dict[str, Any]] = []
    for d in devices:
        if not d:
            continue
        ios = _resolve_ios_version(d)
        if not ios:
            skipped_no_ios += 1
            if log_callback:
                log_callback(
                    f"  [CVE] SKIP {d.get('hostname')} — version IOS inconnue "
                    f"(collecte show version requise)"
                )
            continue
        r = analyze_device_cves_status(d["id"], ios)
        results.append({"hostname": d.get("hostname"), "status": r["status"], "count": r["count"], "reason": r["reason"]})
        if r["status"] == "success":
            scanned += 1
            total_new += r["count"]
            if log_callback:
                active = db.list_active_cves(device_id=d["id"], min_cvss=0)
                log_callback(
                    f"  [CVE] {d.get('hostname')} — IOS {ios} : "
                    f"{r['count']} nouvelle(s), {len(active)} active(s)"
                )
        elif log_callback:
            log_callback(
                f"  [CVE] {d.get('hostname')} — IOS {ios} : Indisponible ({r['reason']}) — "
                f"scan PSIRT non abouti, aucune valeur de nouveauté (différent de 0)"
            )
    failed = [x for x in results if x["status"] != "success"]
    if not results:
        status = "not_run"
        reason = ("no_scope" if scope == "none" else "no_ios_version" if skipped_no_ios
                  else "empty_site" if scope == "site" else "no_device")
    elif not failed:
        status, reason = "success", "ok"
    elif scanned:
        status, reason = "partial", failed[0]["reason"]
    else:
        status = failed[0]["status"] if failed[0]["status"] in ("unavailable", "error") else "not_run"
        reason = failed[0]["reason"]
    new_count: Optional[int] = total_new if scanned else None
    if log_callback:
        if new_count is None:
            log_callback(f"Scan CVE : Indisponible ({status}/{reason}) — {skipped_no_ios} sans version IOS")
        else:
            log_callback(
                f"Scan CVE : {scanned} équipement(s) scanné(s), {total_new} nouvelle(s), "
                f"{len(failed)} indisponible(s), {skipped_no_ios} sans version IOS"
            )
    return {"status": status, "scope": scope, "new_count": new_count, "reason": reason, "scanned": scanned,
            "unavailable": len(failed), "skipped_no_ios": skipped_no_ios, "devices": results}
