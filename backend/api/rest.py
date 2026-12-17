"""
NAICA — API REST JSON (/api/v1) consommée par le frontend Next.js (Square UI).

Sépare la présentation (front React) de la logique (FastAPI + SQLite). Chaque écran
du front a un endpoint dédié qui renvoie un payload prêt à l'affichage. Lecture seule
sur la base : aucune écriture ici.
"""

import os
import re
import threading
import time
from fastapi import APIRouter, Query, Request, Response, Depends, HTTPException
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List

from naica.database import db
from naica import auth as naica_auth
from naica.status import classify_reachability, reachability_payload

# ---------------- Authentification / RBAC ----------------


def _token_from_request(request: Request) -> Optional[str]:
    """Jeton de session depuis l'en-tête Authorization: Bearer <token> ou les cookies (naica_session / naica_token)."""
    header = request.headers.get("authorization") or ""
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.cookies.get("naica_session") or request.cookies.get("naica_token")


def get_current_user(request: Request) -> Optional[Dict[str, Any]]:
    return naica_auth.resolve_session(_token_from_request(request))


def require_viewer(request: Request) -> Dict[str, Any]:
    user = get_current_user(request)
    if not user:
        raise HTTPException(401, "Authentification requise")
    return user


def require_operator(request: Request) -> Dict[str, Any]:
    user = require_viewer(request)
    if not naica_auth.has_min_role(user.get("role"), "operator"):
        raise HTTPException(403, "Rôle operator requis")
    return user


def require_admin(request: Request) -> Dict[str, Any]:
    user = require_viewer(request)
    if not naica_auth.has_min_role(user.get("role"), "admin"):
        raise HTTPException(403, "Rôle admin requis")
    return user


def require_change_approver(request: Request, user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Droit d'approuver une demande de changement (CAB) : administrateur, ou compte dont le profil / les droits
    donnent « write » sur la vue approbation_changements (typiquement le Responsable IT, sans être admin)."""
    from naica import access
    if naica_auth.has_min_role(user.get("role"), "admin"):
        return user
    acc = access_for(user)
    if acc.get("restricted") and acc["views"].get("approbation_changements") == access.WRITE:
        return user
    raise HTTPException(403, "Droit d'approbation des changements requis")


def _audit_api_action(
    entity_type: str,
    entity_id: str,
    action: str,
    actor: str,
    previous_state: Optional[str] = None,
    new_state: str = "",
    reason: Optional[str] = None,
    note: Optional[str] = None,
) -> None:
    """Enregistre de façon non-bloquante une action sensible dans operational_audit_log (append-only)."""
    from datetime import datetime as _dt
    now_str = _dt.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with db.get_conn() as conn:
            conn.execute(
                """INSERT INTO operational_audit_log
                   (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (entity_type, entity_id, action, actor or "anonymous", previous_state, new_state, reason, note, now_str),
            )
    except Exception:
        pass


# Routeur d'authentification (NON protégé) : login / logout / me
auth_router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginBody(BaseModel):
    username: str
    password: str


_LOGIN_ATTEMPTS: Dict[str, List[float]] = {}
_LOGIN_LOCK = threading.Lock()
_LOGIN_WINDOW_SEC = 300.0
_LOGIN_MAX_ATTEMPTS = 20
_HOSTNAME_VALID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ALLOWED_PROTOCOLS = {"ssh", "telnet", "none"}


def _check_login_rate_limit(key: str) -> None:
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return
    now = time.time()
    with _LOGIN_LOCK:
        hits = [t for t in _LOGIN_ATTEMPTS.get(key, []) if (now - t) < _LOGIN_WINDOW_SEC]
        if len(hits) >= _LOGIN_MAX_ATTEMPTS:
            _LOGIN_ATTEMPTS[key] = hits
            raise HTTPException(429, "Trop de tentatives de connexion. Réessayez dans quelques minutes.")
        hits.append(now)
        _LOGIN_ATTEMPTS[key] = hits


@auth_router.post("/login")
def login(body: LoginBody, request: Request, response: Response) -> Dict[str, Any]:
    client_ip = (request.client.host if request.client else "unknown") or "unknown"
    _check_login_rate_limit(f"{client_ip}:{(body.username or '').strip().lower()}")
    if db.count_users() == 0:
        naica_auth.ensure_default_admin()
    user = naica_auth.authenticate(body.username, body.password)
    if not user:
        _audit_api_action("auth", body.username or "unknown", "login_failed", body.username or "anonymous", "UNAUTHENTICATED", "REJECTED", "Identifiants invalides")
        raise HTTPException(401, "Identifiants invalides")
    token = naica_auth.open_session(user["username"], user["role"])
    _audit_api_action("auth", user["username"], "login", user["username"], "UNAUTHENTICATED", "AUTHENTICATED", f"role={user['role']}")

    # Session durcie : pose simultanée du cookie HttpOnly sécurisé
    is_secure = os.environ.get("NAICA_COOKIE_SECURE", "false").lower() in ("1", "true", "yes")
    response.set_cookie(
        key="naica_session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=is_secure,
        max_age=86400,
        path="/",
    )
    persona = naica_auth.normalize_persona(user.get("persona"))
    return {"token": token, "username": user["username"], "role": user["role"], "persona": persona,
            "home": naica_auth.home_for_persona(persona), "access": access_for(user)}


@auth_router.post("/logout")
def logout(request: Request, response: Response) -> Dict[str, Any]:
    tok = _token_from_request(request)
    sess = naica_auth.resolve_session(tok) if tok else None
    if tok:
        db.delete_session(tok)
    if sess:
        _audit_api_action("auth", sess.get("username", "unknown"), "logout", sess.get("username", "unknown"), "AUTHENTICATED", "LOGGED_OUT", "session_revoked")
    response.delete_cookie(key="naica_session", path="/")
    return {"ok": True}


@auth_router.get("/me")
def me(user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    u = db.get_user(user.get("username") or "") or {}
    persona = naica_auth.normalize_persona(u.get("persona"))
    return {
        "username": user.get("username"),
        "role": user.get("role"),
        "persona": persona,
        "home": naica_auth.home_for_persona(persona),
        "access": access_for(user),
    }


def access_for(user: Dict[str, Any]) -> Dict[str, Any]:
    import sqlite3
    from naica import access
    name = user.get("username") or ""
    if not name:
        return access.effective_access(None, {}, user.get("role"))
    try:
        u = db.get_user(name) or {}
        grants = db.get_view_grants(name)
    except sqlite3.OperationalError as exc:      # schéma pas encore créé : aucun compte, donc rien à restreindre
        if "no such table" not in str(exc):
            raise
        return access.effective_access(None, {}, user.get("role"))
    return access.effective_access(naica_auth.normalize_persona(u.get("persona")), grants, user.get("role"))


def enforce_view_access(request: Request, user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Authentification + droit par vue. Compte sans profil ni droit propre : accès historique inchangé."""
    from naica import access
    ok, why = access.decide(request.method, request.url.path, access_for(user))
    if not ok:
        raise HTTPException(403, "Accès refusé : %s" % why)
    return user


# Routeur de données : authentification (viewer minimum) + droit par vue, globalement
router = APIRouter(prefix="/api/v1", tags=["naica"], dependencies=[Depends(enforce_view_access)])

SEVERITIES = ("CRITIQUE", "HAUTE", "MOYENNE")


def _severity_breakdown() -> Dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for sev, n in db.count_active_findings_by_severity().items():
        out[sev] = out.get(sev, 0) + n
    return out


def _top_devices_at_risk(limit: int = 8) -> List[Dict[str, Any]]:
    """Équipements au plus faible score de conformité (les plus à risque)."""
    rows = []
    scores = db.get_latest_scores_map()  # une requête, pas un SELECT par équipement
    for d in db.list_devices():
        rows.append({
            "id": d["id"],
            "hostname": d.get("hostname"),
            "site": d.get("site"),
            "ip": d.get("ip"),
            "role": d.get("role"),
            **reachability_payload(d),
            "score": scores.get(d["id"]),
        })
    # Non notés en dernier ; sinon score croissant (pire d'abord)
    rows.sort(key=lambda r: (r["score"] is None, r["score"] if r["score"] is not None else 999))
    return rows[:limit]


def _operations_block() -> Dict[str, Any]:
    """Comptes opérationnels canoniques de l'Overview : mêmes fonctions que /alertes et /incidents."""
    from naica.operational import queries, runner
    return {"alerts": queries.count_alerts(), "incidents": queries.count_incidents(),
            "tickets": queries.count_tickets(),
            "evaluation": runner.status(),
            "fleet_truth": _fleet_truth_block()}


def _fleet_truth_block() -> Dict[str, Any]:
    """Comptes RÉELS pour le centre d'action : confiance des sites, lacunes ouvertes, CVE critiques par applicabilité.

    Chaque valeur est None quand sa source n'existe pas ou est vide : l'interface affiche alors « non évalué »,
    jamais un zéro rassurant ni un chiffre de substitution. Les traitements bloqués ne se calculent que par site
    (fiche d'assurance) : `treatments_blocked` reste None au niveau flotte.
    """
    import sqlite3
    out: Dict[str, Any] = {
        "trust_by_state": None, "limited_or_unknown_sites": None, "knowledge_gaps_open": None,
        "cve_critical_by_applicability": None, "treatments_blocked": None,
    }
    try:
        with db.get_conn() as c:
            def q(sql: str):
                try:
                    return c.execute(sql).fetchall()
                except sqlite3.OperationalError:
                    return None

            rows = q("SELECT trust_state, COUNT(*) FROM site_assurance_projection GROUP BY trust_state")
            if rows:
                by = {(r[0] or "UNKNOWN"): int(r[1]) for r in rows}
                out["trust_by_state"] = by
                out["limited_or_unknown_sites"] = by.get("LIMITED", 0) + by.get("UNKNOWN", 0)
            g = q("SELECT COUNT(*) FROM knowledge_gaps WHERE resolved_at IS NULL")
            if g is not None:
                out["knowledge_gaps_open"] = int(g[0][0])
            v = q("SELECT COALESCE(applicability, 'unassessed'), COUNT(*) FROM cve_findings "
                  "WHERE is_resolved = 0 AND cvss_score >= 9 GROUP BY 1")
            if v is not None:
                out["cve_critical_by_applicability"] = {r[0]: int(r[1]) for r in v}
    except Exception:  # noqa: BLE001 - un bloc indisponible reste None (non évalué)
        pass
    return out


@router.get("/overview")
def overview() -> Dict[str, Any]:
    """Payload de la Vue d'ensemble (NOC) : KPI, scores par site, sévérités, tables."""
    stats = db.get_global_stats()
    scores_by_site = [
        {"site": site, "score": score}
        for site, score in sorted(db.get_latest_scores_by_site().items())
    ]
    recent_alerts = [
        {
            "id": a.get("id"),
            "title": a.get("title"),
            "severity": a.get("severity"),
            "hostname": a.get("hostname"),
            "site": a.get("site"),
            "type": a.get("alert_type"),
            "created_at": a.get("created_at"),
        }
        for a in db.list_all_alerts(status="active")[:8]
    ]
    return {
        "kpis": {
            "score": stats["avg_score"] if stats.get("avg_score_known", True) else None,
            "devices_total": stats["total_devices"],
            "devices_online": stats.get("online", stats["reachable"]),
            "devices_offline": stats.get("offline", stats["unreachable"]),
            "devices_reachable": stats["reachable"],
            "devices_unreachable": stats["unreachable"],
            "devices_online_reachable": stats.get("online_reachable", stats["reachable"]),
            "devices_online_unreachable": stats.get("online_unreachable", 0),
            # Tri-état (GAP-001) : jamais mesurés = ni joignables ni hors ligne
            "devices_unknown": stats.get("unknown", 0),
            "devices_stale": stats.get("stale", 0),
            "cve_critical": stats["cve_critical"],
            "critical_findings": stats["critical_findings"],
            "high_findings": stats["high_findings"],
            "active_alerts": stats["active_alerts"],
            "config_drifts_24h": stats["config_drifts_24h"],
        },
        "scores_by_site": scores_by_site,
        "severity_breakdown": _severity_breakdown(),
        "top_findings": db.get_top_findings(limit=8),
        "top_devices_at_risk": _top_devices_at_risk(limit=8),
        "recent_alerts": recent_alerts,
        "operations": _operations_block(),
        "last_collection": db.get_last_collection_time(),
    }


@router.get("/devices")
def devices(site: Optional[str] = Query(None)) -> Dict[str, Any]:
    """Inventaire du parc, filtrable par site."""
    from naica.parsers import parse_show_version

    rows = db.enrich_firewall_measurements(db.list_devices(site=site))
    scores = db.get_latest_scores_map()
    # Repli d'identité : si devices.model/ios_version n'a jamais été renseigné (import
    # initial), on le retrouve depuis le dernier show version — en UNE requête par lot
    # pour les seuls équipements concernés (avant : 1 SELECT config complète par ligne).
    need_identity = [d["id"] for d in rows if not (d.get("model") and d.get("ios_version"))]
    show_versions = db.get_latest_show_versions(need_identity) if need_identity else {}

    def _resolve_identity(d: Dict[str, Any]) -> tuple:
        model, ios = d.get("model") or "", d.get("ios_version") or ""
        if model and ios:
            return model, ios
        sv = show_versions.get(d["id"])
        parsed = parse_show_version(sv) if sv else {}
        return model or parsed.get("model", ""), ios or parsed.get("ios_version", "")

    items = []
    for d in rows:
        score = scores.get(d["id"])
        model, ios_version = _resolve_identity(d)
        items.append({
            "id": d["id"],
            "hostname": d.get("hostname"),
            "site": d.get("site"),
            "ip": d.get("ip"),
            "role": d.get("role"),
            "vendor": d.get("vendor"),
            "model": model,
            "os_version": ios_version,
            **reachability_payload(d),
            "ping_latency_ms": d.get("ping_latency_ms"),
            "in_service_since": d.get("in_service_since"),
            "protocol": d.get("protocol"),
            "username": d.get("username"),
            "requires_jump": bool(d.get("requires_jump")),
            "jump_host_hostname": d.get("jump_host_hostname"),
            "note": d.get("note"),
            "score": score,
        })
    sites = sorted({i["site"] for i in items if i["site"]})
    return {"items": items, "count": len(items), "sites": sites}


class AddDeviceBody(BaseModel):
    hostname: str
    ip: str
    site: str
    role: Optional[str] = "access"
    protocol: Optional[str] = "ssh"           # ssh (défaut) ou telnet
    username: Optional[str] = None
    password: Optional[str] = None            # -> coffre {hostname}_pass
    enable_password: Optional[str] = None     # -> coffre {hostname}_enable
    snmp_community: Optional[str] = None       # -> coffre {hostname}_snmp
    requires_jump: Optional[bool] = False
    jump_host_hostname: Optional[str] = None
    note: Optional[str] = None
    check: Optional[bool] = False             # tester la connectivité juste après
    # Édition : nom d'hôte d'origine si l'opérateur le renomme
    previous_hostname: Optional[str] = None


def _migrate_vault_hostname(old_host: str, new_host: str) -> None:
    """Déplace les secrets {old}_pass/_enable/_snmp vers le nouveau hostname."""
    old_h, new_h = old_host.lower(), new_host.lower()
    if old_h == new_h:
        return
    try:
        from config.vault import Vault
        v = Vault()
        secrets = v.load_encrypted_vault() or {}
        changed = False
        for suffix in ("_pass", "_enable", "_snmp"):
            ok, nk = f"{old_h}{suffix}", f"{new_h}{suffix}"
            if ok in secrets:
                # Ne pas écraser une clé déjà renseignée pour le nouveau nom
                if nk not in secrets or secrets.get(nk) in (None, ""):
                    secrets[nk] = secrets[ok]
                del secrets[ok]
                changed = True
        if changed:
            v.save_vault(secrets)
    except Exception as e:
        print(f"[vault] rename migrate warn: {e}")


def _maybe_rename_inventory(old_host: str, new_host: str) -> bool:
    """Si l'équipement est dans inventory.yaml, renomme aussi l'entrée (persistance)."""
    try:
        from config.loader import _inventory_file
        import yaml
        path = _inventory_file()
        if not path.exists():
            return False
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        found = False
        for site in data.get("sites", []) or []:
            for d in site.get("devices", []) or []:
                if d.get("hostname") == old_host:
                    d["hostname"] = new_host
                    found = True
            jh = site.get("jump_host")
            if jh and jh.get("hostname") == old_host:
                jh["hostname"] = new_host
                found = True
        if found:
            path.write_text(
                yaml.safe_dump(data, allow_unicode=True, sort_keys=False, default_flow_style=False),
                encoding="utf-8",
            )
        return found
    except Exception as e:
        print(f"[inventory] rename warn: {e}")
        return False


def _check_device(hostname: str) -> Dict[str, Any]:
    """Test de connectivité complet : ping ICMP (UP/DOWN) puis SSH/Telnet (joignabilité)."""
    from naica.collect.config_collector import ConfigCollector
    from naica.collect.ping_checker import ping_device
    from naica.parsers import parse_show_version

    dev = db.get_device_by_hostname(hostname) or {}
    ip = dev.get("ip") or ""

    # 1. Tester d'abord la connectivité IP par ping ICMP
    ping_res = ping_device(hostname)
    is_online = bool(ping_res.get("is_online"))
    lat = ping_res.get("latency_ms")

    if not is_online:
        db.set_device_check_result(hostname, False, is_online=False)
        return {
            "is_online": False,
            "reachable": False,
            "status": "offline",
            "latency_ms": lat,
            "error": f"Équipement hors ligne (aucun ping ne répond sur {ip})",
        }

    # 2. Ping répond -> tester l'accès d'administration SSH/Telnet
    current = (dev.get("protocol") or "ssh").lower()
    order = [current] + [p for p in ("ssh", "telnet") if p != current]
    coll = ConfigCollector()
    last_err = ""
    for proto in order:
        res = coll.run_show(hostname, "show version", protocol=proto)
        if res.get("ok") and (res.get("output") or "").strip():
            parsed = parse_show_version(res["output"])
            db.set_device_check_result(
                hostname, True, parsed.get("model"), parsed.get("ios_version"), is_online=True
            )
            if proto != current:
                db.set_device_protocol(hostname, proto)
            return {
                "is_online": True,
                "reachable": True,
                "status": "online_reachable",
                "latency_ms": lat,
                "protocol": proto,
                "model": parsed.get("model"),
                "ios_version": parsed.get("ios_version"),
                "serial": parsed.get("serial"),
            }
        last_err = res.get("error") or last_err

    # L'équipement est en ligne (répond au ping), mais SSH/Telnet a échoué
    db.set_device_check_result(hostname, False, is_online=True)
    return {
        "is_online": True,
        "reachable": False,
        "status": "online_unreachable",
        "latency_ms": lat,
        "error": f"En ligne ({lat} ms) mais console injoignable: {last_err or 'Échec SSH et Telnet'}",
    }


@router.post("/device/{hostname}/ping")
def ping_single_device(hostname: str, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Pinge un équipement et met à jour son état de connectivité IP."""
    from naica.collect.ping_checker import ping_device
    res = ping_device(hostname)
    if res.get("error"):
        raise HTTPException(404, res["error"])
    return {"ok": True, **res}


@router.post("/devices/ping")
def ping_all_devices_endpoint(site: Optional[str] = Query(None), _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Pinge tous les équipements (ou ceux d'un site) en parallèle."""
    from naica.collect.ping_checker import ping_all_devices
    return {"ok": True, **ping_all_devices(site=site)}


@router.post("/devices")
def add_device(body: AddDeviceBody, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Ajoute (ou met à jour) un équipement manuellement dans un site. Identifiants → coffre.
    Avec check=true, teste immédiatement la connectivité SSH.
    Pour renommer : envoyer previous_hostname=ancien + hostname=nouveau."""
    host = body.hostname.strip()
    ip_str = body.ip.strip()
    site_str = body.site.strip()
    if not host or not ip_str or not site_str:
        raise HTTPException(400, "hostname, ip et site sont obligatoires")
    if not _HOSTNAME_VALID_RE.match(host):
        raise HTTPException(400, "hostname invalide (caractères autorisés : A-Z, 0-9, ., _, -)")
    import ipaddress as _ipaddr
    try:
        _ipaddr.ip_address(ip_str)
    except ValueError:
        raise HTTPException(400, "Adresse IP invalide")
    proto = (body.protocol or "ssh").strip().lower()
    if proto not in _ALLOWED_PROTOCOLS:
        raise HTTPException(400, f"Protocole invalide (attendu : {', '.join(sorted(_ALLOWED_PROTOCOLS))})")

    prev = (body.previous_hostname or "").strip()
    renamed = False
    if prev and prev != host:
        try:
            db.rename_device(prev, host)
        except ValueError as e:
            raise HTTPException(400, str(e))
        _migrate_vault_hostname(prev, host)
        _maybe_rename_inventory(prev, host)
        renamed = True

    # Édition : préserver les champs détectés par la collecte (non nullifier au ré-upsert)
    existing = db.get_device_by_hostname(host) or {}
    # Si on n'a pas renommé mais qu'on édite sous le même nom, existing est déjà le bon.
    # Si previous_hostname fourni égal à host, c'est aussi le cas.
    if not existing and prev and not renamed:
        existing = db.get_device_by_hostname(prev) or {}

    dev_id = db.upsert_device({
        "hostname": host, "ip": body.ip.strip(), "site": body.site.strip(),
        "role": (body.role or "access").strip(),
        "protocol": (body.protocol or "ssh").strip().lower(),
        "username": (body.username or "").strip() or None,
        "snmp_enabled": 1 if body.snmp_community else existing.get("snmp_enabled", 0),
        "requires_jump": 1 if body.requires_jump else 0,
        "jump_host_hostname": (body.jump_host_hostname or "").strip() or None,
        "note": (body.note or "").strip() or None,
        "model": existing.get("model"),
        "ios_version": existing.get("ios_version"),
        "serial": existing.get("serial"),
        "is_reachable": existing.get("is_reachable"),  # NULL = jamais mesuré
    })

    # Secrets → coffre (convention par hôte : {hostname}_pass / _enable / _snmp)
    h = host.lower()
    updates = {}
    if body.password:
        updates[f"{h}_pass"] = body.password
    if body.enable_password:
        updates[f"{h}_enable"] = body.enable_password
    if body.snmp_community:
        updates[f"{h}_snmp"] = body.snmp_community
    if updates:
        try:
            from config.vault import Vault
            v = Vault()
            secrets = v.load_encrypted_vault() or {}
            secrets.update(updates)
            v.save_vault(secrets)
        except Exception as e:
            return {"ok": False, "id": dev_id, "error": f"coffre: {e}"}

    result = {"ok": True, "id": dev_id, "hostname": host, "renamed": renamed,
              "previous_hostname": prev if renamed else None}
    if body.check:
        result["check"] = _check_device(host)
    return result


@router.post("/device/{hostname}/check")
def check_device(hostname: str, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Teste la connectivité SSH/Telnet d'un équipement (connexion + show version)."""
    if not db.get_device_by_hostname(hostname):
        raise HTTPException(404, "Équipement introuvable")
    return {"ok": True, "hostname": hostname, **_check_device(hostname)}


@router.delete("/device/{hostname}")
def remove_device(hostname: str, _a: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Supprime un équipement ajouté manuellement (et purge ses secrets de coffre)."""
    if not db.delete_device(hostname):
        raise HTTPException(404, "Équipement introuvable")
    try:
        from config.vault import Vault
        v = Vault()
        secrets = v.load_encrypted_vault() or {}
        h = hostname.lower()
        changed = False
        for suffix in ("_pass", "_enable", "_snmp"):
            if secrets.pop(f"{h}{suffix}", None) is not None:
                changed = True
        if changed:
            v.save_vault(secrets)
    except Exception:
        pass
    return {"ok": True}


@router.get("/cves")
def cves(min_cvss: float = Query(7.0)) -> Dict[str, Any]:
    """Vulnérabilités actives (CVE) croisées avec la base Cisco PSIRT."""
    rows = db.list_active_cves(min_cvss=min_cvss)
    items = [
        {
            "id": c.get("id"),
            "cve_id": c.get("cve_id"),
            "cvss_score": c.get("cvss_score"),
            "severity": "CRITIQUE" if (c.get("cvss_score") or 0) >= 9 else "HAUTE" if (c.get("cvss_score") or 0) >= 7 else "MOYENNE",
            "hostname": c.get("hostname"),
            "site": c.get("site"),
            "ios_version": c.get("ios_version"),
            "description": c.get("description"),
            "advisory_url": c.get("advisory_url"),
        }
        for c in rows
    ]
    critical = sum(1 for i in items if i["cvss_score"] and i["cvss_score"] >= 9)
    high = sum(1 for i in items if i["cvss_score"] and 7 <= i["cvss_score"] < 9)
    # Top équipements par nombre de CVE
    by_dev: Dict[str, int] = {}
    for i in items:
        by_dev[i["hostname"]] = by_dev.get(i["hostname"], 0) + 1
    top_devices = sorted(
        ({"hostname": h, "count": n} for h, n in by_dev.items()),
        key=lambda x: x["count"], reverse=True,
    )[:10]
    return {
        "items": items[:500],
        "count": len(items),
        "summary": {"critical": critical, "high": high},
        "top_devices": top_devices,
    }


@router.get("/findings")
def findings(severity: Optional[str] = Query(None)) -> Dict[str, Any]:
    """Non-conformités CIS/ANSSI actives + scores par site."""
    rows = db.list_active_findings(severity=severity)
    items = [
        {
            "id": f.get("id"),
            "hostname": f.get("hostname"),
            "site": f.get("site"),
            "rule_id": f.get("rule_id"),
            "rule_name": f.get("rule_name"),
            "severity": f.get("severity"),
            "detail": f.get("detail") or f.get("description"),   # la colonne s'appelle « description » (champ toujours vide avant)
            "detected_at": f.get("detected_at"),
        }
        for f in rows
    ]
    return {
        "items": items[:1000],
        "count": len(items),
        "severity_breakdown": _severity_breakdown(),
        "scores_by_site": [
            {"site": s, "score": sc} for s, sc in sorted(db.get_latest_scores_by_site().items())
        ],
        "top_rules": db.get_top_findings(limit=12),
    }


@router.get("/incidents")
def incidents(status: str = Query("active"), site: str = Query("")) -> Dict[str, Any]:
    """Incidents opérationnels CANONIQUES de toute la flotte (même modèle que Site Assurance).

    status : active (OPEN) | resolved | all. Un incident « candidat » n'est jamais présenté comme cause
    racine confirmée (`root_cause` n'est renseigné que si `root_cause_state == 'confirmed'`).
    `reachability` rappelle la couverture de la mesure : « aucun incident » ne vaut que pour les
    équipements mesurés."""
    from datetime import datetime as _dt
    from naica.operational import queries, runner
    from naica.status import summarize_fleet
    statuses = {"active": ("OPEN",), "resolved": ("RESOLVED",), "all": None}.get(status, ("OPEN",))
    items = queries.list_incidents(statuses, site=site or None)
    counts = queries.count_incidents()
    fleet = summarize_fleet(db.list_devices())
    return {
        "generated_at": _dt.now().strftime("%Y-%m-%d %H:%M"),
        "incidents": items, "items": items, "count": len(items),
        "summary": {
            "active_incidents": counts["active"], "resolved_incidents": counts["resolved"],
            "sites_impacted": len({i["site"] for i in queries.list_incidents(("OPEN",))}),
            "devices_down": fleet["offline"], "devices_console_down": fleet["online_unreachable"],
        },
        "reachability": {
            "total": fleet["total"], "up": fleet["up"], "down": fleet["down"], "unknown": fleet["unknown"],
            "stale": fleet["stale"], "all_measured": fleet["unknown"] == 0 and fleet["total"] > 0,
        },
        "evaluation": runner.status(),
    }


@router.get("/situations")
def situations_list(site: str = Query("")) -> Dict[str, Any]:
    """Situations ouvertes (incidents + pannes suivies + alertes actives, regroupés par site). Lecture seule."""
    from naica.situations import build_situations
    return build_situations(site or None)


@router.get("/work-queue")
def work_queue() -> Dict[str, Any]:
    """File « À traiter » de l'exploitation : situations, alertes non acquittées, équipements jamais collectés, changements, actions terrain."""
    from naica.situations import build_work_queue
    return build_work_queue()


@router.get("/pilotage-it")
def pilotage_it() -> Dict[str, Any]:
    """Tableau de bord Responsable IT : indicateurs avec la liste d'équipements concernés."""
    from naica.situations import build_pilotage_it
    return build_pilotage_it()


@router.get("/incidents/{incident_id}")
def incident_detail(incident_id: str) -> Dict[str, Any]:
    """Détail exhaustif d'un incident avec périmètre topologique et chronologie de preuves."""
    from naica.operational.service import get_incident_by_id
    inc = get_incident_by_id(incident_id)
    if not inc:
        raise HTTPException(404, f"Incident non trouvé : {incident_id}")
    return inc


class IncidentResolveBody(BaseModel):
    reason: str = "manual_resolution"
    note: Optional[str] = None


@router.post("/incidents/{incident_id}/resolve")
def resolve_incident_endpoint(
    incident_id: str,
    body: Optional[IncidentResolveBody] = None,
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Résout manuellement un incident opérationnel (action auditable réservée aux opérateurs)."""
    from naica.operational.service import resolve_incident
    try:
        actor = _op.get("username", "operator")
        reason = body.reason if body else "manual_resolution"
        note = body.note if body else None
        res = resolve_incident(incident_id, actor=actor, resolution_reason=reason, note=note)
        return {"ok": True, "incident": res}
    except KeyError:
        raise HTTPException(404, f"Incident non trouvé : {incident_id}")
    except Exception as e:
        raise HTTPException(400, f"Erreur lors de la résolution de l'incident : {e}")


class ExplainIncidentBody(BaseModel):
    use_llm: bool = False


@router.post("/incidents/{incident_id}/explain")
def explain_incident_endpoint(incident_id: str, body: Optional[ExplainIncidentBody] = None) -> Dict[str, Any]:
    """Synthèse et explication contextuelle d'un incident opérationnel pour la relève d'exploitation."""
    from naica.operational.service import get_incident_by_id
    from naica.operational.explain import explain_incident
    inc = get_incident_by_id(incident_id)
    if not inc:
        raise HTTPException(404, f"Incident non trouvé : {incident_id}")
    use_llm = body.use_llm if body else False
    return explain_incident(inc, use_llm=use_llm)


class CreateTicketBody(BaseModel):
    """Corps de création de ticket. Le mode de livraison (réel ou simulé) est un réglage de déploiement, jamais un champ de requête."""
    note: Optional[str] = None
    additional: bool = False  # créer un ticket SUPPLÉMENTAIRE malgré un ticket existant (action explicite)


def _ticket_http_error(e: Exception):
    from naica.operational.tickets import TicketConfigError
    if isinstance(e, TicketConfigError):
        status = 409 if e.code == "ticketing_disabled" else 422
        return HTTPException(status, {"code": e.code, "message": e.message})
    if isinstance(e, ValueError):
        return HTTPException(404, str(e))
    return HTTPException(500, "Erreur interne lors de la création du ticket")


def _ticket_payload(res: Dict[str, Any]) -> Dict[str, Any]:
    """Réponse HONNÊTE : `ok` reflète la livraison réelle (jamais « transmis » si FAILED)."""
    t = res["ticket"]
    ds = t["delivery_state"]
    if not res["created_new"]:
        msg = res.get("message") or "Ticket existant."
    elif ds == "SENT":
        msg = ("Livraison simulée (mode mock du déploiement)." if t["delivery_mode"] == "mock" else
               "Courriel remis au serveur SMTP du collecteur Helpdesk. Aucun numéro GLPI n'est renvoyé à NAICA.")
    elif ds == "FAILED":
        msg = f"Ticket enregistré localement mais LIVRAISON ÉCHOUÉE : {t.get('failure_reason') or 'motif inconnu'}. Relance possible."
    else:
        msg = "Ticket enregistré ; livraison en file d'envoi."
    return {"ok": ds in ("SENT", "PENDING", "SENDING"), "created_new": res["created_new"],
            "existing_ticket_id": res.get("existing_ticket_id"), "ticket": t, "delivery_state": ds,
            "failure_reason": t.get("failure_reason"), "message": msg}


def _tickets_listing(entity_type: str, entity_id: str) -> Dict[str, Any]:
    from naica.operational import tickets as tk
    return {"tickets": tk.list_tickets_for_entity(entity_id), **tk.preview_recipient(entity_type, entity_id),
            "capabilities": tk.capabilities()}


@router.post("/incidents/{incident_id}/tickets")
def create_incident_ticket(
    incident_id: str,
    body: Optional[CreateTicketBody] = None,
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Crée (ou retrouve) le ticket Helpdesk de cet incident canonique. Dédoublonné ; aucun envoi avant persistance."""
    from naica.operational.tickets import create_ticket
    try:
        res = create_ticket("incident", incident_id, actor=_op.get("username", "operator"),
                            note=body.note if body else None, additional=bool(body and body.additional))
    except Exception as e:
        raise _ticket_http_error(e)
    return _ticket_payload(res)


@router.get("/incidents/{incident_id}/tickets")
def list_incident_tickets(incident_id: str, _op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Tickets Helpdesk de l'incident + destinataire configuré (affiché depuis le backend)."""
    return _tickets_listing("incident", incident_id)


@router.get("/sites")
def sites() -> Dict[str, Any]:
    """Cartes de site : rôle, présence FW/core/accès, incidents importants, conformité, WAN.

    Champs historiques conservés (devices/online/reachable/offline/…/score/status).
    Le ping et la console passent par classify_reachability (NULL = défaut du schéma)."""
    from naica.site_intel import build_sites_overview
    return build_sites_overview()


@router.get("/sites/{site}/topology")
def site_topology(site: str) -> Dict[str, Any]:
    """Topologie OBSERVÉE d'un site (CDP/LLDP, MAC/ARP) + VLAN / SVI / sous-réseaux / WAN.
    Chaque lien et chaque rattachement porte son évidence (state/source/observed_at/confidence)."""
    from naica.site_intel import build_site_topology
    data = build_site_topology(site)
    if data is None:
        raise HTTPException(404, f"Site inconnu : {site}")
    return data


@router.get("/inventory/drift")
def inventory_drift_list(status: Optional[str] = Query(None), site: Optional[str] = Query(None)) -> Dict[str, Any]:
    """Écarts d'inventaire détectés (lecture seule). Une table absente (schéma non migré) = 503, jamais créée ici."""
    import sqlalchemy as _sa
    from naica.persistence.repositories.inventory_drift import InventoryDriftRepository
    try:
        rows = InventoryDriftRepository().list(status.upper() if status else None, site)
    except _sa.exc.OperationalError:
        raise HTTPException(503, "DATABASE_SCHEMA_NOT_READY")
    return {"count": len(rows), "state": "OK" if rows else "NO_DATA", "findings": rows}


@router.post("/inventory/drift/scan")
def inventory_drift_scan(_op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Lance la détection maintenant (faits stockés, aucune connexion aux équipements)."""
    from naica.inventory_drift import scan
    return scan()


@router.post("/inventory/drift/{finding_id}/apply")
def inventory_drift_apply(finding_id: int, op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    from naica.inventory_drift import apply_proposal
    try:
        return apply_proposal(finding_id, op.get("username", "?"))
    except LookupError:
        raise HTTPException(404, "not_found")
    except ValueError as exc:
        raise HTTPException(409, str(exc))


@router.post("/inventory/drift/{finding_id}/dismiss")
def inventory_drift_dismiss(finding_id: int, op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    from naica.inventory_drift import dismiss
    if not dismiss(finding_id, op.get("username", "?")):
        raise HTTPException(404, "not_found")
    return {"id": finding_id, "status": "DISMISSED"}


@router.get("/outages/active")
def outages_active(site: Optional[str] = Query(None)) -> Dict[str, Any]:
    """Pannes localisées actuellement suivies (confirmées ou en cours de confirmation). Lecture seule."""
    import sqlalchemy as _sa
    from naica.persistence.repositories.outage_tracker import OutageTrackerRepository
    try:
        rows = OutageTrackerRepository().list_all(site)
    except _sa.exc.OperationalError:
        raise HTTPException(503, "DATABASE_SCHEMA_NOT_READY")
    for r in rows:
        r["confirmed"] = r["alert_id"] is not None
    return {"count": len(rows), "state": "OK" if rows else "NO_DATA", "outages": rows}


@router.get("/sites/{site}/outage-analysis")
def site_outage_analysis(site: str, fresh_seconds: int = Query(600, ge=60, le=86400)) -> Dict[str, Any]:
    """Localisation de panne du site : cause(s) probable(s), équipements isolés, incertitudes.
    Lecture seule : raisonne sur le dernier ping stocké et les liens observés, ne pingue rien."""
    from naica.analyze.outage_rca import analyze
    from naica.site_intel import build_site_topology
    topo = build_site_topology(site)
    if topo is None:
        raise HTTPException(404, f"Site inconnu : {site}")
    return analyze(topo, fresh_seconds=fresh_seconds)


@router.get("/sites/{site}/state-history")
def site_state_history(site: str, hours: int = Query(24, ge=1, le=720),
                       window_minutes: int = Query(60, ge=5, le=1440),
                       min_transitions: int = Query(4, ge=2, le=100)) -> Dict[str, Any]:
    """Chronologie des changements UP/DOWN du site et équipements instables (intermittence). Lecture seule."""
    import sqlalchemy as _sa
    from naica.analyze.outage_rca import detect_flapping
    from naica.persistence.repositories.state_history import StateHistoryRepository
    try:
        events = StateHistoryRepository().timeline(site, hours)
    except _sa.exc.OperationalError:
        raise HTTPException(503, "DATABASE_SCHEMA_NOT_READY")
    return {"site": site, "hours": hours, "state": "OK" if events else "NO_DATA", "count": len(events),
            "flapping": detect_flapping(events, window_minutes=window_minutes, min_transitions=min_transitions),
            "events": events}


@router.get("/sites/{site}/single-points-of-failure")
def site_single_points_of_failure(site: str, limit: int = Query(20, ge=1, le=200)) -> Dict[str, Any]:
    """Anticipation : équipements dont la perte isolerait d'autres équipements (selon les liens observés)."""
    from naica.analyze.outage_rca import single_points_of_failure
    from naica.site_intel import build_site_topology
    topo = build_site_topology(site)
    if topo is None:
        raise HTTPException(404, f"Site inconnu : {site}")
    return single_points_of_failure(topo, limit=limit)


@router.get("/sites/{site}/vlans/{vlan}")
def site_vlan_detail(site: str, vlan: str) -> Dict[str, Any]:
    """Drill-down d'un VLAN du site : ports d'accès, trunks, SVI, interfaces pare-feu, FHRP, endpoints observés."""
    from naica.site_intel import build_vlan_detail
    data = build_vlan_detail(site, vlan)
    if data is None:
        raise HTTPException(404, f"VLAN {vlan} inconnu sur le site {site}")
    return data


@router.get("/links/observability")
def link_observability_report(site: Optional[str] = Query(None)) -> Dict[str, Any]:
    """Observabilité des liaisons : métriques de saturation, erreurs physiques (CRC/FCS) et goulots d'étranglement."""
    from naica.analyze.link_observability import get_site_link_observability_report
    return get_site_link_observability_report(site=site)


@router.post("/links/observability/evaluate")
def link_observability_evaluate(site: Optional[str] = Query(None), device_id: Optional[int] = Query(None),
                                _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Déclenche l'analyse d'observabilité des liens et de saturation sur le parc, un site ou un équipement."""
    from naica.analyze.link_observability import run_link_observability_analysis
    return run_link_observability_analysis(device_id=device_id, site=site)



@router.get("/sites/{site}/assurance")
def site_assurance(site: str, fresh: bool = False, include_details: bool = False) -> Dict[str, Any]:
    """Workspace d'Assurance de Site unifié (v1) : Vérité Réseau, Confiance, Conformité,
    Vulnérabilités, Cycle de vie, Plan de renouvellement, Préparation aux traitements et Preuves."""
    from naica.assurance.workspace import build_site_assurance
    data = build_site_assurance(site, fresh=fresh, include_details=include_details)
    if not data or (data.get("trust_state") == "UNKNOWN" and not data.get("network_truth", {}).get("nodes")):
        raise HTTPException(404, f"Site inconnu ou sans données d'assurance : {site}")
    return data


@router.get("/sites/{site}/assurance/treatments/{hostname}/{policy_id}")
def site_assurance_treatment_detail(site: str, hostname: str, policy_id: str) -> Dict[str, Any]:
    """Détail complet à la demande (commandes générées, preuves complètes des prérequis, garde-fous)
    pour un plan de traitement d'un équipement donné."""
    from naica.assurance.workspace import build_site_treatment_detail
    detail = build_site_treatment_detail(site, hostname, policy_id)
    if not detail:
        raise HTTPException(404, f"Plan de traitement introuvable : {site} / {hostname} / {policy_id}")
    return detail



@router.get("/sites/{site}/operations")
def site_operations(site: str, fresh: bool = False) -> Dict[str, Any]:
    """Opérations du site unifié (v1) : Open Alerts, Active Incidents, Recently Resolved, Suppressed."""
    from naica.operational.service import read_site_operations
    # GET = LECTURE du dernier cycle persisté, toujours. `fresh` est conservé pour compatibilité d'URL mais n'évalue
    # plus : l'évaluation (alertes, incidents, outbox) passe par POST /operations/evaluate.
    data = read_site_operations(site)
    if not data or (data.get("trust_state") == "UNKNOWN" and not data.get("open_alerts")):
        devs = [d for d in db.list_devices() if d.get("site") == site]
        if not devs:
            raise HTTPException(404, f"Site inconnu ou sans données opérationnelles : {site}")
    return data


@router.get("/ipam")
def ipam() -> Dict[str, Any]:
    """IPAM/DCIM : plan d'adressage (IP ↔ MAC ↔ switch/port ↔ VLAN)."""
    from naica.analyze.ipam import build_ipam
    try:
        return build_ipam()
    except Exception as e:
        return {"hosts": [], "subnets": {}, "vlans": {}, "count": 0, "error": str(e)}


@router.get("/ipam/dhcp")
def ipam_dhcp(
    site: Optional[str] = Query(None, description="Filtrer par site"),
    lease_type: Optional[str] = Query(None, description="Filtrer par type (DYNAMIC, STATIC_SUBNET, etc.)"),
    status: Optional[str] = Query(None, description="Filtrer par statut (ACTIVE, CONFLICT)"),
    q: Optional[str] = Query(None, description="Recherche IP, MAC, hostname, switch"),
) -> Dict[str, Any]:
    """Vue consolidée DHCP : baux, scopes, conflits d'IP, serveurs rogue et audit DHCP Snooping."""
    from naica.analyze.dhcp_ip_tracker import get_dhcp_full_status
    try:
        data = get_dhcp_full_status(persist=False)
        leases = data.get("leases", [])

        # Filtrage
        if site:
            leases = [l for l in leases if (l.get("site") or "").lower() == site.lower()]
        if lease_type:
            leases = [l for l in leases if (l.get("lease_type") or "").upper() == lease_type.upper()]
        if status:
            leases = [l for l in leases if (l.get("status") or "").upper() == status.upper()]
        if q:
            query = q.lower().strip()
            leases = [
                l for l in leases
                if any(query in str(v).lower() for v in [
                    l.get("ip"), l.get("mac"), l.get("hostname"), l.get("device"),
                    l.get("port"), l.get("vendor"), l.get("vlan"), l.get("site")
                ] if v)
            ]

        data["leases"] = leases
        data["filtered_count"] = len(leases)
        return data
    except Exception as e:
        return {"scopes": [], "leases": [], "security_audit": {}, "conflicts": {}, "error": str(e)}


@router.get("/ipam/dhcp/scopes")
def ipam_dhcp_scopes() -> Dict[str, Any]:
    """Liste exhaustive des étendues (scopes) DHCP configurées sur le parc supervisé."""
    from naica.analyze.dhcp_ip_tracker import extract_dhcp_scopes
    try:
        scopes = extract_dhcp_scopes()
        return {"scopes": scopes, "count": len(scopes)}
    except Exception as e:
        return {"scopes": [], "count": 0, "error": str(e)}


@router.get("/ipam/dhcp/conflicts")
def ipam_dhcp_conflicts() -> Dict[str, Any]:
    """Détection et suivi des conflits d'adresses IP, flapping MAC et usurpations."""
    from naica.analyze.dhcp_ip_tracker import detect_ip_conflicts
    try:
        return detect_ip_conflicts()
    except Exception as e:
        return {"duplicate_ips": [], "high_churn_leases": [], "error": str(e)}


@router.get("/ipam/dhcp/security")
def ipam_dhcp_security() -> Dict[str, Any]:
    """Audit de la posture DHCP Snooping des switchs et détection de serveurs Rogue DHCP."""
    from naica.analyze.dhcp_ip_tracker import audit_dhcp_snooping_and_rogues
    try:
        return audit_dhcp_snooping_and_rogues(persist=False)
    except Exception as e:
        return {"switch_audits": [], "active_rogue_alerts": [], "error": str(e)}


@router.post("/ipam/dhcp/rescan")
def ipam_dhcp_rescan(request: Request) -> Dict[str, Any]:
    """Déclenche un recalcul immédiat de l'historique des baux et des conflits."""
    from naica.analyze.dhcp_ip_tracker import track_dhcp_leases
    try:
        res = track_dhcp_leases()
        return {"status": "success", "message": "Rescan DHCP complété", "data": res}
    except Exception as e:
        raise HTTPException(500, f"Erreur lors du rescan DHCP : {e}")


@router.get("/wan/sdwan-intel")
def wan_sdwan_intel(site: Optional[str] = Query(None, description="Filtrer par site")) -> Dict[str, Any]:
    """Intelligence WAN & SD-WAN : Underlay/Overlay, audit crypto IPsec Phase 1/2 et décisions SLA Steering."""
    from naica.analyze.wan_sdwan_intel import build_wan_sdwan_intel
    try:
        return build_wan_sdwan_intel(site_filter=site)
    except Exception as e:
        return {"summary": {}, "sites": [], "underlays": [], "tunnels": [], "steering": [], "error": str(e)}


@router.get("/topology/l3-intel")
def topology_l3_intel(site: Optional[str] = Query(None, description="Filtrer par site")) -> Dict[str, Any]:
    """Intelligence Topologie L3 : adjacences BGP/OSPF, domaines VRF/VDOM, matrice Inter-VLAN et résolution Next-Hop."""
    from naica.analyze.l3_topology_intel import build_l3_topology_intel
    try:
        return build_l3_topology_intel(site_filter=site)
    except Exception as e:
        return {
            "summary": {},
            "routing_peers": [],
            "vrf_vdom_domains": [],
            "intervlan_matrices": [],
            "nexthop_resolutions": [],
            "hsrp_vrrp_gateways": [],
            "error": str(e),
        }


@router.get("/servers")
def servers() -> Dict[str, Any]:
    """Cartographie des serveurs : rattachement réseau (ARP/MAC), profil déclaré, disponibilité et lacunes de connaissance."""
    from naica import servers_map
    from naica.analyze.ipam import build_ipam
    devs = db.list_devices()
    ids = [d["id"] for d in devs if (d.get("role") or "") == "server"]
    hosts = build_ipam()["hosts"]
    with db.get_conn() as conn:
        journal = servers_map.journal_evidence(conn, ids)
        profiles = servers_map.load_profiles(conn)
        metrics = {r["device_id"]: {"cpu": r["cpu_pct"], "mem": r["mem_pct"], "at": r["collected_at"]} for r in conn.execute(
            """SELECT m.device_id, m.cpu_pct, m.mem_pct, m.collected_at FROM snmp_metrics m
               JOIN (SELECT device_id, MAX(id) mid FROM snmp_metrics WHERE interface_name='system' GROUP BY device_id) x ON m.id = x.mid""")}
    out = _servers_payload(devs, hosts, journal, profiles)
    for i in out["servers"]:
        m = metrics.get(i["id"], {})
        i.update(cpu=m.get("cpu"), mem=m.get("mem"), last_metric_at=m.get("at"), vendor=None, model=None)
    out["monitored"] = sum(1 for i in out["servers"] if i["cpu"] is not None)
    return out


def _servers_payload(devs, hosts, journal, profiles) -> Dict[str, Any]:
    from naica import servers_map
    from naica.inventory_drift import _server_absent_days
    items = servers_map.build_server_map(devs, hosts, journal, profiles, absent_days=_server_absent_days())
    for i, d in zip(items, [x for x in sorted((y for y in devs if y.get("role") == "server"), key=lambda x: (x.get("site") or "", x["hostname"]))]):
        i.update(reachability_payload(d))
    unreg = servers_map.unregistered_servers(devs, hosts)
    return {"servers": items, "count": len(items),
            "traced_on_network": sum(1 for i in items if i["network"]),
            "suspected_gone": sum(1 for i in items if i["suspected_gone"]),
            "unregistered": [{"ip": h["ip"], "mac": h.get("mac"), "name": h.get("name"), "switch": h.get("device"), "port": h.get("port"),
                              "type_basis": h.get("type_basis")} for h in unreg],
            "note": "Rattachement = tables ARP/MAC des commutateurs collectés ; un serveur sans trace est vérifié par ping seul."}


class ServerProfileBody(BaseModel):
    os: Optional[str] = Field(default=None, max_length=120)
    os_version: Optional[str] = Field(default=None, max_length=120)
    kind: Optional[str] = Field(default=None, max_length=20)
    function: Optional[str] = Field(default=None, max_length=300)
    owner: Optional[str] = Field(default=None, max_length=200)
    notes: Optional[str] = Field(default=None, max_length=2000)
    status: Optional[str] = Field(default=None, max_length=20)
    reason: Optional[str] = Field(default=None, max_length=500)


@router.put("/servers/{hostname}/profile")
def server_profile(hostname: str, body: ServerProfileBody, op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Un administrateur complète la fiche d'un serveur ou le déclare retiré (motif obligatoire). L'auteur est tracé."""
    from naica import servers_map, validation_log
    d = db.get_device_by_hostname(hostname)
    if not d or d.get("role") != "server":
        raise HTTPException(404, "Serveur inconnu")
    fields = {k: v for k, v in body.model_dump(exclude={"status", "reason"}).items() if v is not None}
    try:
        with db.get_conn() as conn:
            servers_map.save_profile(conn, d["id"], fields, op["username"], body.status, body.reason)
            if body.status:
                validation_log.record(conn, "other", "server:%s" % hostname, "VALIDATED", op["username"], op.get("role"),
                                      "statut serveur -> %s : %s" % (body.status, body.reason or ""))
    except ValueError as exc:
        raise HTTPException(422, "invalide: %s" % exc)
    return {"ok": True, "hostname": hostname, "by": op["username"]}


@router.get("/lifecycle")
def lifecycle() -> Dict[str, Any]:
    """Plan de renouvellement (obsolescence + vulnérabilité + conformité)."""
    from naica.analyze.lifecycle import build_renewal_plan
    return build_renewal_plan()


@router.get("/wan/weather")
def wan_weather() -> Dict[str, Any]:
    """Météo des liens WAN (dernière mesure connue par site).

    Toujours 200 + JSON : lecture SQLite uniquement (pas d'appel Forti live).
    Un 500 ici venait surtout d'un timeout proxy pendant l'enrichissement Forti.
    """
    try:
        from naica.analyze.wan_monitor import latest_weather
        return latest_weather()
    except Exception as e:
        return {
            "generated_at": None,
            "sites": [],
            "summary": {
                "links_ok": 0, "links_degraded": 0, "links_down": 0,
                "sites_isolated": 0, "failover": 0,
            },
            "probing": False,
            "metric_source": "none",
            "error": str(e),
            "fortigate": {"available": False, "sites": {}, "errors": [str(e)]},
        }


@router.post("/wan/probe")
def wan_probe(_op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Lance une sonde active (ping) en arrière-plan (retour immédiat)."""
    from naica.analyze.wan_monitor import probe_async
    try:
        return probe_async()
    except Exception as e:
        return {"ok": False, "running": False, "error": str(e)}


@router.get("/wan/links")
def wan_links_list() -> Dict[str, Any]:
    """Liens WAN configurés (site · opérateur · IP sondée)."""
    from naica.analyze.wan_monitor import list_links
    items = list_links()
    return {"items": items, "count": len(items),
            "sites": sorted({i["site"] for i in items}),
            "operators": sorted({i["operator"] for i in items})}


class WanLinkBody(BaseModel):
    id: Optional[int] = None
    site: str
    operator: str
    target: str
    source_ip: Optional[str] = None  # IP locale de la carte pour forcer l'underlay (anti SD-WAN)
    enabled: Optional[bool] = True


@router.post("/wan/links")
def wan_link_save(body: WanLinkBody, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Ajoute ou met à jour un lien WAN (pris en compte à la prochaine sonde)."""
    import re as _re
    site, operator, target = body.site.strip(), body.operator.strip(), body.target.strip()
    if not site or not operator or not target:
        raise HTTPException(400, "site, operator et target (IP) sont obligatoires")
    if not _re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target):
        raise HTTPException(400, f"Adresse IP invalide : {target}")
    src = (body.source_ip or "").strip() or None
    if src and not _re.match(r"^\d{1,3}(\.\d{1,3}){3}$", src):
        raise HTTPException(400, f"IP source invalide : {src}")
    from naica.analyze.wan_monitor import save_link
    lid = save_link(site, operator, target, bool(body.enabled), body.id, source_ip=src)
    return {"ok": True, "id": lid}


@router.delete("/wan/links/{link_id}")
def wan_link_delete(link_id: int, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Supprime un lien WAN de la supervision."""
    from naica.analyze.wan_monitor import delete_link
    if not delete_link(link_id):
        raise HTTPException(404, "Lien introuvable")
    return {"ok": True}


@router.get("/wan/history/all")
def wan_history_all(limit: int = Query(40, ge=5, le=200)) -> Dict[str, Any]:
    """Séries de latence de tous les sites (mini-courbes affichées sur les cartes)."""
    from naica.analyze.wan_monitor import history_series_all
    return history_series_all(limit)


@router.get("/wan/history")
def wan_history(site: str = Query(...)) -> Dict[str, Any]:
    """Séries temporelles par opérateur (latence/perte) pour la vue détaillée d'un site."""
    from naica.analyze.wan_monitor import history_series
    return history_series(site)


@router.get("/flux")
def flux(hours: int = Query(1, ge=1, le=168)) -> Dict[str, Any]:
    """Analyse de bande passante (NetFlow) : sites/apps/talkers/conversations, croisés IPAM."""
    from naica.analyze.flows import build_flux
    return build_flux(hours)


class ReportGenerateBody(BaseModel):
    period: str = "weekly"          # daily | weekly | monthly
    fmt: str = "html"               # html | pdf
    create_ticket: bool = False     # ouvre un ticket GLPI (mail → helpdesk)
    send_email: bool = False        # envoie aussi aux destinataires NAICA
    audience: Optional[str] = None  # OPERATOR | IT_MANAGER | MANAGEMENT | AUDITOR (absent = rapport d'activité historique)
    sites: Optional[List[str]] = None
    include_ai: Optional[bool] = None


@router.post("/reports/generate")
def reports_generate(
    fmt: str = Query("html"),
    period: str = Query("weekly"),
    create_ticket: bool = Query(False),
    send_email: bool = Query(False),
    audience: Optional[str] = Query(None),
    body: Optional[ReportGenerateBody] = None,
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Génère un rapport d'activité (journalier / hebdo / mensuel) HTML ou PDF.

    Options : envoi e-mail destinataires NAICA, ouverture ticket GLPI via
    l'adresse helpdesk (collector mail→ticket).
    """
    try:
        # Body JSON prime sur les query params (UI moderne)
        if body is not None:
            period = body.period or period
            fmt = body.fmt or fmt
            create_ticket = body.create_ticket
            send_email = body.send_email
            audience = body.audience or audience

        # Appel direct (hors FastAPI) : le défaut est alors un objet Query, pas une chaîne
        if isinstance(audience, str) and audience.strip():
            return _generate_audience_report(
                audience, period, fmt, getattr(body, "sites", None), getattr(body, "include_ai", None))

        from naica.reports.weekly_activity import (
            save_activity_report, build_activity_report, resolve_period, period_settings,
        )
        period_key, _d, title, label, _s = resolve_period(period)
        want_llm = bool(period_settings(period_key).get("include_llm_summary", True))
        data = build_activity_report(period=period_key, include_llm_summary=want_llm)
        path = save_activity_report(period=period_key, fmt=fmt, data=data)

        result: Dict[str, Any] = {
            "ok": True,
            "file": path.name,
            "format": path.suffix.lstrip("."),
            "period_key": period_key,
            "period_label": label,
            "title": title,
            "kpis": data["kpis"],
            "period": data["meta"]["period"],
            "email": None,
            "glpi_ticket": None,
        }

        if send_email:
            from naica.notify.mail_notifier import send_period_report
            sent = send_period_report(
                period_key, attach_pdf=(fmt == "pdf"), data=data, report_path=path,
            )
            result["email"] = {"ok": bool(sent.get("ok")), "file": sent.get("file")}

        if create_ticket:
            from naica.notify.mail_notifier import open_glpi_ticket_for_report
            result["glpi_ticket"] = open_glpi_ticket_for_report(
                period=period_key, report_path=path, data=data,
            )

        return result
    except Exception as e:
        return {"ok": False, "error": str(e)}


def _generate_audience_report(audience: str, period: str, fmt: str, sites: Optional[List[str]],
                              include_ai: Optional[bool]) -> Dict[str, Any]:
    """Rapport par public : modèle structuré partagé, rendu HTML/PDF (le courriel reste sur le rapport d'activité)."""
    from naica.reports.audiences import build_audience_report, normalize_audience, save_audience_report
    from naica.reports.weekly_activity import period_settings, resolve_period
    aud = normalize_audience(audience)
    period_key, _d, title, label, _s = resolve_period(period)
    ai = bool(period_settings(period_key).get("include_llm_summary", True)) if include_ai is None else include_ai
    data = build_audience_report(aud, period=period_key, sites=sites, include_ai=ai)
    path = save_audience_report(aud, period=period_key, fmt=fmt, data=data)
    return {
        "ok": True, "file": path.name, "format": path.suffix.lstrip("."), "audience": aud,
        "period_key": period_key, "period_label": label, "title": title,
        "provenance": data["provenance"], "summary_lines": data["summary_lines"],
        "ai_generated": data["ai_summary"]["ai_generated"], "trends_status": (data["trends"] or {}).get("status"),
    }


@router.get("/search")
def global_search_endpoint(q: str = Query("", max_length=80), user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Recherche globale (palette de commandes) : sites, équipements (nom, IP, S/N), alertes, incidents, CVE, tickets, traitements."""
    from naica import access
    from naica.search import global_search
    return global_search(q, allowed=access.readable_views(access_for(user)))


@router.get("/reports/preview")
def reports_preview(audience: str = Query("IT_MANAGER"), period: str = Query("weekly"),
                    include_ai: bool = Query(False), include_cached_ai: bool = Query(False)) -> Dict[str, Any]:
    """Read preview. include_ai is a compatibility alias for cached summaries only."""
    from naica.reports.preview import read_preview
    return read_preview(audience, period, include_cached_ai=include_ai or include_cached_ai)


@router.post("/reports/preview/ai-summary")
def reports_preview_ai_summary(audience: str = Query("IT_MANAGER"), period: str = Query("weekly"),
                               user: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    from naica.reports.preview import acquire_summary
    _audit_api_action("report", audience, "ai_summary_requested", user.get("username"), note=period)
    try:
        result = acquire_summary(audience, period)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    _audit_api_action("report", audience, "ai_summary_completed", user.get("username"),
                      new_state=result["ai_summary_status"], note=period)
    return result


@router.get("/reports/download/{filename}")
def reports_download(filename: str):
    """Télécharge un rapport généré (journalier / hebdo / mensuel, HTML ou PDF)."""
    if ".." in filename or "/" in filename or "\\" in filename:
        raise HTTPException(400, "Nom de fichier invalide")
    from naica.reports.weekly_activity import find_report
    from fastapi.responses import FileResponse
    path = find_report(filename)
    if path is None:
        raise HTTPException(404, "Rapport introuvable")
    media = "application/pdf" if path.suffix == ".pdf" else "text/html"
    return FileResponse(path, media_type=media, filename=filename)


@router.get("/reports")
def reports(
    period: Optional[str] = Query(None, description="daily | weekly | monthly (filtre la liste)"),
    limit: int = Query(12, ge=1, le=100),
) -> Dict[str, Any]:
    """Synthèse pour la page Rapports : stats, scores/site, analyses IA, historique, météo WAN.

    `period` restreint `saved_reports` à une périodicité ; `schedules` décrit la
    planification automatique (journalière / hebdomadaire / mensuelle).
    """
    import json as _j
    from datetime import datetime as _dt

    llm_analyses = []
    try:
        for f in db.list_findings_with_llm():
            try:
                parsed = _j.loads(f["llm_context"])
            except Exception:
                continue
            llm_analyses.append({
                "hostname": f.get("hostname"),
                "site": f.get("site"),
                "rule_id": f.get("rule_id"),
                "rule_name": f.get("rule_name"),
                "analysis": parsed,
            })
    except Exception:
        pass

    weather: Dict[str, Any] = {"available": False}
    try:
        from naica.analyze.line_weather import get_cached_weather
        weather = get_cached_weather(refresh=False)
    except Exception as e:
        weather = {"available": False, "error": str(e)}

    saved_reports = []
    schedules: List[Dict[str, Any]] = []
    try:
        from naica.reports.weekly_activity import list_saved_reports, report_schedules
        saved_reports = list_saved_reports(limit=limit, period=period)
    except Exception as e:
        print(f"[REPORTS] liste des rapports indisponible: {e}")
    try:
        from naica.reports.weekly_activity import report_schedules
        schedules = report_schedules()
    except Exception as e:
        print(f"[REPORTS] planification indisponible: {e}")

    audience_schedules: List[Dict[str, Any]] = []
    try:
        from naica.reports.scheduled import audience_schedule_status
        audience_schedules = audience_schedule_status()
    except Exception as e:
        print(f"[REPORTS] planification par public indisponible: {e}")

    return {
        "audience_schedules": audience_schedules,
        "stats": db.get_global_stats(),
        "scores_by_site": [
            {"site": s, "score": sc} for s, sc in sorted(db.get_latest_scores_by_site().items())
        ],
        "top_findings": db.get_top_findings(limit=10),
        "collection_history": db.get_collection_history(limit=10),
        "llm_analyses": llm_analyses,
        "line_weather": weather,
        "saved_reports": saved_reports,
        "schedules": schedules,
        "audiences": [
            {"key": "OPERATOR", "label": "Opérateur"}, {"key": "IT_MANAGER", "label": "Responsable IT"},
            {"key": "MANAGEMENT", "label": "Direction"}, {"key": "AUDITOR", "label": "Auditeur"},
        ],
        "periods": [
            {"key": "daily", "label": "Journalier", "days": 1},
            {"key": "weekly", "label": "Hebdomadaire", "days": 7},
            {"key": "monthly", "label": "Mensuel", "days": 30},
        ],
        "week_number": _dt.now().isocalendar()[1],
        "generated_at": _dt.now().strftime("%Y-%m-%d %H:%M"),
    }


# ---------------- Détail équipement ----------------

import json as _json
from fastapi import HTTPException

from naica.parsers import (
    parse_trunks, parse_vlans, parse_stp_mode, parse_int_status,
    parse_cdp, normalize_ifname, parse_services, parse_ip_route, parse_routing_config, parse_lldp,
    parse_show_version, format_device_identity,
)


def _score_color(score: Optional[int]) -> str:
    if score is None:
        return "muted"
    if score >= 80:
        return "success"
    if score >= 50:
        return "warning"
    return "danger"


@router.get("/device/{hostname}")
def device_detail(hostname: str) -> Dict[str, Any]:
    """Détail complet d'un équipement : identité, réseau (façade switch), config, constats."""
    device = db.get_device_by_hostname(hostname)
    if not device:
        raise HTTPException(404, "Équipement non trouvé")

    latest_score = db.get_latest_score(device["id"])
    score = latest_score["score"] if latest_score else None

    last_config = db.get_last_config(device["id"])
    model = device.get("model") or ""
    ios_version = device.get("ios_version") or ""
    if last_config and last_config.get("show_version"):
        parsed = parse_show_version(last_config["show_version"])
        if parsed["model"]:
            model = parsed["model"]
        if parsed["ios_version"]:
            ios_version = parsed["ios_version"]

    findings = db.list_active_findings(device_id=device["id"])
    from naica.analyze.references import reference_for
    for _f in findings:
        _ref = reference_for(_f.get("rule_id"))
        _f["reference_label"] = _ref["label"]
        _f["reference_url"] = _ref["url"]
    cves = db.list_active_cves(device_id=device["id"], min_cvss=0)
    score_history = db.get_device_score_history(device["id"], days=30)
    last_diff = db.get_last_diff(device["id"])

    trunks = parse_trunks(last_config.get("show_trunk", "") if last_config else "")
    vlans = parse_vlans(last_config.get("show_vlan", "") if last_config else "")
    stp_mode = parse_stp_mode(last_config.get("show_stp", "") if last_config else "")

    extra = {}
    if last_config and last_config.get("extra_shows"):
        try:
            extra = _json.loads(last_config["extra_shows"])
        except Exception:
            extra = {}
    int_status = parse_int_status(extra.get("show_int_status", ""))
    cdp_neighbors = parse_cdp(extra.get("show_cdp_neighbors", ""))
    lldp_neighbors = parse_lldp(extra.get("show_lldp_neighbors", ""))

    # Routage L3 (B2) : table de routage + protocoles + blackhole
    _rc = last_config.get("running_config", "") if last_config else ""
    route_table = parse_ip_route(extra.get("show_ip_route", ""))
    routing_cfg = parse_routing_config(_rc)
    _is_l3 = bool(routing_cfg["ospf"] or routing_cfg["bgp"] or routing_cfg["eigrp"]
                  or routing_cfg["static_routes"]) or (device.get("role") in ("core", "distribution", "firewall"))
    routing = {
        **routing_cfg,
        "table": route_table,
        "is_l3": _is_l3,
        "no_default_route": bool(_is_l3 and not route_table["has_default"] and not routing_cfg["has_default_static"]),
    }

    # Façade switch : statut des ports + destinations résolues (CDP/MAC/desc/VLAN)
    from naica.topology import resolve_port_destinations
    try:
        destinations = resolve_port_destinations(device["id"])
    except Exception:
        destinations = {}
    try:
        from naica.edit.guardrails import get_protected_ports
        protected_ports = get_protected_ports(device["id"])
    except Exception:
        protected_ports = {}
    trunk_ports = {normalize_ifname(t["port"]) for t in trunks}
    ports_data = []
    for p in int_status:
        short = normalize_ifname(p["port"])
        dst = destinations.get(short, {})
        ports_data.append({
            **p,
            "port_short": short,
            "trunk": short in trunk_ports,
            "protected": protected_ports.get(short, ""),
            "destination": dst.get("destination", ""),
            "dest_kind": dst.get("kind", ""),
            "dest_detail": dst.get("detail", ""),
            "dest_desc": dst.get("description", ""),
            "mac_count": dst.get("mac_count", 0),
        })

    services = parse_services(_rc) or []
    routing.setdefault("blackholes", [])
    routing.setdefault("static_routes", [])
    routing.setdefault("table", {
        "gateway_of_last_resort": None,
        "routes": [],
        "counts": {},
        "has_default": False,
        "total": 0,
    })

    return {
        "device": {
            "id": device["id"],
            "hostname": device.get("hostname"),
            "ip": device.get("ip"),
            "site": device.get("site"),
            "role": device.get("role"),
            "vendor": device.get("vendor"),
            "model": model,
            "os_version": ios_version,
            "identity_label": format_device_identity(model, ios_version),
            **reachability_payload(device),
            "ping_latency_ms": device.get("ping_latency_ms"),
            "in_service_since": device.get("in_service_since"),
            "score": score,
            "score_color": _score_color(score),
        },
        "findings": findings or [],
        "cves": cves or [],
        "score_history": score_history or [],
        "config": {
            "collected_at": last_config.get("collected_at") if last_config else None,
            "running_config": __import__("naica.security.redaction", fromlist=["redact_sensitive_text"]).redact_sensitive_text(last_config.get("running_config") or "") if last_config else "",
            "show_version": last_config.get("show_version") if last_config else "",
        } if last_config else None,
        "diff": last_diff,
        "ports": ports_data or [],
        "vlans": vlans or [],
        "trunks": trunks or [],
        "stp_mode": stp_mode or "",
        "cdp_neighbors": cdp_neighbors or [],
        "lldp_neighbors": lldp_neighbors or [],
        "services": services,
        "routing": routing,
        "edit_jobs": db.list_edit_jobs(hostname=hostname, limit=10) or [],
    }


@router.get("/device/{hostname}/metrics")
def device_metrics(hostname: str, hours: int = Query(24)) -> Dict[str, Any]:
    device = db.get_device_by_hostname(hostname)
    if not device:
        raise HTTPException(404, "Équipement non trouvé")
    rows = db.get_recent_snmp_metrics(device["id"], hours=min(hours, 168))
    interfaces: Dict[str, list] = {}
    system: list = []
    for r in rows:
        name = r.get("interface_name") or "?"
        if name.lower() == "system":
            system.append({"t": r["collected_at"], "cpu": r.get("cpu_pct"), "mem": r.get("mem_pct")})
        else:
            interfaces.setdefault(name, []).append({
                "t": r["collected_at"], "in_bps": r.get("in_bps") or 0,
                "out_bps": r.get("out_bps") or 0, "status": r.get("oper_status"),
            })
    active = {k: v for k, v in interfaces.items()
              if any(p["in_bps"] > 0 or p["out_bps"] > 0 for p in v)}
    return {"interfaces": active or interfaces, "system": system, "hours": hours}


@router.get("/topology/multisite/summary")
def multisite_summary(fresh: bool = False) -> Dict[str, Any]:
    """Résumé multi-sites pour la gouvernance de cartographie (trust state, freshness, coverage)."""
    from naica.multisite import build_multisite_summary
    return build_multisite_summary(fresh=fresh)


@router.get("/topology/multisite")
def multisite_topology(fresh: bool = False) -> Dict[str, Any]:
    """Cartographie globale de la flotte multi-sites (hiérarchie conservatrice)."""
    from naica.multisite import build_multisite_topology
    return build_multisite_topology(fresh=fresh)


@router.get("/topology")
def topology() -> Dict[str, Any]:
    """Graphe de topologie réseau (nœuds + liens) pour la cartographie."""
    from naica.topology import build_topology
    try:
        return build_topology()
    except Exception as e:
        return {"nodes": [], "edges": [], "error": str(e)}


# ---------------- Console (lecture) & Édition (RBAC) ----------------

from naica.collect.config_collector import ConfigCollector


class ShowBody(BaseModel):
    command: str
    direct: bool = False


@router.post("/device/{hostname}/show")
def device_show(hostname: str, body: ShowBody, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Console lecture seule : commandes de consultation (show/ping/traceroute…)."""
    cmd = (body.command or "").strip()
    if not ConfigCollector.is_readonly_command(cmd):
        return {"ok": False, "error": "Seules les commandes de consultation (show, ping, traceroute…) sont autorisées."}
    coll = ConfigCollector(force_direct=body.direct)
    return coll.run_show(hostname, cmd)


class ExecBody(BaseModel):
    commands: str
    dry_run: bool = True
    save_config: bool = False
    requested_by: str = "ui"


@router.post("/device/{hostname}/exec")
def device_exec(hostname: str, body: ExecBody, op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Édition : soumet des commandes de configuration. dry_run=True (défaut) = garde-fous
    seulement, rien n'est envoyé à l'équipement. Rôle operator/admin requis.

    Pour un apply réel (dry_run=false), la réponse initiale est status=queued :
    poller GET /api/v1/jobs/{job_id} jusqu'à success|failed|refused.
    """
    if not db.get_device_by_hostname(hostname):
        raise HTTPException(404, "Équipement non trouvé")
    from naica.edit.executor import submit_job
    from naica.edit.safety import LOCK_CODE, LOCK_MESSAGE
    result = submit_job(
        hostname,
        body.commands.splitlines(),
        requested_by=op.get("username") or "ui",
        dry_run=body.dry_run,
        save_config=body.save_config,
    )
    # GAP-003 : le verrou est appliqué par submit_job (refus audité) ; l'API le restitue en
    # erreur de sécurité explicite, indépendamment du rôle, du bouton et de confirm().
    if result.get("code") == LOCK_CODE:
        raise HTTPException(403, {"code": LOCK_CODE, "message": LOCK_MESSAGE, "job_id": result.get("job_id")})
    if result.get("code") == "APPROVED_CHANGE_REQUIRED":
        raise HTTPException(403, {"code": result["code"], "message": result.get("message"), "job_id": result.get("job_id")})
    return result


@router.get("/ai/status")
def ai_status(_user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Fournisseur IA : local ou distant, modèle, et si les données (expurgées) quittent le réseau."""
    from naica.llm_client import provider_info
    return provider_info()


@router.get("/edit/capabilities")
def edit_capabilities(_user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """État du verrou d'exécution live (lecture seule ; ne peut pas être modifié par l'API)."""
    from naica.edit.safety import capability
    return capability()


@router.get("/jobs/{job_id}")
def job_status(job_id: int, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Statut d'un job d'édition (polling UI après Appliquer)."""
    job = db.get_edit_job(job_id)
    if not job:
        raise HTTPException(404, "Job non trouvé")
    # Ne pas renvoyer les commandes brutes en log UI si elles contiennent un secret :
    # on les laisse (audit opérateur) mais on normalise les champs pour le front.
    status = job.get("status") or ""
    ok = status in ("success", "dry_run_ok", "queued", "running")
    return {
        "job_id": job.get("id"),
        "hostname": job.get("hostname"),
        "status": status,
        "ok": ok and status != "failed" and status != "refused",
        "dry_run": bool(job.get("dry_run")),
        "save_config": bool(job.get("save_config")),
        "commands": job.get("commands"),
        "output": job.get("output") or "",
        "error": job.get("error") or "",
        "errors": [job["error"]] if job.get("error") else [],
        "backup_config_id": job.get("backup_config_id"),
        "requested_by": job.get("requested_by"),
        "created_at": job.get("created_at"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "message": {
            "queued": "En file d'attente…",
            "running": "Application en cours sur l'équipement…",
            "success": "Commandes appliquées.",
            "failed": "Échec d'application.",
            "refused": "Refusé par les garde-fous.",
            "dry_run_ok": "Dry-run OK.",
        }.get(status, status),
    }


class AssistantBody(BaseModel):
    question: str
    session_id: Optional[int] = None
    force_deterministic: bool = False


@router.get("/assistant/sessions")
def assistant_sessions(user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Historique des conversations de l'utilisateur connecté."""
    items = db.list_chat_sessions(username=user.get("username"), limit=30)
    return {"items": items, "count": len(items)}


@router.get("/assistant/sessions/{session_id}")
def assistant_session_detail(session_id: int, user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Messages d'une session (propriétaire uniquement)."""
    import json as _json

    sess = db.get_chat_session(session_id)
    if not sess:
        raise HTTPException(404, "Session introuvable")
    if sess.get("username") and sess["username"] != user.get("username"):
        raise HTTPException(403, "Session d'un autre utilisateur")
    messages = []
    for m in db.get_chat_messages(session_id):
        sources = []
        if m.get("sources_json"):
            try:
                sources = _json.loads(m["sources_json"])
            except Exception:
                sources = []
        ai_meta = None
        if m.get("role") == "assistant" and m.get("ai_meta_json"):
            try:
                ai_meta = _json.loads(m["ai_meta_json"])
            except Exception:
                ai_meta = None
        messages.append({
            "id": m.get("id"),
            "role": m.get("role"),
            "content": m.get("content"),
            "created_at": m.get("created_at"),
            "sources": sources if m.get("role") == "assistant" else [],
            # None = origine non enregistrée (message antérieur à RC2 Phase 0) : jamais présumée sûre.
            "ai": ai_meta,
        })
    return {"session": sess, "messages": messages}


@router.delete("/assistant/sessions/{session_id}")
def assistant_session_delete(session_id: int, user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    ok = db.delete_chat_session(session_id, username=user.get("username"))
    if not ok:
        raise HTTPException(404, "Session introuvable")
    return {"ok": True}


@router.post("/assistant")
def assistant(body: AssistantBody, user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Assistant NAICA ancré sur la base (RAG déterministe + LLM optionnel).

    Démarre la génération en arrière-plan et retourne un job_id : le LLM peut mettre
    40-60s (contexte enrichi par un équipement taggé @), au-delà du timeout ~30s du
    proxy front. Le résultat se récupère via GET /assistant/job/{job_id}.
    """
    from naica.rag.chat_service import start_chat

    if body.session_id is not None:
        sess = db.get_chat_session(body.session_id)
        if not sess:
            raise HTTPException(404, "Session introuvable")
        if sess.get("username") and sess["username"] != user.get("username"):
            raise HTTPException(403, "Session d'un autre utilisateur")

    from naica import access as _access
    job_id = start_chat(
        body.question,
        session_id=body.session_id,
        username=user.get("username"),
        allowed=_access.readable_views(access_for(user)),
        force_deterministic=body.force_deterministic,
    )
    return {"job_id": job_id, "status": "running"}


@router.get("/assistant/job/{job_id}")
def assistant_job(job_id: str, _user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """État d'une question lancée en arrière-plan (running / done / error + résultat)."""
    from naica.rag.chat_service import get_chat_job
    job = get_chat_job(job_id)
    if not job:
        raise HTTPException(404, "Tâche introuvable")
    if job["status"] == "running":
        return {"status": "running"}
    return {"status": job["status"], **(job.get("result") or {})}


class AuditBody(BaseModel):
    session_id: Optional[int] = None


def require_full_audit_scope(user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    from naica import access
    if not access.can_run_full_audit(access_for(user)):
        raise HTTPException(403, "L'audit global lit tout le parc, la conformité et les vulnérabilités : droits insuffisants")
    return user


def _check_audit_session(session_id, user):
    if session_id is not None:
        sess = db.get_chat_session(session_id)
        if sess and sess.get("username") and sess["username"] != user.get("username"):
            raise HTTPException(403, "Session d'un autre utilisateur")


@router.post("/assistant/audit")
def assistant_audit(body: AuditBody, user: Dict[str, Any] = Depends(require_full_audit_scope)) -> Dict[str, Any]:
    """Démarre l'audit global en arrière-plan (retour immédiat). Résultat via /assistant/audit/job."""
    from naica.rag.audit import start_audit
    _check_audit_session(body.session_id, user)
    job_id = start_audit("global", session_id=body.session_id, username=user.get("username"))
    return {"job_id": job_id, "status": "running"}


@router.get("/assistant/audit/job/{job_id}")
def assistant_audit_job(job_id: str, _user: Dict[str, Any] = Depends(require_full_audit_scope)) -> Dict[str, Any]:
    """État d'un audit lancé en arrière-plan (running / done / error + résultat)."""
    from naica.rag.audit import get_audit_job
    job = get_audit_job(job_id)
    if not job:
        raise HTTPException(404, "Tâche d'audit introuvable")
    if job["status"] == "running":
        return {"status": "running"}
    return {"status": job["status"], **(job.get("result") or {})}


@router.get("/baselines")
def baselines(_user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Configurations standardisées par type + écart de chaque équipement à son standard."""
    from naica.analyze.baselines import build_type_baselines
    return build_type_baselines()


@router.post("/assistant/audit/by-type")
def assistant_audit_by_type(body: AuditBody, user: Dict[str, Any] = Depends(require_full_audit_scope)) -> Dict[str, Any]:
    """Démarre la config standardisée par type en arrière-plan. Résultat via /assistant/audit/job."""
    from naica.rag.audit import start_audit
    _check_audit_session(body.session_id, user)
    job_id = start_audit("type", session_id=body.session_id, username=user.get("username"))
    return {"job_id": job_id, "status": "running"}


class MarkdownPdfBody(BaseModel):
    content: str
    title: Optional[str] = "Audit NAICA"


@router.post("/assistant/pdf")
def assistant_pdf(body: MarkdownPdfBody, _user: Dict[str, Any] = Depends(require_viewer)):
    """Convertit une réponse Markdown (ex. audit) en PDF téléchargeable."""
    import markdown as _md
    from datetime import datetime as _dt
    from fastapi.responses import Response
    from naica.reports.renderer import render_weekly_pdf

    body_html = _md.markdown(body.content or "", extensions=["tables", "fenced_code", "sane_lists"])
    html = f"""<html><head><meta charset="utf-8"><style>
      body {{ font-family: Helvetica, Arial, sans-serif; font-size: 10pt; color:#1a1a2e; }}
      h1 {{ font-size:17pt; color:#2b6fd0; border-bottom:2px solid #2b6fd0; padding-bottom:3px; }}
      h2 {{ font-size:13pt; color:#2b6fd0; margin-top:14px; }}
      h3 {{ font-size:11pt; margin-top:10px; }}
      table {{ border-collapse: collapse; width:100%; margin:6px 0; }}
      th, td {{ border:1px solid #bbb; padding:3px 6px; font-size:8.5pt; text-align:left; }}
      th {{ background:#eef3fb; }}
      pre {{ background:#f4f6f8; color:#111; border:1px solid #ddd; padding:7px; font-family:Courier; font-size:8pt; }}
      code {{ font-family:Courier; }}
      ul {{ margin:4px 0 4px 14px; }}
    </style></head><body>
      <p style="color:#888; font-size:8pt;">NAICA — Network AI &amp; Operations Agent</p>
      {body_html}
    </body></html>"""
    pdf = render_weekly_pdf(html)
    if not pdf:
        raise HTTPException(500, "Génération PDF indisponible (xhtml2pdf manquant)")
    fname = f"NAICA_audit_{_dt.now():%Y%m%d_%H%M}.pdf"
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


# ==================== Alertes Opérationnelles & Cycle de Vie ====================

class AlertAckBody(BaseModel):
    note: Optional[str] = None


class AlertSuppressBody(BaseModel):
    reason: str  # accepted_exception | maintenance_window | known_stale_evidence | downstream_symptom | planned_change
    note: Optional[str] = None
    duration_hours: Optional[int] = None


class AlertResolveBody(BaseModel):
    reason: str  # fixed | no_longer_observed | evidence_missing | accepted_exception
    note: Optional[str] = None


class AlertReopenBody(BaseModel):
    reason: Optional[str] = None


@router.get("/alerts")
def alerts(
    status: str = Query("active"),
    severity: str = Query(""),
    site: str = Query(""),
    finding_type: str = Query(""),
) -> Dict[str, Any]:
    """Alertes opérationnelles CANONIQUES dédoublonnées (priorité transparente, preuves, audit).
    Source unique de toutes les vues d'alertes ; aucun repli sur le modèle historique."""
    from naica.operational import queries, runner
    devices = db.list_devices()
    all_sites = sorted({d["site"] for d in devices if d.get("site")})
    statuses = {
        "active": queries.ACTIVE_STATUSES, "acked": ("ACKNOWLEDGED",), "open": queries.OPEN_STATUSES,
        "all": None,
    }.get(status, (status,) if status in ("OPEN", "ACKNOWLEDGED", "SUPPRESSED", "RESOLVED", "REOPENED") else queries.ACTIVE_STATUSES)
    items = queries.list_alerts(statuses, site=site or None, severity=severity or None,
                                finding_type=finding_type or None)
    return {"items": items, "alerts": items, "count": len(items), "total": len(items), "sites": all_sites,
            "counts": queries.count_alerts(site or None), "evaluation": runner.status()}


@router.get("/alerts/{alert_id}")
def alert_detail(alert_id: str) -> Dict[str, Any]:
    """Détail exhaustif d'une alerte avec priorisation transparente et journal d'audit."""
    from naica.operational.service import get_alert_by_id
    a = get_alert_by_id(alert_id)
    if not a:
        raise HTTPException(404, f"Alerte non trouvée : {alert_id}")
    return a


@router.post("/alerts/{alert_id}/ack")
def ack_alert(
    alert_id: str,
    body: Optional[AlertAckBody] = None,
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Acquitte une alerte (opération auditable)."""
    from naica.operational.service import acknowledge_alert
    try:
        actor = _op.get("username", "operator")
        note = body.note if body else None
        res = acknowledge_alert(alert_id, actor=actor, note=note)
        return {"ok": True, "alert": res}
    except Exception:
        if alert_id.isdigit():
            db.ack_alert(int(alert_id))
            return {"ok": True}
        raise HTTPException(404, f"Alerte introuvable : {alert_id}")


@router.post("/alerts/{alert_id}/suppress")
def suppress_alert_endpoint(
    alert_id: str,
    body: AlertSuppressBody,
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Supprime une alerte de manière déterministe (sans supprimer le constat)."""
    from naica.operational.service import suppress_alert
    try:
        actor = _op.get("username", "operator")
        res = suppress_alert(alert_id, actor=actor, reason=body.reason, note=body.note, duration_hours=body.duration_hours)
        return {"ok": True, "alert": res}
    except Exception as e:
        raise HTTPException(400, f"Erreur lors de la suppression : {e}")


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert_endpoint(
    alert_id: str,
    body: AlertResolveBody,
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Résout une alerte en consignant le motif exact (fixed / no_longer_observed / etc.)."""
    from naica.operational.service import resolve_alert
    try:
        actor = _op.get("username", "operator")
        res = resolve_alert(alert_id, actor=actor, resolution_reason=body.reason, note=body.note)
        return {"ok": True, "alert": res}
    except Exception as e:
        raise HTTPException(400, f"Erreur lors de la résolution : {e}")


@router.post("/alerts/{alert_id}/reopen")
def reopen_alert_endpoint(
    alert_id: str,
    body: Optional[AlertReopenBody] = None,
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Réouvre une alerte préalablement résolue."""
    from naica.operational.service import reopen_alert
    try:
        actor = _op.get("username", "operator")
        reason = body.reason if body else None
        res = reopen_alert(alert_id, actor=actor, reason=reason)
        return {"ok": True, "alert": res}
    except Exception as e:
        raise HTTPException(400, f"Erreur lors de la réouverture : {e}")


class ExplainAlertBody(BaseModel):
    use_llm: bool = False


@router.post("/alerts/{alert_id}/explain")
def explain_alert_endpoint(alert_id: str, body: Optional[ExplainAlertBody] = None) -> Dict[str, Any]:
    """Explication contextuelle d'une alerte avec stricte frontière de gouvernance (IA informative, non autoritaire)."""
    from naica.operational.service import get_alert_by_id
    from naica.operational.explain import explain_alert
    a = get_alert_by_id(alert_id)
    if not a:
        raise HTTPException(404, f"Alerte non trouvée : {alert_id}")
    use_llm = body.use_llm if body else False
    return explain_alert(a, use_llm=use_llm)


@router.post("/alerts/{alert_id}/tickets")
def create_alert_ticket(
    alert_id: str,
    body: Optional[CreateTicketBody] = None,
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Crée (ou retrouve) le ticket Helpdesk de cette alerte canonique. Dédoublonné ; aucun envoi avant persistance."""
    from naica.operational.tickets import create_ticket
    try:
        res = create_ticket("alert", alert_id, actor=_op.get("username", "operator"),
                            note=body.note if body else None, additional=bool(body and body.additional))
    except Exception as e:
        raise _ticket_http_error(e)
    return _ticket_payload(res)


@router.get("/alerts/{alert_id}/tickets")
def list_alert_tickets(alert_id: str, _op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Tickets Helpdesk de l'alerte + destinataire configuré."""
    return _tickets_listing("alert", alert_id)


@router.post("/tickets/{ticket_id}/retry")
def retry_ticket_delivery(ticket_id: str, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Relance explicite de la LIVRAISON d'un ticket FAILED (jamais un second ticket)."""
    from naica.operational.tickets import retry_delivery
    try:
        res = retry_delivery(ticket_id, actor=_op.get("username", "operator"))
    except ValueError as e:
        raise HTTPException(404, str(e))
    return _ticket_payload({"created_new": True, "existing_ticket_id": None, "ticket": res["ticket"]})


@router.get("/tickets/{ticket_id}")
def get_ticket_endpoint(ticket_id: str, _op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    from naica.operational.tickets import get_ticket
    t = get_ticket(ticket_id)
    if not t:
        raise HTTPException(404, f"Ticket non trouvé : {ticket_id}")
    return t


@router.get("/ticketing/capabilities")
def ticketing_capabilities(_op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    from naica.operational.tickets import capabilities
    return capabilities()


class AckAllBody(BaseModel):
    site: Optional[str] = None
    severity: Optional[str] = None


@router.post("/alerts/ack-all")
def ack_all(body: AckAllBody, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    n = db.ack_all_alerts(site=body.site or None, severity=body.severity or None,
                          actor=_op.get("username", "operator"))
    return {"ok": True, "acked": n}


@router.get("/system/storage")
def system_storage(_op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Croissance et rétention de la base (exploitation, admin). Lecture seule, aucun appel externe."""
    from naica.storage_status import storage_status
    with db.get_conn() as c:
        return storage_status(c, db.DB_PATH)


@router.get("/notifications/policies")
def list_notification_policies(_op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Liste les politiques de routage des notifications opérationnelles."""
    from naica.notify.policy_engine import ensure_notification_tables
    with db.get_conn() as c:
        try:
            ensure_notification_tables(c)
        except RuntimeError as exc:
            raise HTTPException(503, "DATABASE_SCHEMA_NOT_READY") from exc
        cur = c.cursor()
        cur.execute("SELECT id, name, scope_type, scope_value, min_severity, channels_json, dedup_window_minutes, allow_quiet_hours_override, active FROM notification_policies")
        rows = [
            {
                "id": r[0],
                "name": r[1],
                "scope_type": r[2],
                "scope_value": r[3],
                "min_severity": r[4],
                "channels": _json.loads(r[5]),
                "dedup_window_minutes": r[6],
                "allow_quiet_hours_override": bool(r[7]),
                "active": bool(r[8]),
            }
            for r in cur.fetchall()
        ]
    return {"policies": rows}


@router.get("/notifications/audit")
def list_notification_audit(limit: int = 50, _op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Consulte le journal d'audit des notifications envoyées."""
    from naica.notify.policy_engine import ensure_notification_tables
    with db.get_conn() as c:
        try:
            ensure_notification_tables(c)
        except RuntimeError as exc:
            raise HTTPException(503, "DATABASE_SCHEMA_NOT_READY") from exc
        cur = c.cursor()
        cur.execute(
            """SELECT id, notification_type, entity_id, channel, recipient, subject, status, error_message, sent_at
               FROM notification_audit_log ORDER BY id DESC LIMIT ?""",
            (limit,),
        )
        rows = [
            {
                "id": r[0],
                "notification_type": r[1],
                "entity_id": r[2],
                "channel": r[3],
                "recipient": r[4],
                "subject": r[5],
                "status": r[6],
                "error_message": r[7],
                "sent_at": r[8],
            }
            for r in cur.fetchall()
        ]
    return {"audit_trail": rows}


@router.get("/operations/fleet-summary")
def fleet_operations_summary(fresh: bool = False) -> Dict[str, Any]:
    """Synthèse opérationnelle globale de la flotte (incidents actifs, alertes critiques, sites dégradés)."""
    from naica.operational.service import evaluate_fleet_operations
    return evaluate_fleet_operations(fresh=fresh)


@router.get("/operations/status")
def operations_status() -> Dict[str, Any]:
    """Visibilité du moteur opérationnel : dernier cycle d'évaluation, échecs, worker outbox, DLQ."""
    from naica.operational import runner
    from naica.runtime import get_runtime
    return {"evaluation": runner.status(), "runtime": get_runtime().health()}


@router.post("/operations/evaluate")
def operations_evaluate(site: Optional[str] = None, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    """Déclenche un cycle d'évaluation HORS LIGNE (preuves persistées ; aucune collecte réseau).
    `site` (optionnel) limite l'évaluation à UN site connu ; sans `site`, tous les sites sont évalués."""
    from naica.operational.runner import run_operational_cycle
    sites = None
    if site:
        if site not in {d["site"] for d in db.list_devices() if d.get("site")}:
            raise HTTPException(404, f"Site inconnu : {site}")
        sites = [site]
    return run_operational_cycle(trigger=f"manual:{_op.get('username', 'operator')}", sites=sites)


# ==================== Collections (déclenchement + log en direct) ====================

import threading as _threading

_col_log: List[str] = []
_col_running = False
_col_lock = _threading.Lock()
# Dernier scan CVE de la collecte : {status: success|partial|unavailable|error|not_run, count: int|None, reason}.
# `count` est None quand le scan n'a pas abouti — l'interface affiche alors « Indisponible », jamais « 0 ».
_col_cve: Dict[str, Any] = {"status": "not_run", "count": None, "reason": "no_scan_yet"}


def _col_append(msg: str) -> None:
    _col_log.append(msg)
    if len(_col_log) > 500:
        del _col_log[: len(_col_log) - 500]


@router.get("/collections")
def collections() -> Dict[str, Any]:
    return {
        "history": db.get_collection_history(limit=50),
        "sites": sorted({d["site"] for d in db.list_devices() if d.get("site")}),
        "running": _col_running,
        "log": _col_log[-200:],
        "cve_scan": dict(_col_cve),
    }


@router.get("/collections/log")
def collections_log() -> Dict[str, Any]:
    with _col_lock:
        log_slice = list(_col_log[-200:])
        cve_slice = dict(_col_cve)
        running = _col_running
    return {"running": running, "log": log_slice, "cve_scan": cve_slice}


def _cve_scan_for_collection(device: str, site: str, tid: Optional[int], log_callback) -> Dict[str, Any]:
    """Scan PSIRT dont le périmètre SUIT celui de la collecte : équipement -> lui seul ; site -> ce site ; parc
    uniquement si « tous les sites » a été demandé. Un équipement introuvable n'escalade JAMAIS vers le site ni le parc."""
    from naica.analyze.cve_engine import run_cve_analysis_detailed
    if device:
        if tid is None:
            return {"status": "not_run", "scope": "device", "new_count": None, "reason": "device_not_found"}
        return run_cve_analysis_detailed(device_id=tid, log_callback=log_callback)
    if site:
        return run_cve_analysis_detailed(site=site, log_callback=log_callback)
    return run_cve_analysis_detailed(fleet=True, log_callback=log_callback)


class TriggerBody(BaseModel):
    site: Optional[str] = None
    device: Optional[str] = None
    direct: bool = False
    include_fortigate: bool = False


@router.post("/collections/trigger")
def trigger_collection(body: TriggerBody, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    global _col_running
    if _col_running:
        return {"ok": False, "message": "Une collecte est déjà en cours — réessayez à la fin."}
    site = body.site or ""
    device = body.device or ""
    cible = device or site or "TOUS LES SITES"

    def _run():
        global _col_running
        with _col_lock:
            _col_running = True
        from naica.runtime import set_collection_active
        set_collection_active(True)
        _col_log.clear()
        _col_cve.update({"status": "not_run", "count": None, "reason": "running"})
        _col_append(f"=== Collecte démarrée : {cible}{' (mode direct)' if body.direct else ''} ===")
        try:
            coll = ConfigCollector(log_callback=_col_append, force_direct=body.direct)
            if device:
                coll.collect_device(device)
            elif site:
                coll.collect_site(site)
            else:
                coll.collect_all()
            if not device and getattr(body, "include_fortigate", False):
                try:  # faits réseau FortiGate (lecture seule) : interfaces, routes, SD-WAN, HA, ARP
                    from naica.collect.fortigate_network import collect_fortigate_networks
                    fr = collect_fortigate_networks(site=site)
                    _col_append(f"FortiGate (faits réseau) : {len(fr['collected'])} instantané(s)"
                                + (f", {len(fr['failed'])} échec(s)" if fr["failed"] else "")
                                + (f" — {fr['skipped']}" if fr.get("skipped") else ""))
                except Exception as fe:
                    _col_append(f"FortiGate (faits réseau) indisponible : {fe}")
            _col_append("Analyse CIS (règles déterministes)...")
            from naica.analyze.cis_engine import run_full_analysis
            tid = None
            if device:
                row = db.get_device_by_hostname(device)
                tid = row["id"] if row else None
            cis_results = run_full_analysis(
                site=(site if site and not device else None),
                device_id=tid,
                enrich_llm=False,
                log_callback=_col_append,
            )
            _col_append("Scan CVE via base Cisco PSIRT...")
            # Important : cibler l'équipement collecté (sinon le compteur « N nouvelles CVE »
            # mélange tout le parc et les manuels sans ios_version sont sautés sans message).
            cve = _cve_scan_for_collection(device, site, tid, _col_append)
            _col_cve.update({"status": cve["status"], "count": cve["new_count"], "reason": cve["reason"], "scope": cve.get("scope")})
            # « Indisponible » quand le scan n'a pas abouti : un échec n'est pas « 0 nouvelle CVE ».
            cve_txt = (f"{cve['new_count']} nouvelle(s) CVE" if cve["new_count"] is not None
                       else f"scan CVE indisponible ({cve['reason']})")
            try:
                from naica.rag.indexer import rebuild_index
                rag_n = rebuild_index()
                _col_append(f"Index RAG : {rag_n} documents")
            except Exception as re:
                _col_append(f"RAG reindex: {re}")
            if cis_results and len(cis_results) == 1:
                r0 = cis_results[0]
                _col_append(
                    f"=== Terminé : {cible} — score CIS {r0.get('score')}/100, "
                    f"{r0.get('total_findings', 0)} NC, {cve_txt} ==="
                )
            else:
                _col_append(
                    f"=== Terminé : {cible} — {len(cis_results or [])} équipement(s) CIS, "
                    f"{cve_txt} ==="
                )
        except Exception as e:
            _col_append(f"ERREUR: {e}")
        finally:
            from naica.runtime import set_collection_active
            set_collection_active(False)
            with _col_lock:
                _col_running = False

    _threading.Thread(target=_run, daemon=True).start()
    return {"ok": True, "message": f"Collecte lancée : {cible}"}


# ==================== FortiGate ====================

from pathlib import Path as _Path
import re as _re

_FORTI_DIR = _Path("forti")


def _forti_files() -> List[Dict[str, str]]:
    out = []
    if _FORTI_DIR.exists():
        for p in sorted(_FORTI_DIR.glob("*.json")):
            low = p.name.lower()
            if "opennms" in low or "policylist" not in low:
                continue
            prefix = _re.split(r"policylist", p.name, flags=_re.IGNORECASE)[0].strip()
            site = prefix.title() if prefix else "HQ"
            out.append({"file": p.name, "site": site})
    return out


def _forti_persist(site: str, source: str, report: dict) -> dict:
    from naica.analyze.fortigate import diff_findings
    try:
        prev = db.get_last_fortigate_scan(site)
        scan_id = db.insert_fortigate_scan(site, source, report)
        delta = {"new": [], "resolved": []}
        if prev:
            try:
                prev_findings = _json.loads(prev.get("findings") or "[]")
            except Exception:
                prev_findings = []
            delta = diff_findings(prev_findings, report.get("findings", []))
        return {"scan_id": scan_id, "delta": delta, "previous_at": prev.get("scanned_at") if prev else None}
    except Exception as e:
        return {"error": str(e), "delta": {"new": [], "resolved": []}}


@router.get("/fortigate")
def fortigate_info() -> Dict[str, Any]:
    from config.loader import load_settings
    cfg = load_settings().raw().get("fortigate", {})
    fws = [{"hostname": d["hostname"], "ip": d["ip"], "site": d.get("site")}
           for d in db.list_devices() if d.get("role") == "firewall"]
    return {"files": _forti_files(), "firewalls": fws, "enabled": bool(cfg.get("enabled"))}


@router.get("/fortigate/history")
def fortigate_history(site: str = Query("")) -> Dict[str, Any]:
    rows = db.list_fortigate_scans(site=site or None, limit=30)
    for r in rows:
        try:
            r["counts"] = _json.loads(r.get("counts") or "{}")
        except Exception:
            r["counts"] = {}
    return {"scans": rows}


class FortiAnalyzeBody(BaseModel):
    config: str


@router.post("/fortigate/analyze")
def fortigate_analyze(body: FortiAnalyzeBody, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    from naica.analyze.fortigate import analyze_export
    if not body.config.strip():
        return {"ok": False, "error": "Coller un export de configuration FortiGate."}
    try:
        return {"ok": True, **analyze_export(body.config)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


class FortiFileBody(BaseModel):
    file: str


@router.post("/fortigate/analyze-file")
def fortigate_analyze_file(body: FortiFileBody, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    from naica.analyze.fortigate import analyze_export
    allowed = {f["file"] for f in _forti_files()}
    if body.file not in allowed:
        return {"ok": False, "error": "Fichier non autorisé."}
    try:
        data = _json.loads((_FORTI_DIR / body.file).read_text(encoding="utf-8"))
        report = analyze_export(data)
        site = next((f["site"] for f in _forti_files() if f["file"] == body.file), body.file)
        report["history"] = _forti_persist(site, f"fichier {body.file}", report)
        return {"ok": True, **report}
    except Exception as e:
        return {"ok": False, "error": str(e)}


class FortiFetchBody(BaseModel):
    host: str


@router.post("/fortigate/fetch")
def fortigate_fetch(body: FortiFetchBody, _op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    import ipaddress
    from config.loader import load_settings
    cfg = load_settings().raw().get("fortigate", {})
    if not cfg.get("enabled"):
        return {"ok": False, "error": "API FortiGate désactivée (Paramètres → FortiGate)."}
    host_ref = (body.host or "").strip()
    dev = db.get_device_by_hostname(host_ref)
    if not dev or (dev.get("role") or "").lower() != "firewall":
        raise HTTPException(404, "Pare-feu FortiGate introuvable dans l'inventaire (role=firewall requis).")
    ip = (dev.get("ip") or "").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, "Adresse IP du pare-feu invalide dans l'inventaire.")
    site = dev.get("site") or dev.get("hostname") or host_ref
    try:
        from naica.collect.fortigate_api import fetch_and_analyze
        report = fetch_and_analyze(ip, read_only=True)
        report["history"] = _forti_persist(site, f"API {dev['hostname']}", report)
        return {"ok": True, **report}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ==================== Utilisateurs (admin) ====================

@router.get("/users")
def users(user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    return {"users": db.list_users(), "roles": list(naica_auth.ROLES), "personas": list(naica_auth.PERSONAS), "me": user.get("username")}


class UserCreateBody(BaseModel):
    username: str
    password: str
    role: str = "viewer"
    persona: Optional[str] = None


@router.post("/users")
def user_create(body: UserCreateBody, _a: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    username = body.username.strip()
    if not username or db.get_user(username):
        return {"ok": False, "error": "Utilisateur déjà existant ou nom invalide."}
    role = body.role if body.role in naica_auth.ROLES else "viewer"
    db.create_user(username, naica_auth.hash_password(body.password), role, naica_auth.normalize_persona(body.persona))
    _audit_api_action("user", username, "user_create", _a.get("username", "admin"), None, role, "User created")
    return {"ok": True}


class RoleBody(BaseModel):
    role: str


@router.post("/users/{username}/role")
def user_role(username: str, body: RoleBody, _a: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    if body.role in naica_auth.ROLES:
        prev = db.get_user(username)
        prev_role = prev.get("role") if prev else None
        if prev_role == "admin" and body.role != "admin":
            admins = [u for u in db.list_users() if u["role"] == "admin" and u["active"]]
            if len(admins) <= 1:
                raise HTTPException(400, "Impossible de rétrograder le dernier administrateur actif.")
        db.update_user_role(username, body.role)
        db.delete_user_sessions(username)
        _audit_api_action("user", username, "user_role_change", _a.get("username", "admin"), prev_role, body.role, "Role updated; sessions revoked")
    return {"ok": True}


class PersonaBody(BaseModel):
    persona: Optional[str] = None


class AccessBody(BaseModel):
    grants: Dict[str, str]


@router.get("/users/{username}/access")
def user_access_get(username: str, _a: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    from naica import access
    u = db.get_user(username)
    if not u:
        raise HTTPException(404, "Compte inconnu")
    persona = naica_auth.normalize_persona(u.get("persona"))
    own = db.get_view_grants(username)
    return {"username": username, "persona": persona, "role": u.get("role"), "own_grants": own,
            "profile_defaults": access.PROFILE_DEFAULTS.get(persona or "", {}),
            "effective": access.effective_access(persona, own, u.get("role")),
            "views": access.VIEWS, "levels": list(access.LEVELS)}


@router.put("/users/{username}/access")
def user_access_set(username: str, body: AccessBody, _a: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Remplace les droits propres du compte (par vue : none | read | write). Le profil fournit le reste. Tracé."""
    from naica import access
    u = db.get_user(username)
    if not u:
        raise HTTPException(404, "Compte inconnu")
    bad = [k for k, v in body.grants.items() if k not in access.VIEWS or v not in access.LEVELS]
    if bad:
        raise HTTPException(422, "Vue ou niveau invalide : %s" % ", ".join(bad))
    prev = db.get_view_grants(username)
    db.set_view_grants(username, body.grants, _a.get("username", "admin"))
    _audit_api_action("user", username, "user_access_change", _a.get("username", "admin"), str(prev), str(body.grants), "View grants replaced")
    return {"ok": True, "grants": body.grants}


@router.post("/users/{username}/persona")
def user_persona(username: str, body: PersonaBody, _a: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Change la persona (UX) d'un compte. N'affecte AUCUN droit : pas de révocation de session, rôle inchangé."""
    prev = db.get_user(username)
    if not prev:
        raise HTTPException(404, "Utilisateur inconnu")
    new = naica_auth.normalize_persona(body.persona)
    if body.persona and new is None:
        raise HTTPException(400, f"Persona inconnue (attendu : {', '.join(naica_auth.PERSONAS)})")
    db.update_user_persona(username, new)
    _audit_api_action("user", username, "user_persona_change", _a.get("username", "admin"), prev.get("persona"), new, "Persona updated")
    return {"ok": True, "persona": new}


class PasswordBody(BaseModel):
    password: str


@router.post("/users/{username}/password")
def user_password(username: str, body: PasswordBody, _a: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    if db.get_user(username) and body.password:
        db.update_user_password(username, naica_auth.hash_password(body.password))
        db.delete_user_sessions(username)
        _audit_api_action("user", username, "user_password_reset", _a.get("username", "admin"), "ACTIVE", "ACTIVE", "Password updated; sessions revoked")
    return {"ok": True}


@router.delete("/users/{username}")
def user_delete(username: str, user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    me = user.get("username")
    admins = [u for u in db.list_users() if u["role"] == "admin" and u["active"]]
    target = db.get_user(username)
    if username == me:
        return {"ok": False, "error": "Vous ne pouvez pas supprimer votre propre compte."}
    if target and target["role"] == "admin" and len(admins) <= 1:
        return {"ok": False, "error": "Impossible de supprimer le dernier administrateur."}
    prev_role = target.get("role") if target else None
    db.delete_user(username)
    db.delete_user_sessions(username)
    _audit_api_action("user", username, "user_delete", me or "admin", prev_role, "DELETED", "User deleted; sessions revoked")
    return {"ok": True}


# ==================== Paramètres (admin) ====================

_SECRET_REF = "VAULT:"


def _mask(v: Any) -> Any:
    return "" if isinstance(v, str) and v.startswith(_SECRET_REF) else v


@router.get("/settings")
def get_settings(_a: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    from config.loader import load_settings
    from naica.security.redaction import redact_dict_secrets
    cfg = load_settings().raw()
    return redact_dict_secrets(cfg)


class SettingsBody(BaseModel):
    # sous-ensemble opérationnel modifiable ; les secrets vont au vault
    collection: Optional[Dict[str, Any]] = None
    schedule: Optional[Dict[str, Any]] = None
    ollama: Optional[Dict[str, Any]] = None
    cisco_psirt: Optional[Dict[str, Any]] = None
    fortigate: Optional[Dict[str, Any]] = None
    opennms: Optional[Dict[str, Any]] = None
    notifications: Optional[Dict[str, Any]] = None
    ticketing: Optional[Dict[str, Any]] = None
    deployment: Optional[Dict[str, Any]] = None
    connectors: Optional[Dict[str, Any]] = None
    watch: Optional[Dict[str, Any]] = None
    freshness: Optional[Dict[str, Any]] = None
    secrets: Optional[Dict[str, str]] = None  # {ollama_api_key, smtp_pass, fortigate_pass, fortigate_token, opennms_pass, netbox_token, zabbix_token, zabbix_password, prtg_token, prtg_passhash, wazuh_password, elastic_api_key, splunk_token, nvd_api_key, glpi_app_token, glpi_user_token}


def _deep_merge_dict(dst: Dict[str, Any], src: Dict[str, Any]) -> None:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge_dict(dst[k], v)
        else:
            dst[k] = v


@router.post("/settings")
def save_settings_ep(body: SettingsBody, _a: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    import copy as _copy
    from config.loader import load_settings, save_settings
    data = _copy.deepcopy(load_settings().raw())

    def _merge(section: str, values: Optional[Dict[str, Any]]):
        if values:
            data.setdefault(section, {})
            data[section].update(values)

    _merge("collection", body.collection)
    _merge("schedule", body.schedule)
    _merge("cisco_psirt", body.cisco_psirt)
    _merge("ticketing", body.ticketing)
    if body.deployment:
        data.setdefault("deployment", {})
        if isinstance(body.deployment, dict):
            ext = body.deployment.get("external_effects")
            if ext and isinstance(ext, dict):
                data["deployment"].setdefault("external_effects", {})
                data["deployment"]["external_effects"].update(ext)
    if body.ollama:
        data.setdefault("ollama", {}).update(body.ollama)
        data["ollama"]["api_key"] = "VAULT:ollama_api_key"
    if body.fortigate:
        data.setdefault("fortigate", {}).update(body.fortigate)
        data["fortigate"]["password"] = "VAULT:fortigate_pass"
        if body.secrets and body.secrets.get("fortigate_token"):
            data["fortigate"]["token"] = "VAULT:fortigate_token"
    if body.notifications:
        data.setdefault("notifications", {})
        for k, v in body.notifications.items():
            data["notifications"].setdefault(k, {})
            if isinstance(v, dict):
                if k == "glpi":
                    allowed_glpi = {
                        gk: gv
                        for gk, gv in v.items()
                        if gk in ("enabled", "api_url", "bidirectional", "verify_tls", "timeout_seconds", "entity_id", "category_id", "ca_bundle")
                        or not isinstance(gv, str)
                        or gk not in ("app_token", "user_token")
                    }
                    data["notifications"]["glpi"].update(allowed_glpi)
                else:
                    data["notifications"][k].update(v)

    if body.opennms and isinstance(body.opennms, dict):
        allowed_onms = {
            k: v
            for k, v in body.opennms.items()
            if k != "password" or (isinstance(v, str) and v.startswith("VAULT:"))
        }
        data.setdefault("opennms", {}).update(allowed_onms)
        if body.secrets and body.secrets.get("opennms_pass"):
            data["opennms"]["password"] = "VAULT:opennms_pass"

    # Connecteurs externes (netbox, zabbix, prtg, opennms, unifi, cloud_*, wazuh, elastic_siem, splunk, syslog_cef, nvd, operator_feeds)
    _CONNECTOR_NAMES = (
        "netbox",
        "zabbix",
        "prtg",
        "opennms",
        "unifi",
        "cloud_aws",
        "cloud_azure",
        "cloud_gcp",
        "wazuh",
        "elastic_siem",
        "splunk",
        "syslog_cef",
        "nvd",
        "operator_feeds",
    )
    if body.connectors and isinstance(body.connectors, dict):
        data.setdefault("connectors", {})
        for cname, cval in body.connectors.items():
            if cname not in _CONNECTOR_NAMES or not isinstance(cval, dict):
                continue
            data["connectors"].setdefault(cname, {})
            _deep_merge_dict(data["connectors"][cname], cval)

    # Références VAULT automatiques pour les secrets connecteurs & GLPI fournis
    if body.secrets and isinstance(body.secrets, dict):
        _CONN_SECRET_REFS = {
            "netbox_token": ("netbox", "token"),
            "zabbix_token": ("zabbix", "token"),
            "zabbix_password": ("zabbix", "password"),
            "prtg_token": ("prtg", "token"),
            "prtg_passhash": ("prtg", "passhash"),
            "wazuh_password": ("wazuh", "password"),
            "elastic_api_key": ("elastic_siem", "api_key"),
            "splunk_token": ("splunk", "token"),
            "nvd_api_key": ("nvd", "api_key"),
            "unifi_api_key": ("unifi", "api_key"),
            "aws_access_key_id": ("cloud_aws", "access_key_id"),
            "aws_secret_access_key": ("cloud_aws", "secret_access_key"),
            "azure_client_secret": ("cloud_azure", "client_secret"),
            "azure_token": ("cloud_azure", "token"),
            "gcp_token": ("cloud_gcp", "token"),
        }
        for skey, (cname, field) in _CONN_SECRET_REFS.items():
            if body.secrets.get(skey):
                data.setdefault("connectors", {}).setdefault(cname, {})[field] = f"VAULT:{skey}"
        if body.secrets.get("opennms_pass"):
            data.setdefault("opennms", {})["password"] = "VAULT:opennms_pass"
        if body.secrets.get("glpi_app_token"):
            data.setdefault("notifications", {}).setdefault("glpi", {})["app_token"] = "VAULT:glpi_app_token"
        if body.secrets.get("glpi_user_token"):
            data.setdefault("notifications", {}).setdefault("glpi", {})["user_token"] = "VAULT:glpi_user_token"

    # Veille externe (scheduler + activation des sources en base)
    if body.watch and isinstance(body.watch, dict):
        data.setdefault("watch", {})
        if isinstance(body.watch.get("scheduler"), dict):
            data["watch"].setdefault("scheduler", {})
            _deep_merge_dict(data["watch"]["scheduler"], body.watch["scheduler"])
        if isinstance(body.watch.get("sources"), dict):
            data["watch"].setdefault("sources", {})
            sources_map = {str(k): bool(v) for k, v in body.watch["sources"].items()}
            data["watch"]["sources"].update(sources_map)
            try:
                with db.get_conn() as conn:
                    for src_id, enabled_val in sources_map.items():
                        conn.execute(
                            "UPDATE watch_sources SET enabled = ? WHERE id = ?",
                            (1 if enabled_val else 0, src_id),
                        )
            except Exception:
                pass
        for wk, wv in body.watch.items():
            if wk not in ("scheduler", "sources"):
                data["watch"][wk] = wv

    # Fraîcheur multi-sources (entiers strictement positifs par source)
    if body.freshness and isinstance(body.freshness, dict):
        validated_freshness: Dict[str, int] = {}
        for fsrc, fval in body.freshness.items():
            if isinstance(fval, bool):
                raise HTTPException(422, f"freshness.{fsrc} doit être un entier positif")
            try:
                ival = int(fval)
            except (TypeError, ValueError):
                raise HTTPException(422, f"freshness.{fsrc} doit être un entier positif")
            if ival <= 0:
                raise HTTPException(422, f"freshness.{fsrc} doit être > 0")
            validated_freshness[str(fsrc)] = ival
        data.setdefault("freshness", {}).update(validated_freshness)

    # Secrets → vault
    if body.secrets:
        updates = {k: v for k, v in body.secrets.items() if v}
        if updates:
            try:
                from config.vault import Vault
                v = Vault()
                secrets = v.load_encrypted_vault()
                secrets.update(updates)
                v.save_vault(secrets)
            except Exception as e:
                return {"ok": False, "error": f"vault: {e}"}

    save_settings(data)
    _audit_api_action("settings", "global", "settings_update", _a.get("username", "admin"), "CONFIGURED", "UPDATED", "Settings updated")
    return {"ok": True}


@router.get("/freshness/policy")
def get_freshness_policy(_u: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    from naica.status import freshness_policy
    return freshness_policy()


# ---------------------------------------------------------------------------
# Compliance Knowledge Engine (v3) — familles, politiques, référentiels, traitements, exceptions, rapport
# ---------------------------------------------------------------------------

@router.get("/compliance/families")
def compliance_families() -> Dict[str, Any]:
    """Familles de contrôles systémiques : objectif, équipements/sites touchés, sévérité, tendance, mappings, traitements."""
    from naica.compliance.views import families_overview
    return families_overview()


@router.get("/compliance/policies")
def compliance_policies() -> Dict[str, Any]:
    from naica.compliance.catalog import get_catalog
    from naica.compliance.views import policy_summary
    cat = get_catalog()
    return {"policies": [policy_summary(p) for p in cat.policies.values()], "catalog_version": cat.version,
            "legacy_unmigrated": sorted(set(__import__("naica.analyze.cis_engine", fromlist=["RULES"]).RULES) -
                                        {l for p in cat.policies.values() for l in p.legacy_ids})}


@router.get("/compliance/policies/{policy_id}")
def compliance_policy(policy_id: str) -> Dict[str, Any]:
    from naica.compliance.views import policy_detail
    d = policy_detail(policy_id)
    if d is None:
        raise HTTPException(404, f"Politique inconnue : {policy_id}")
    return d


@router.get("/compliance/frameworks")
def compliance_frameworks() -> Dict[str, Any]:
    from naica.compliance.views import frameworks_overview
    return frameworks_overview()


@router.get("/compliance/frameworks/{framework_id}")
def compliance_framework(framework_id: str) -> Dict[str, Any]:
    from naica.compliance.views import framework_view
    d = framework_view(framework_id)
    if d is None:
        raise HTTPException(404, f"Référentiel inconnu : {framework_id}")
    return d


@router.get("/compliance/devices/{hostname}")
def compliance_device(hostname: str) -> Dict[str, Any]:
    from naica.compliance.views import device_evaluations
    return {"hostname": hostname, "evaluations": device_evaluations(hostname)}


class TreatmentPlanBody(BaseModel):
    hostname: str
    policy_id: str
    attestations: Dict[str, Any] = {}


@router.post("/compliance/treatments/plan")
def compliance_treatment_plan(body: TreatmentPlanBody, user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Plan de traitement (options, prérequis, plan de changement). Les `attestations` sont des faits déclarés par l'opérateur
    (jamais supposés). Aucune commande n'est envoyée : le mode édition (dry-run) reste l'unique chemin d'application."""
    from naica.compliance.planners import build_treatment_plan
    plan = build_treatment_plan(body.hostname, body.policy_id, body.attestations, attested_by=user.get("username"))
    if plan is None:
        raise HTTPException(404, "Aucun planificateur pour cette politique / équipement inconnu")
    return plan.to_dict()


class TreatmentStatusBody(BaseModel):
    policy_id: str
    scope_type: str = "device"
    scope_value: str
    option_id: str
    status: str
    note: Optional[str] = None


@router.post("/compliance/treatments/status")
def compliance_treatment_status(body: TreatmentStatusBody, user: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    from naica.compliance import store
    try:
        store.set_treatment(body.policy_id, body.scope_type, body.scope_value, body.option_id, body.status, user.get("username"), body.note)
        _audit_api_action(
            "treatment",
            f"{body.policy_id}:{body.scope_type}:{body.scope_value}",
            "treatment_status_update",
            user.get("username", "operator"),
            None,
            body.status,
            f"option={body.option_id}",
            body.note,
        )
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


class ExceptionBody(BaseModel):
    policy_id: str
    scope_type: str
    scope_value: str
    justification: str
    compensating_controls: List[str]
    expires_at: str


@router.get("/compliance/score-breakdown")
def compliance_score_breakdown() -> Dict[str, Any]:
    """Score proportionnel du parc par axe (architecture / système), score technique vs gouverné, couverture de preuves fraîches."""
    from naica.compliance import scoring, store
    with db.get_conn() as conn:
        rows = [{"score": r["score"], "technical": r["technical_score"], "architecture": r["architecture_score"],
                 "system": r["system_score"], "coverage_pct": r["coverage_pct"]} for r in conn.execute(
            """SELECT cs.score, cs.technical_score, cs.architecture_score, cs.system_score, cs.coverage_pct FROM compliance_scores cs
               JOIN (SELECT device_id, MAX(id) mid FROM compliance_scores WHERE device_id IS NOT NULL GROUP BY device_id) l ON cs.id = l.mid
               WHERE cs.scored_at >= ?""", (db._since(days=7),))]
    summary = scoring.fleet_summary(rows)
    cov = [r.get("coverage_pct") for r in rows if r.get("coverage_pct") is not None]
    summary["coverage_pct"] = round(sum(cov) / len(cov), 1) if cov else None
    live = [e for e in store.list_exceptions(status="approved")]
    summary["accepted_exceptions"] = len(live)
    summary["method"] = ("100 × (1 − poids des règles en échec / poids des règles applicables). Les preuves de plus de 7 jours et les règles "
                         "inapplicables sortent du calcul (la couverture le dit). Une exception approuvée sort du score gouverné, jamais du score technique.")
    return summary


@router.get("/compliance/exceptions")
def compliance_exceptions(policy_id: Optional[str] = None, status: Optional[str] = None) -> Dict[str, Any]:
    from naica.compliance import store
    return {"items": store.list_exceptions(policy_id=policy_id, status=status)}


@router.post("/compliance/exceptions")
def compliance_exception_create(body: ExceptionBody, user: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
    from naica.compliance.governance import request_exception, ExceptionError
    try:
        eid = request_exception(body.policy_id, body.scope_type, body.scope_value, body.justification,
                                body.compensating_controls, user.get("username") or "?", body.expires_at)
        _audit_api_action(
            "exception",
            str(eid),
            "exception_request",
            user.get("username", "operator"),
            None,
            "pending",
            f"{body.policy_id}:{body.scope_type}:{body.scope_value}",
            body.justification,
        )
    except ExceptionError as e:
        raise HTTPException(400, str(e))
    return {"id": eid, "status": "pending"}


@router.post("/compliance/exceptions/{exc_id}/approve")
def compliance_exception_approve(exc_id: int, user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    from naica.compliance.governance import approve_exception, ExceptionError
    try:
        approve_exception(exc_id, user.get("username") or "?")
        _audit_api_action("exception", str(exc_id), "exception_approve", user.get("username", "admin"), "pending", "approved", "Approved by admin")
    except ExceptionError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


@router.post("/compliance/exceptions/{exc_id}/revoke")
def compliance_exception_revoke(exc_id: int, _user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    from naica.compliance.governance import revoke_exception
    revoke_exception(exc_id)
    _audit_api_action("exception", str(exc_id), "exception_revoke", _user.get("username", "admin"), "approved", "revoked", "Revoked by admin")
    return {"ok": True}


@router.get("/compliance/report")
def compliance_report(days: int = Query(7, ge=1, le=90), format: str = Query("json")):
    from naica.compliance.report import build_report, render_markdown
    rep = build_report(days)
    if format == "markdown":
        from fastapi.responses import PlainTextResponse
        return PlainTextResponse(render_markdown(rep), media_type="text/markdown; charset=utf-8")
    return rep


class ExplainBody(BaseModel):
    hostname: str
    policy_id: str
    use_llm: bool = False


@router.post("/compliance/explain")
def compliance_explain(body: ExplainBody) -> Dict[str, Any]:
    """Explication d'un constat DÉTERMINISTE. Le LLM (optionnel) ne peut ni changer l'état ni citer hors des faits fournis."""
    from naica.compliance import narrative, views
    from naica.compliance.planners import build_treatment_plan
    evs = {e["policy_id"]: e for e in views.device_evaluations(body.hostname)}
    ev = evs.get(body.policy_id)
    pol = views.policy_detail(body.policy_id)
    if ev is None or pol is None:
        raise HTTPException(404, "Évaluation introuvable (équipement non évalué ?)")
    plan = build_treatment_plan(body.hostname, body.policy_id)
    facts = narrative.build_facts(ev, pol, plan.to_dict() if plan else None, body.hostname)
    client, model = None, None
    if body.use_llm:
        try:
            from naica.llm_client import is_enabled, get_client
            from config.loader import load_settings
            if is_enabled():
                client, model = get_client(), load_settings().raw().get("ollama", {}).get("model")
        except Exception:
            client = None
    out = narrative.explain(facts, client, model)
    from naica.ai_meta import ai_metadata
    out.update({k: v for k, v in ai_metadata(llm_used=out.get("source") == "llm").items()
                if k in ("ai_generated", "ai_label", "grounding_state", "model", "provider_mode")})
    return out


# --- Infrastructure Assurance v4 (identité d'actif, cycle de vie, avis, renouvellement, couverture, découverte lecture seule) ---
from api.assurance_routes import build_router as _build_assurance_router  # noqa: E402
router.include_router(_build_assurance_router(require_operator, require_admin))
from api.executive_routes import build_router as _build_executive_router  # noqa: E402
router.include_router(_build_executive_router())
from api.watch_routes import build_router as _build_watch_router  # noqa: E402
router.include_router(_build_watch_router())
from api.watch_routes import build_criticality_router as _build_criticality_router  # noqa: E402
router.include_router(_build_criticality_router())
from api.watch_routes import build_notification_validation_router as _build_notif_validation_router  # noqa: E402
router.include_router(_build_notif_validation_router())
from api.watch_routes import build_validation_log_router as _build_validation_log_router  # noqa: E402
router.include_router(_build_validation_log_router())
from api.topology_drift_routes import build_router as _build_topology_drift_router  # noqa: E402
router.include_router(_build_topology_drift_router())
from api.path_trace_routes import build_router as _build_path_trace_router  # noqa: E402
router.include_router(_build_path_trace_router())
from api.wifi_routes import build_router as _build_wifi_router  # noqa: E402
router.include_router(_build_wifi_router())

from api.commissioning_routes import build_router as _build_commissioning_router  # noqa: E402
router.include_router(_build_commissioning_router())
