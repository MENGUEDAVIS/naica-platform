"""
Client GLPI REST API pour NAICA — durci et sécurisé.
Permet la création de tickets, l'ajout de suivis et la synchronisation de statut
directement avec GLPI via l'API REST native.
"""

import logging
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

logger = logging.getLogger("naica.glpi")


def _sanitize(text: str, tokens: Optional[list] = None) -> str:
    """Supprime les jetons d'authentification et secrets des messages d'erreur et logs."""
    if not text:
        return ""
    sanitized = text
    if tokens:
        for t in tokens:
            if t and isinstance(t, str) and len(t) > 3:
                sanitized = sanitized.replace(t, "[REDACTED]")
    # Masquer les en-têtes et paramètres sensibles
    sanitized = re.sub(r"(user_token|App-Token|Session-Token|Authorization)[:=\s]+[^\s,;&]+", r"\1: [REDACTED]", sanitized, flags=re.IGNORECASE)
    return sanitized


def _get_glpi_config(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Extrait la configuration GLPI et résout les jetons chiffrés depuis le Vault."""
    from config.loader import load_settings
    st = settings if settings is not None else load_settings().raw()
    glpi = dict((st.get("notifications") or {}).get("glpi") or {})

    api_url = (
        os.environ.get("NAICA_GLPI_API_URL")
        or glpi.get("api_url")
        or ""
    ).rstrip("/")

    app_token_ref = os.environ.get("NAICA_GLPI_APP_TOKEN") or glpi.get("app_token") or ""
    user_token_ref = os.environ.get("NAICA_GLPI_USER_TOKEN") or glpi.get("user_token") or ""

    # Résolution sécurisée via coffre-fort
    app_token = app_token_ref
    user_token = user_token_ref
    try:
        from config.vault import Vault
        v = Vault()
        app_token = v.resolve(app_token_ref) or ""
        user_token = v.resolve(user_token_ref) or ""
    except Exception as e:
        logger.warning(f"[GLPI] Résolution coffre incomplète : {_sanitize(str(e))}")

    # TLS durci : activé par défaut (verify_tls=True)
    raw_verify = glpi.get("verify_tls")
    if raw_verify is None:
        verify_tls: Any = True
    else:
        verify_tls = bool(raw_verify)

    ca_bundle = glpi.get("ca_bundle")
    if ca_bundle and os.path.exists(ca_bundle) and verify_tls:
        verify_tls = ca_bundle

    if verify_tls is False:
        logger.warning("[GLPI] GLPI_TLS_VERIFICATION_DISABLED : la validation TLS est explicitement désactivée.")

    timeout = int(glpi.get("timeout_seconds", 12))

    return {
        "enabled": bool(glpi.get("enabled", True)),
        "mode": glpi.get("mode", "api_rest"),
        "api_url": api_url,
        "app_token": app_token,
        "user_token": user_token,
        "verify_tls": verify_tls,
        "ca_bundle": ca_bundle,
        "timeout": timeout,
        "ticket_email": glpi.get("ticket_email") or "",
    }


def is_glpi_api_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    """Vérifie si les paramètres de l'API REST GLPI sont disponibles et complètement résolus."""
    cfg = _get_glpi_config(settings)
    app_t = cfg.get("app_token") or ""
    user_t = cfg.get("user_token") or ""
    # Si les jetons sont encore des clés non résolues du coffre, l'API n'est pas configurée
    if app_t.startswith("VAULT:") or user_t.startswith("VAULT:"):
        return False
    return bool(cfg.get("api_url") and app_t and user_t)


class GlpiSession:
    """Gestionnaire de session GLPI REST API avec fermeture automatique et sanitization."""

    def __init__(self, settings: Optional[Dict[str, Any]] = None):
        self.cfg = _get_glpi_config(settings)
        self.session_token: Optional[str] = None
        self.session = requests.Session()
        self.session.verify = self.cfg["verify_tls"]

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def open(self) -> str:
        tokens = [self.cfg.get("app_token"), self.cfg.get("user_token")]
        if not self.cfg["app_token"] or not self.cfg["user_token"]:
            raise ValueError("GLPI API tokens non configurés (app_token ou user_token manquant)")

        url = f"{self.cfg['api_url']}/initSession"
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "App-Token": self.cfg["app_token"],
            "Authorization": f"user_token {self.cfg['user_token']}",
        }
        try:
            resp = self.session.get(url, headers=headers, timeout=self.cfg["timeout"])
            if resp.status_code != 200:
                clean_err = _sanitize(resp.text[:150], tokens)
                raise RuntimeError(f"Échec initSession GLPI (HTTP {resp.status_code}) : {clean_err}")
            data = resp.json()
            self.session_token = data.get("session_token")
            if not self.session_token:
                raise ValueError("GLPI initSession n'a renvoyé aucun session_token")

            self.session.headers.update({
                "Accept": "application/json",
                "Content-Type": "application/json",
                "App-Token": self.cfg["app_token"],
                "Session-Token": self.session_token,
            })

            try:
                self.session.get(f"{self.cfg['api_url']}/getMyProfiles", timeout=5)
            except Exception:
                pass

            return self.session_token
        except Exception as e:
            clean_msg = _sanitize(str(e), tokens)
            raise RuntimeError(f"Erreur connexion GLPI : {clean_msg}") from None

    def close(self):
        if not self.session_token:
            return
        url = f"{self.cfg['api_url']}/killSession"
        try:
            self.session.get(url, timeout=5)
        except Exception:
            pass
        finally:
            self.session.close()
            self.session_token = None

    def post(self, endpoint: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Exécute un POST JSON sur un endpoint GLPI sans jamais exposer de secret."""
        if not self.session_token:
            raise RuntimeError("Session GLPI non initialisée")
        tokens = [self.cfg.get("app_token"), self.cfg.get("user_token"), self.session_token]
        url = f"{self.cfg['api_url']}/{endpoint.lstrip('/')}"
        try:
            resp = self.session.post(url, json=payload, timeout=self.cfg["timeout"])
            if resp.status_code not in (200, 201):
                clean_body = _sanitize(resp.text[:200], tokens)
                raise RuntimeError(f"GLPI POST {endpoint} HTTP {resp.status_code} : {clean_body}")
            return resp.json()
        except Exception as e:
            raise RuntimeError(_sanitize(str(e), tokens)) from None

    def get(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Any:
        """Exécute un GET JSON sur un endpoint GLPI sans jamais exposer de secret."""
        if not self.session_token:
            raise RuntimeError("Session GLPI non initialisée")
        tokens = [self.cfg.get("app_token"), self.cfg.get("user_token"), self.session_token]
        url = f"{self.cfg['api_url']}/{endpoint.lstrip('/')}"
        try:
            resp = self.session.get(url, params=params, timeout=self.cfg["timeout"])
            if resp.status_code != 200:
                clean_body = _sanitize(resp.text[:200], tokens)
                raise RuntimeError(f"GLPI GET {endpoint} HTTP {resp.status_code} : {clean_body}")
            return resp.json()
        except Exception as e:
            raise RuntimeError(_sanitize(str(e), tokens)) from None


def create_glpi_ticket(
    title: str,
    content: str,
    urgency: int = 3,
    impact: int = 3,
    priority: int = 3,
    ticket_type: int = 1,
    settings: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """Crée un ticket dans GLPI via l'API REST directe. Retourne (ok, ticket_id, sanitized_reason)."""
    # Sous environnement de test sans mock explicite, interdiction formelle de contacter GLPI réel
    if "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        return False, None, "Appel réseau GLPI interdit en environnement de test"

    tokens = []
    try:
        cfg = _get_glpi_config(settings)
        tokens = [cfg.get("app_token"), cfg.get("user_token")]
        with GlpiSession(settings) as s:
            payload = {
                "input": {
                    "name": title,
                    "content": content,
                    "urgency": int(urgency),
                    "impact": int(impact),
                    "priority": int(priority),
                    "type": int(ticket_type),
                }
            }
            res = s.post("Ticket", payload)
            ticket_id = res.get("id")
            if ticket_id is not None:
                return True, str(ticket_id), None
            return False, None, f"Réponse GLPI inattendue : {_sanitize(str(res), tokens)}"
    except Exception as e:
        clean_err = _sanitize(str(e), tokens)
        logger.error(f"[GLPI] Échec création ticket API : {clean_err}")
        return False, None, f"Erreur GLPI ({clean_err})"


def add_glpi_followup(
    glpi_ticket_id: str,
    content: str,
    settings: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Optional[str]]:
    """Ajoute un suivi à un ticket existant dans GLPI sans exposer de secrets."""
    if "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        return False, "Appel réseau GLPI interdit en environnement de test"

    tokens = []
    try:
        cfg = _get_glpi_config(settings)
        tokens = [cfg.get("app_token"), cfg.get("user_token")]
        with GlpiSession(settings) as s:
            payload = {
                "input": {
                    "items_id": int(glpi_ticket_id),
                    "itemtype": "Ticket",
                    "content": content,
                }
            }
            s.post("ITILFollowup", payload)
            return True, None
    except Exception as e:
        return False, f"Échec ajout suivi GLPI : {_sanitize(str(e), tokens)}"


GLPI_STATUS_MAP: Dict[int, Tuple[str, str]] = {
    1: ("OPEN", "new"),
    2: ("IN_PROGRESS", "assigned"),
    3: ("IN_PROGRESS", "planned"),
    4: ("IN_PROGRESS", "pending"),
    5: ("RESOLVED", "solved"),
    6: ("CLOSED", "closed"),
}


def test_glpi_connection(
    settings: Optional[Dict[str, Any]] = None,
    session_factory: Optional[Callable[[Optional[Dict[str, Any]]], Any]] = None,
) -> Dict[str, Any]:
    """Teste la connexion à l'API REST GLPI (initSession + getMyProfiles/getFullSession)."""
    if not is_glpi_api_configured(settings):
        return {
            "ok": False,
            "message": "API REST GLPI non configurée (URL ou jetons app_token / user_token manquants).",
            "profiles_count": 0,
        }
    if session_factory is None and "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        return {
            "ok": False,
            "message": "Appel réseau GLPI interdit en environnement de test.",
            "profiles_count": 0,
        }

    cfg = _get_glpi_config(settings)
    tokens = [cfg.get("app_token"), cfg.get("user_token")]
    factory = session_factory or GlpiSession
    try:
        with factory(settings) as s:
            profiles_count = 0
            try:
                res = s.get("getMyProfiles")
                if isinstance(res, dict) and isinstance(res.get("myprofiles"), list):
                    profiles_count = len(res["myprofiles"])
                elif isinstance(res, list):
                    profiles_count = len(res)
            except Exception:
                res = s.get("getFullSession")
                if isinstance(res, dict):
                    sess = res.get("session") or {}
                    profs = sess.get("glpiprofiles") if isinstance(sess, dict) else None
                    if isinstance(profs, (dict, list)):
                        profiles_count = len(profs)
            return {
                "ok": True,
                "message": f"Connexion GLPI réussie ({profiles_count} profil(s) accessible(s)).",
                "profiles_count": profiles_count,
            }
    except Exception as e:
        clean_err = _sanitize(str(e), tokens)
        return {
            "ok": False,
            "message": f"Échec de connexion GLPI : {clean_err}",
            "profiles_count": 0,
        }


def get_glpi_ticket(
    glpi_ticket_id: str,
    settings: Optional[Dict[str, Any]] = None,
    session_factory: Optional[Callable[[Optional[Dict[str, Any]]], Any]] = None,
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    """Récupère les détails d'un ticket GLPI par son identifiant."""
    if session_factory is None and "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        return False, None, "Appel réseau GLPI interdit en environnement de test"

    cfg = _get_glpi_config(settings)
    tokens = [cfg.get("app_token"), cfg.get("user_token")]
    factory = session_factory or GlpiSession
    try:
        with factory(settings) as s:
            data = s.get(f"Ticket/{int(glpi_ticket_id)}")
            if isinstance(data, dict):
                return True, data, None
            return False, None, f"Réponse GLPI inattendue : {_sanitize(str(data), tokens)}"
    except Exception as e:
        return False, None, f"Échec lecture ticket GLPI #{glpi_ticket_id} : {_sanitize(str(e), tokens)}"


def get_glpi_ticket_followups(
    glpi_ticket_id: str,
    settings: Optional[Dict[str, Any]] = None,
    session_factory: Optional[Callable[[Optional[Dict[str, Any]]], Any]] = None,
) -> Tuple[bool, List[Dict[str, Any]], Optional[str]]:
    """Récupère la liste des suivis (ITILFollowup) d'un ticket GLPI."""
    if session_factory is None and "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        return False, [], "Appel réseau GLPI interdit en environnement de test"

    cfg = _get_glpi_config(settings)
    tokens = [cfg.get("app_token"), cfg.get("user_token")]
    factory = session_factory or GlpiSession
    try:
        with factory(settings) as s:
            data = s.get(f"Ticket/{int(glpi_ticket_id)}/ITILFollowup")
            if isinstance(data, list):
                return True, [x for x in data if isinstance(x, dict)], None
            return True, [], None
    except Exception as e:
        return False, [], f"Échec lecture suivis GLPI #{glpi_ticket_id} : {_sanitize(str(e), tokens)}"


def sync_glpi_tickets_inbound(
    settings: Optional[Dict[str, Any]] = None,
    http_fetch: Optional[Callable[[str], Tuple[bool, Optional[Dict[str, Any]], Optional[str]]]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Synchronisation entrante GLPI -> NAICA : met à jour le statut local des tickets ouverts liés à GLPI."""
    from naica.connectors.base import ensure_connector_tables, now_ts, record_sync_run
    from naica.database import db

    started = now_ts()
    checked = 0
    updated = 0
    errors: List[str] = []

    if http_fetch is None and not is_glpi_api_configured(settings):
        msg = "API REST GLPI non configurée."
        with db.get_conn() as conn:
            record_sync_run(conn, "glpi", "sync_inbound", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "checked": 0, "updated": 0, "errors": [msg]}

    if http_fetch is None and "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        msg = "Appel réseau GLPI interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "glpi", "sync_inbound", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "checked": 0, "updated": 0, "errors": [msg]}

    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        tables = db.list_tables(conn)
        if "operational_tickets" in tables:
            table_name = "operational_tickets"
            ref_col = "external_reference"
            has_ext_status = True
        elif "tickets" in tables:
            table_name = "tickets"
            cols = db.table_columns(conn, "tickets")
            ref_col = "glpi_ticket_id" if "glpi_ticket_id" in cols else "external_reference"
            has_ext_status = "external_status" in cols
        else:
            record_sync_run(
                conn,
                "glpi",
                "sync_inbound",
                "OK",
                started_at=started,
                items_fetched=0,
                items_matched=0,
                details={"checked": 0, "updated": 0},
                actor=actor,
            )
            return {"ok": True, "checked": 0, "updated": 0, "errors": []}

        rows = conn.execute(
            f"""SELECT id, status, {ref_col}
                FROM {table_name}
                WHERE {ref_col} IS NOT NULL
                  AND TRIM(CAST({ref_col} AS TEXT)) != ''
                  AND UPPER(COALESCE(status, 'OPEN')) NOT IN ('RESOLVED', 'CLOSED', 'RESOLVED_LOCALLY')"""
        ).fetchall()

        now = now_ts()
        for ticket_id, current_status, ext_ref in rows:
            checked += 1
            glpi_id = str(ext_ref).strip()
            if http_fetch is not None:
                ok, payload, err = http_fetch(glpi_id)
            else:
                ok, payload, err = get_glpi_ticket(glpi_id, settings=settings)

            if not ok or not isinstance(payload, dict):
                errors.append(f"Ticket #{glpi_id} : {err or 'réponse invalide'}")
                continue

            raw_status = payload.get("status")
            try:
                glpi_status_code = int(raw_status)
            except (TypeError, ValueError):
                errors.append(f"Ticket #{glpi_id} : statut GLPI inconnu ({raw_status})")
                continue

            naica_status, ext_label = GLPI_STATUS_MAP.get(glpi_status_code, (current_status or "OPEN", str(glpi_status_code)))
            if naica_status != current_status or has_ext_status:
                if naica_status in ("RESOLVED", "CLOSED"):
                    if has_ext_status:
                        conn.execute(
                            f"UPDATE {table_name} SET status = ?, external_status = ?, resolved_at = COALESCE(resolved_at, ?), updated_at = ? WHERE id = ?",
                            (naica_status, ext_label, now, now, ticket_id),
                        )
                    else:
                        conn.execute(
                            f"UPDATE {table_name} SET status = ?, updated_at = ? WHERE id = ?",
                            (naica_status, now, ticket_id),
                        )
                else:
                    if has_ext_status:
                        conn.execute(
                            f"UPDATE {table_name} SET status = ?, external_status = ?, updated_at = ? WHERE id = ?",
                            (naica_status, ext_label, now, ticket_id),
                        )
                    else:
                        conn.execute(
                            f"UPDATE {table_name} SET status = ?, updated_at = ? WHERE id = ?",
                            (naica_status, now, ticket_id),
                        )
                if naica_status != current_status:
                    updated += 1

        conn.commit()
        run_status = "OK" if not errors else ("PARTIAL" if updated > 0 else "ERROR")
        record_sync_run(
            conn,
            "glpi",
            "sync_inbound",
            run_status,
            started_at=started,
            finished_at=now_ts(),
            items_fetched=checked,
            items_matched=updated,
            details={"checked": checked, "updated": updated, "errors": errors},
            error="; ".join(errors) if errors else None,
            actor=actor,
        )

    return {
        "ok": len(errors) == 0,
        "checked": checked,
        "updated": updated,
        "errors": errors,
    }
