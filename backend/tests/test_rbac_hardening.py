"""
Tests de non-régression et de hardening RBAC (Lot 1 — P0).

Vérifie que :
  1. La route legacy /sites/{site}/assurance n'existe plus (404).
  2. Un utilisateur non authentifié n'accède à aucune donnée d'assurance (401).
  3. Un viewer authentifié peut consulter l'assurance et les données en lecture.
  4. Un viewer ne peut pas déclencher d'actions opérateur (403).
  5. Un operator ne peut pas déclencher d'actions admin (403).
  6. Ni l'opérateur ni l'administrateur ne peuvent activer la configuration en direct via l'API.
  7. /health et /ready restent publics.
"""

import uuid
import pytest
from starlette.testclient import TestClient

from api.server import app
from naica import auth as naica_auth
from naica.database import db


@pytest.fixture
def api_client():
    return TestClient(app)


@pytest.fixture
def auth_tokens():
    """Génère des jetons pour les 3 rôles RBAC sur une base temporaire."""
    db.init_db()
    uid = uuid.uuid4().hex[:6]
    viewer_name = f"viewer_{uid}"
    operator_name = f"operator_{uid}"
    admin_name = f"admin_{uid}"

    viewer_hash = naica_auth.hash_password("viewer_secret_123")
    operator_hash = naica_auth.hash_password("operator_secret_123")
    admin_hash = naica_auth.hash_password("admin_secret_123")

    db.create_user(viewer_name, viewer_hash, role="viewer")
    db.create_user(operator_name, operator_hash, role="operator")
    db.create_user(admin_name, admin_hash, role="admin")

    viewer_token = naica_auth.open_session(viewer_name, "viewer")
    operator_token = naica_auth.open_session(operator_name, "operator")
    admin_token = naica_auth.open_session(admin_name, "admin")

    return {
        "viewer": viewer_token,
        "operator": operator_token,
        "admin": admin_token,
    }


def test_legacy_root_assurance_route_removed(api_client):
    """P0 : L'alias legacy non protégé /sites/{site}/assurance doit retourner 404."""
    resp = api_client.get("/sites/Bonaberi/assurance")
    assert resp.status_code == 404


def test_unauthenticated_assurance_denied(api_client):
    """P0 : L'accès à /api/v1/sites/{site}/assurance sans jeton retourne 401."""
    resp = api_client.get("/api/v1/sites/Bonaberi/assurance")
    assert resp.status_code == 401
    assert "detail" in resp.json()


def test_unauthenticated_api_surfaces_denied(api_client):
    """P0 : Toute route /api/v1 métier requiert une authentification."""
    for path in ["/api/v1/overview", "/api/v1/devices", "/api/v1/alerts", "/api/v1/incidents", "/api/v1/wan/weather"]:
        resp = api_client.get(path)
        assert resp.status_code == 401, f"{path} devrait être protégé par RBAC"


def test_public_liveness_and_readiness_accessible(api_client):
    """Liveness et readiness sont publiques (sans jeton)."""
    resp_health = api_client.get("/health")
    assert resp_health.status_code == 200

    resp_ready = api_client.get("/ready")
    assert resp_ready.status_code in (200, 503)


def test_viewer_can_read_assurance(api_client, auth_tokens):
    """Un utilisateur viewer authentifié accède à l'assurance du site."""
    headers = {"Authorization": f"Bearer {auth_tokens['viewer']}"}
    resp = api_client.get("/api/v1/sites/Bonaberi/assurance", headers=headers)
    assert resp.status_code in (200, 404)


def test_viewer_cannot_mutate_operator_actions(api_client, auth_tokens):
    """Un viewer ne peut pas acquitter d'alertes ou modifier de ressources (403)."""
    headers = {"Authorization": f"Bearer {auth_tokens['viewer']}"}
    resp = api_client.post("/api/v1/alerts/ack-all", json={}, headers=headers)
    assert resp.status_code == 403


def test_operator_cannot_mutate_admin_actions(api_client, auth_tokens):
    """Un operator ne peut pas créer d'utilisateurs ou modifier les paramètres généraux (403)."""
    headers = {"Authorization": f"Bearer {auth_tokens['operator']}"}
    resp = api_client.post("/api/v1/users", json={"username": "hacker", "password": "abc", "role": "admin"}, headers=headers)
    assert resp.status_code == 403


def test_operator_and_admin_cannot_activate_live_config_via_api(api_client, auth_tokens):
    """Garde-fous : aucune API ne permet d'activer live-config et l'apply réel est verrouillé fail-closed."""
    for role in ("operator", "admin"):
        headers = {"Authorization": f"Bearer {auth_tokens[role]}"}
        resp = api_client.post(
            "/api/v1/device/CMACADLANET1/exec",
            json={"commands": "hostname CFAO-NEW", "dry_run": False},
            headers=headers,
        )
        # Soit 404 si équipement non trouvé, soit réponse verrouillée / refusée
        if resp.status_code == 200:
            data = resp.json()
            assert data.get("status") in ("refused", "failed")
            assert data.get("refused_code") == "LIVE_CONFIG_APPLY_LOCKED" or "refused" in data.get("status", "")
        else:
            assert resp.status_code in (400, 403, 404, 422)
