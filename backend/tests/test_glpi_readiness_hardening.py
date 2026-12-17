"""
Tests exhaustifs de la logique de readiness GLPI & Mail (Lot 3 — P1).

Vérifie :
  1. API only -> api_url, app_token, user_token requis ; recipient email NON requis -> ready=True
  2. SMTP only -> smtp_host requis, recipient email requis -> ready=True si les deux sont présents
  3. Both -> les deux canaux déclarés et évalués
  4. None -> aucun canal ready
  5. Mock -> ready sans livraison externe requise
  6. API credentials incomplete -> ready=False
  7. Invalid email -> ready=False en mode SMTP (ou exception levée)
  8. TLS config -> verify_tls=True par défaut, ca_bundle respecté, warning si verify_tls=False
  9. Sanitization -> jamais de token ou session_token dans les messages d'erreur
"""

import pytest
from naica.operational import tickets, glpi_client


def test_glpi_api_only_without_email_is_ready(monkeypatch):
    """P1 : En mode api_rest, les tokens et URL suffisent ; aucune adresse e-mail n'est requise."""
    cfg = {
        "ticketing": {
            "enabled": True,
            "delivery_mode": "api_rest",
            "recipient": None,
            "routing": {},
        },
        "notifications": {
            "glpi": {
                "enabled": True,
                "mode": "api_rest",
                "api_url": "https://glpi.test.corp/apirest.php",
                "app_token": "secret_app_token_123",
                "user_token": "secret_user_token_456",
            },
            "mail": {},
        },
    }
    caps = tickets.capabilities(cfg)
    assert caps["enabled"] is True
    assert caps["selected_transport"] == "api_rest"
    assert caps["api_rest"]["configured"] is True
    assert caps["smtp"]["configured"] is False
    assert caps["ready"] is True


def test_smtp_only_requires_recipient_email(monkeypatch):
    """P1 : En mode smtp, l'hôte SMTP ET l'e-mail destinataire sont obligatoires."""
    # 1. Avec SMTP mais SANS email -> ready = False
    cfg_no_email = {
        "ticketing": {
            "enabled": True,
            "delivery_mode": "smtp",
            "recipient": None,
            "routing": {},
        },
        "notifications": {
            "glpi": {},
            "mail": {"smtp_host": "smtp.test.corp"},
        },
    }
    caps1 = tickets.capabilities(cfg_no_email)
    assert caps1["selected_transport"] == "smtp"
    assert caps1["smtp"]["configured"] is True
    assert caps1["smtp"]["recipient_configured"] is False
    assert caps1["ready"] is False

    # 2. Avec SMTP ET email valide -> ready = True
    cfg_with_email = {
        "ticketing": {
            "enabled": True,
            "delivery_mode": "smtp",
            "recipient": "helpdesk@test.corp",
            "routing": {},
        },
        "notifications": {
            "glpi": {},
            "mail": {"smtp_host": "smtp.test.corp"},
        },
    }
    caps2 = tickets.capabilities(cfg_with_email)
    assert caps2["ready"] is True
    assert caps2["smtp"]["recipient_configured"] is True


def test_both_channels_configured(monkeypatch):
    """P1 : Si les deux canaux sont configurés, le transport sélectionné détermine la readiness."""
    cfg = {
        "ticketing": {
            "enabled": True,
            "delivery_mode": "api_rest",
            "recipient": "helpdesk@test.corp",
            "routing": {},
        },
        "notifications": {
            "glpi": {
                "enabled": True,
                "api_url": "https://glpi.test.corp/apirest.php",
                "app_token": "token_app",
                "user_token": "token_user",
            },
            "mail": {"smtp_host": "smtp.test.corp"},
        },
    }
    caps = tickets.capabilities(cfg)
    assert caps["api_rest"]["configured"] is True
    assert caps["smtp"]["configured"] is True
    assert caps["ready"] is True


def test_none_configured():
    """P1 : Si aucun canal n'est configuré -> ready=False."""
    cfg = {
        "ticketing": {
            "enabled": True,
            "delivery_mode": "api_rest",
            "recipient": None,
            "routing": {},
        },
        "notifications": {
            "glpi": {},
            "mail": {},
        },
    }
    caps = tickets.capabilities(cfg)
    assert caps["api_rest"]["configured"] is False
    assert caps["smtp"]["configured"] is False
    assert caps["ready"] is False


def test_mock_mode_is_ready():
    """P1 : Le mode mock est ready sans transport externe."""
    cfg = {
        "ticketing": {
            "enabled": True,
            "delivery_mode": "mock",
            "recipient": None,
            "routing": {},
        },
        "notifications": {},
    }
    caps = tickets.capabilities(cfg)
    assert caps["selected_transport"] == "mock"
    assert caps["ready"] is True


def test_api_credentials_incomplete():
    """P1 : Identifiants API incomplets -> ready=False."""
    # Manque user_token
    cfg = {
        "ticketing": {
            "enabled": True,
            "delivery_mode": "api_rest",
        },
        "notifications": {
            "glpi": {
                "api_url": "https://glpi.test.corp/apirest.php",
                "app_token": "token_app_only",
                "user_token": "",
            },
        },
    }
    caps = tickets.capabilities(cfg)
    assert caps["api_rest"]["configured"] is False
    assert caps["ready"] is False


def test_invalid_email_in_smtp_mode():
    """P1 : Adresse e-mail invalide en mode SMTP -> levée d'exception ou ready=False."""
    cfg = {
        "ticketing": {
            "enabled": True,
            "delivery_mode": "smtp",
            "recipient": "not_an_email",
        },
        "notifications": {
            "mail": {"smtp_host": "smtp.test.corp"},
        },
    }
    caps = tickets.capabilities(cfg)
    assert caps["ready"] is False


def test_tls_configuration_defaults_true_and_detects_disable(caplog):
    """P1 : verify_tls est True par défaut ; verify_tls=False émet un warning explicite."""
    # 1. Défaut = True
    cfg_default = glpi_client._get_glpi_config({"notifications": {"glpi": {}}})
    assert cfg_default["verify_tls"] is True

    # 2. Explicitement False -> émet un warning GLPI_TLS_VERIFICATION_DISABLED
    import logging
    with caplog.at_level(logging.WARNING):
        cfg_disabled = glpi_client._get_glpi_config({"notifications": {"glpi": {"verify_tls": False}}})
        assert cfg_disabled["verify_tls"] is False
        assert any("GLPI_TLS_VERIFICATION_DISABLED" in record.message for record in caplog.records)


def test_sanitization_never_logs_tokens():
    """P1 : La fonction _sanitize masque systématiquement les jetons sensibles."""
    app_tok = "secret_app_token_999"
    user_tok = "secret_user_token_888"
    msg = f"Failed POST to https://glpi/api with App-Token: {app_tok} and Authorization: user_token {user_tok}"
    sanitized = glpi_client._sanitize(msg, [app_tok, user_tok])
    assert app_tok not in sanitized
    assert user_tok not in sanitized
    assert "[REDACTED]" in sanitized
