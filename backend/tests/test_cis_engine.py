"""
Unit tests for CIS engine using real (anonymized) CFAO fixtures.
"""

import pytest
from pathlib import Path

from naica.analyze.cis_engine import analyze_device_config, RULES
from naica.database import db

FIXTURES = Path(__file__).parent / "fixtures"


def _load_fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_bad_core_switch_has_many_findings():
    """config_cmasodlanet2.txt should trigger several CRITIQUE + HAUTE rules."""
    db.init_db()
    dev_id = db.upsert_device({"hostname": "FIXTURE_BAD", "ip": "10.0.0.99", "site": "Test", "role": "core"})
    cfg = _load_fixture("config_cmasodlanet2.txt")
    res = analyze_device_config(dev_id, cfg, "12.2(35)SE5")

    assert res["score"] < 60, f"Expected low score for bad fixture, got {res['score']}"
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "CIS-1.5.2" in rule_ids or "CIS-3.2.1" in rule_ids  # telnet or public community
    assert "CIS-1.1.2" in rule_ids or "CIS-1.3.1" in rule_ids  # enable or http


def test_good_poe_switch_high_score():
    dev_id = db.upsert_device({"hostname": "FIXTURE_GOOD", "ip": "10.0.0.98", "site": "Test", "role": "poe"})
    cfg = _load_fixture("config_cm0401poe04.txt")
    res = analyze_device_config(dev_id, cfg, "15.2(7)E2")
    assert res["score"] >= 75, f"Good fixture should score high, got {res['score']}"


def test_mixed_switch():
    dev_id = db.upsert_device({"hostname": "FIXTURE_MIX", "ip": "10.0.0.97", "site": "Test", "role": "distribution"})
    cfg = _load_fixture("config_cmasodlanet3.txt")
    res = analyze_device_config(dev_id, cfg, "15.2")
    # v3 : « transport input telnet ssh » est désormais détecté (faux négatif historique : l'ancien évaluateur
    # répondait PASS dès que « ssh » figurait dans la ligne) — le score de cette fixture baisse de 12 points (≈ 42 → 27).
    assert "CIS-1.5.2" in {f["rule_id"] for f in res["findings"]}
    assert 15 < res["score"] < 85


def test_all_rules_have_implementations():
    from naica.analyze.cis_engine import RULE_FUNCS
    for rid in RULES:
        assert rid in RULE_FUNCS, f"Missing implementation for rule {rid}"


# --- Non-régression : ancrage des motifs ligne à ligne (re.MULTILINE) ---------
# Bug corrigé le 21/07/2026 : _has_line() cherchait sans re.MULTILINE, donc « ^ »
# ne correspondait qu'au tout début du fichier. Conséquences constatées en
# production : les bonnes pratiques présentes n'étaient jamais reconnues (fausses
# non-conformités persistantes malgré la correction de l'équipement) et les
# mauvaises pratiques n'étaient jamais détectées (fausses conformités).

_CFG = """!
version 15.2
service password-encryption
!
hostname SW-TEST
!
enable secret 9 $9$abcdefghijklmnop
!
ip http server
!
end
"""


def test_bonne_pratique_presente_est_reconnue():
    """Une ligne présente au milieu de la config doit être détectée."""
    from naica.analyze.cis_engine import (
        check_enable_secret_only,
        check_password_encryption_service,
    )
    assert check_enable_secret_only(_CFG)[0] is True
    assert check_password_encryption_service(_CFG)[0] is True


def test_mauvaise_pratique_presente_est_detectee():
    """Le sens inverse : un service exposé ne doit jamais passer pour conforme."""
    from naica.analyze.cis_engine import check_http_disabled
    compliant, justification, _ = check_http_disabled(_CFG)
    assert compliant is False, "ip http server présent doit être non conforme"
    assert "HTTP" in justification


def test_has_line_ancre_bien_chaque_ligne():
    """Garde-fou direct sur l'utilitaire fautif."""
    from naica.analyze.cis_engine import _has_line
    assert _has_line(_CFG, r"^enable secret ") is True
    assert _has_line(_CFG, r"^service password-encryption") is True
    assert _has_line(_CFG, r"^no cdp run") is False  # absent : ne doit pas matcher
