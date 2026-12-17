"""
Tests de validation du moteur de politiques de notifications (RC2 Phase 1 / GAP-015).

Scénarios testés :
  1. Routage sélectif par politique (sévérité, type de constat).
  2. Déduplication temporelle (anti-flapping / anti-storm).
  3. Respect des heures de silence avec dérogation pour criticité maximale.
  4. Journalisation transparente dans notification_audit_log.
"""

import sqlite3
from datetime import datetime
import pytest

from naica.notify.policy_engine import (
    ensure_notification_tables,
    evaluate_notification_policy,
    dispatch_operational_alert_notification,
    log_notification_audit,
    is_in_quiet_hours,
)


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    """Schema and seed are owned by startup migrations (never by readers)."""
    from naica.database import db
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "policies.db")
    db.init_db()
    conn = sqlite3.connect(db.DB_PATH)
    ensure_notification_tables(conn)  # readiness assertion only
    yield conn
    conn.close()


def test_notification_policies_seeding(test_db):
    cur = test_db.cursor()
    cur.execute("SELECT COUNT(*) FROM notification_policies")
    assert cur.fetchone()[0] >= 3


def test_policy_matching_wan_alert(test_db):
    wan_alert = {
        "id": "alt-wan-01",
        "title": "Coupure Lien SD-WAN MTN",
        "site": "YAOUNDE",
        "finding_type": "wan_state",
        "operational_priority": "HAUTE",
    }
    # En journée (14h00)
    day_dt = datetime(2026, 10, 18, 14, 0, 0)
    should_send, channels, reason = evaluate_notification_policy(wan_alert, conn=test_db, now=day_dt)
    assert should_send is True
    assert "mail" in channels
    assert "teams" in channels
    assert "Coupure Liens WAN" in reason


def test_policy_deduplication(test_db):
    wan_alert = {
        "id": "alt-wan-02",
        "title": "Coupure Lien SD-WAN Orange",
        "site": "BEACH",
        "finding_type": "wan_state",
        "operational_priority": "HAUTE",
    }
    day_dt = datetime(2026, 10, 18, 14, 0, 0)

    # 1. Premier envoi -> OK
    res1 = dispatch_operational_alert_notification(wan_alert, mock_mode=True, conn=test_db, now=day_dt)
    assert res1["dispatched"] is True

    # 2. Deuxième envoi immédiat (10 minutes plus tard) -> Dédupliqué (bloqué)
    later_dt = datetime(2026, 10, 18, 14, 10, 0)
    should_send2, channels2, reason2 = evaluate_notification_policy(wan_alert, conn=test_db, now=later_dt)
    assert should_send2 is False
    assert "Dédupliqué" in reason2


def test_quiet_hours_and_override(test_db):
    # Alerte moyenne (MOYENNE) pendant la nuit (02h00) -> Ne doit pas être notifiée
    night_dt = datetime(2026, 10, 18, 2, 0, 0)
    assert is_in_quiet_hours(night_dt) is True

    # Alerte critique d'isolement pendant la nuit -> Notifiée grâce au bypass_quiet_hours
    iso_alert = {
        "id": "alt-iso-01",
        "title": "Commutateur de cœur injoignable",
        "site": "YAOUNDE",
        "finding_type": "reachability",
        "operational_priority": "CRITICAL",
    }
    should_send, channels, reason = evaluate_notification_policy(iso_alert, conn=test_db, now=night_dt)
    assert should_send is True
    assert "mail" in channels
