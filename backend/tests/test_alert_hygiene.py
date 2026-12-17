"""Tests unitaires — règle 3 cycles consécutifs ICMP packet loss et rétention par type d'alerte."""

from datetime import datetime, timedelta
import sqlite3
from unittest.mock import patch

import pytest

from naica.collect import ping_checker
from naica.database import db
from naica.retention import ALERT_RETENTION_POLICY, apply_alert_retention


@pytest.fixture
def temp_sqlite_db(tmp_path, monkeypatch):
    db_file = tmp_path / "alert_hygiene_test.db"
    monkeypatch.delenv("NAICA_DB_BACKEND", raising=False)
    monkeypatch.delenv("NAICA_PG_URL", raising=False)
    monkeypatch.setattr(db, "DB_PATH", db_file)
    db.init_db()
    ping_checker.reset_icmp_loss_streaks()
    return db_file


def test_icmp_packet_loss_requires_three_consecutive_cycles(temp_sqlite_db):
    dev_id = db.upsert_device({"hostname": "SW-TEST-01", "ip": "192.0.2.10", "site": "Site-Test", "role": "access"})
    assert dev_id

    # Cycle 1 & Cycle 2 avec 25 % de perte -> AUCUNE alerte créée
    with patch.object(ping_checker, "ping_ip", return_value={"up": True, "latency_ms": 12.0, "loss_pct": 25.0}):
        ping_checker.ping_all_devices(max_workers=1)
        ping_checker.ping_all_devices(max_workers=1)

    with db.get_conn() as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM alerts WHERE alert_type = 'icmp_packet_loss'").fetchone()[0]
    assert cnt == 0

    # Un cycle propre (0 % perte) remet le compteur à 0
    with patch.object(ping_checker, "ping_ip", return_value={"up": True, "latency_ms": 5.0, "loss_pct": 0.0}):
        ping_checker.ping_all_devices(max_workers=1)

    # Nouveau pic isolé (2 cycles) -> toujours 0 alerte
    with patch.object(ping_checker, "ping_ip", return_value={"up": True, "latency_ms": 14.0, "loss_pct": 50.0}):
        ping_checker.ping_all_devices(max_workers=1)
        ping_checker.ping_all_devices(max_workers=1)

    with db.get_conn() as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM alerts WHERE alert_type = 'icmp_packet_loss'").fetchone()[0]
    assert cnt == 0

    # 3e cycle consécutif de perte -> alerte créée (CRITIQUE car >= 50 %)
    with patch.object(ping_checker, "ping_ip", return_value={"up": True, "latency_ms": 18.0, "loss_pct": 50.0}):
        ping_checker.ping_all_devices(max_workers=1)

    with db.get_conn() as conn:
        rows = conn.execute("SELECT severity, description FROM alerts WHERE alert_type = 'icmp_packet_loss'").fetchall()
    assert len(rows) == 1
    assert rows[0]["severity"] == "CRITIQUE"
    assert "3 cycles consécutifs" in rows[0]["description"]


def test_alert_retention_policy_auto_acks_noise_and_preserves_structural(temp_sqlite_db):
    now = datetime(2026, 12, 2, 12, 0, 0)
    old_3d = (now - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S")
    old_10d = (now - timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")
    old_40d = (now - timedelta(days=40)).strftime("%Y-%m-%d %H:%M:%S")

    d_up = db.upsert_device({"hostname": "SW-UP", "ip": "192.0.2.20", "site": "Site-A", "role": "access"})
    d_ret = db.upsert_device({"hostname": "SRV-RET", "ip": "192.0.2.21", "site": "Site-A", "role": "retired"})
    db.set_device_ping_result("SW-UP", True, 2.0)

    with db.get_conn() as conn:
        # Bruit à auto-acquitter
        conn.execute(
            "INSERT INTO alerts (created_at, device_id, alert_type, severity, title, is_acked) VALUES (?, ?, 'icmp_packet_loss', 'HAUTE', 'Pic ICMP', 0)",
            (old_3d, d_up),
        )
        conn.execute(
            "INSERT INTO alerts (created_at, device_id, alert_type, severity, title, is_acked) VALUES (?, ?, 'cve', 'CRITIQUE', 'Vieille CVE', 0)",
            (old_10d, d_up),
        )
        conn.execute(
            "INSERT INTO alerts (created_at, device_id, alert_type, severity, title, is_acked) VALUES (?, ?, 'device_down', 'HAUTE', 'Switch revenu', 0)",
            (old_3d, d_up),
        )
        conn.execute(
            "INSERT INTO alerts (created_at, device_id, alert_type, severity, title, is_acked) VALUES (?, ?, 'auth_failed', 'HAUTE', 'Serveur retiré', 0)",
            (old_3d, d_ret),
        )
        # Ancienne alerte ICMP déjà acquittée (> 30j) -> doit être purgée
        conn.execute(
            "INSERT INTO alerts (created_at, device_id, alert_type, severity, title, is_acked, acked_at) VALUES (?, ?, 'icmp_packet_loss', 'HAUTE', 'Ancien pic', 1, ?)",
            (old_40d, d_up, old_40d),
        )
        # Alerte structurelle critique -> NE DOIT JAMAIS être auto-acquittée
        conn.execute(
            "INSERT INTO alerts (created_at, device_id, alert_type, severity, title, is_acked) VALUES (?, ?, 'stp_root_mismatch', 'CRITIQUE', 'PoE Root Bridge', 0)",
            (old_40d, d_up),
        )
        conn.execute(
            "INSERT INTO alerts (created_at, device_id, alert_type, severity, title, is_acked) VALUES (?, ?, 'link_hardware_degradation', 'CRITIQUE', 'CRC', 0)",
            (old_40d, d_up),
        )
        conn.commit()

        res = apply_alert_retention(conn, now=now)
        assert res["acked"] == 4
        assert res["purged"] == 1

        remaining = conn.execute(
            "SELECT alert_type FROM alerts WHERE COALESCE(is_acked, 0) = 0 ORDER BY alert_type"
        ).fetchall()
        assert [r[0] for r in remaining] == ["link_hardware_degradation", "stp_root_mismatch"]

    assert ALERT_RETENTION_POLICY["stp_root_mismatch"]["auto_ack_hours"] is None
    assert ALERT_RETENTION_POLICY["icmp_packet_loss"]["auto_ack_hours"] == 24
