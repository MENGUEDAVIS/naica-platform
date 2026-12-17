"""Live delivery validation: guards, audit, no configuration leak. The real transport is replaced by a fake in these tests."""
import copy
import pytest

from naica.database import db
from naica.notify import live_check as lc
from naica.notify.validation import channel_report

SETTINGS = {"notifications": {"mail": {"smtp_host": "smtp.invalid", "smtp_port": 25, "from_addr": "NAICA <naica@example.invalid>",
                                       "recipients_critical": ["a@example.invalid", "b@example.invalid", "c@example.invalid"]}},
            "deployment": {"external_effects": {"notifications_live": False}}}


class Fake:
    def __init__(self, ok=True): self.calls, self.ok = [], ok
    def __call__(self, subject, body, recipients, settings):
        self.calls.append((subject, list(recipients), copy.deepcopy(settings)))
        return self.ok


@pytest.fixture
def audit_rows(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "lc.db")
    db.init_db()
    def rows():
        with db.get_conn() as c:
            return [dict(r) for r in c.execute("SELECT channel, recipient, status, event_type, subject FROM notification_audit_log")]
    return rows


def test_refuses_without_the_exact_confirmation(audit_rows):
    f = Fake()
    for bad in (None, True, "yes", "confirm_live_send", ""):
        with pytest.raises(lc.LiveCheckRefused, match="confirmation_required"):
            lc.send_live_test_mail(SETTINGS, recipient="naica@example.invalid", confirm=bad, sender=f)
    assert f.calls == [] and audit_rows() == []


@pytest.mark.parametrize("recipient", [["a@example.invalid"], "a@example.invalid, b@example.invalid", "a@example.invalid;b@example.invalid",
                                       "a@example.invalid b@example.invalid", "Name <a@example.invalid>", "", None, "no-at-sign", 42])
def test_refuses_anything_but_exactly_one_plain_address(recipient, audit_rows):
    f = Fake()
    with pytest.raises(lc.LiveCheckRefused, match="exactly_one_recipient_required"):
        lc.send_live_test_mail(SETTINGS, recipient=recipient, confirm=lc.CONFIRM, sender=f)
    assert f.calls == [] and audit_rows() == []


def test_sends_exactly_one_labelled_message_to_one_recipient_and_audits_it(audit_rows):
    f = Fake()
    out = lc.send_live_test_mail(SETTINGS, recipient=" naica@example.invalid ", confirm=lc.CONFIRM, sender=f)
    assert out == {"channel": "email", "status": "SENT", "recipient_count": 1, "error": None, "audited": True}
    assert len(f.calls) == 1 and f.calls[0][1] == ["naica@example.invalid"]            # never the configured critical list
    assert f.calls[0][0].startswith("[NAICA TEST]")
    [row] = audit_rows()
    assert (row["channel"], row["status"], row["event_type"], row["recipient"]) == ("mail", "SENT", "LiveValidation", "naica@example.invalid")


def test_the_live_flag_exists_only_on_the_in_memory_copy(audit_rows):
    f, original = Fake(), copy.deepcopy(SETTINGS)
    lc.send_live_test_mail(SETTINGS, recipient="naica@example.invalid", confirm=lc.CONFIRM, sender=f)
    assert f.calls[0][2]["deployment"]["external_effects"]["notifications_live"] is True      # what the sender saw
    assert SETTINGS == original and SETTINGS["deployment"]["external_effects"]["notifications_live"] is False   # what the app keeps


def test_a_failed_or_raising_send_is_recorded_as_failed_never_as_sent(audit_rows):
    lc.send_live_test_mail(SETTINGS, recipient="naica@example.invalid", confirm=lc.CONFIRM, sender=Fake(ok=False))
    def boom(*a, **k): raise OSError("relay down")
    out = lc.send_live_test_mail(SETTINGS, recipient="naica@example.invalid", confirm=lc.CONFIRM, sender=boom)
    assert out["status"] == "FAILED" and "OSError" in out["error"] and "relay down" not in out["error"]
    assert [r["status"] for r in audit_rows()] == ["FAILED", "FAILED"]


def test_channel_report_turns_live_ok_then_live_failed_from_the_audit_evidence(audit_rows):
    with db.get_conn() as c:
        assert channel_report(c, SETTINGS)["channels"]["email"]["status"] == "NOT_VALIDATED"
    lc.send_live_test_mail(SETTINGS, recipient="naica@example.invalid", confirm=lc.CONFIRM, sender=Fake(), now=__import__("datetime").datetime(2026, 11, 17, 9, 0, 0))
    with db.get_conn() as c:
        rep = channel_report(c, SETTINGS)
        assert rep["channels"]["email"]["status"] == "LIVE_OK" and rep["live_validation"] == "PARTIAL"
    lc.send_live_test_mail(SETTINGS, recipient="naica@example.invalid", confirm=lc.CONFIRM, sender=Fake(ok=False), now=__import__("datetime").datetime(2026, 11, 17, 10, 0, 0))
    with db.get_conn() as c:
        assert channel_report(c, SETTINGS)["channels"]["email"]["status"] == "LIVE_FAILED"


def test_handshake_and_probe_never_send_data(monkeypatch):
    seen = []
    class S:
        esmtp_features = {"starttls": "", "auth": "LOGIN", "size": "100"}
        def __init__(self, *a, **k): seen.append("connect")
        def ehlo(self): seen.append("ehlo"); return 250, b"x"
        def noop(self): seen.append("noop"); return 250, b"x"
        def mail(self, s): seen.append("mail"); return 250, b"ok"
        def rcpt(self, r): seen.append("rcpt"); return 250, b"ok"
        def rset(self): seen.append("rset")
        def quit(self): seen.append("quit")
        def sendmail(self, *a, **k): seen.append("DATA"); raise AssertionError("DATA must never be sent")
        def data(self, *a, **k): seen.append("DATA"); raise AssertionError("DATA must never be sent")
    monkeypatch.setattr(lc.smtplib, "SMTP", S)
    h = lc.smtp_handshake(SETTINGS)
    p = lc.relay_probe(SETTINGS, "a@example.invalid")
    assert h["reachable"] and h["starttls"] and h["auth_advertised"] and p == {"mail_from": 250, "rcpt_to": 250, "delivered": False}
    assert "DATA" not in seen and "mail" in seen and seen.count("rset") == 1
