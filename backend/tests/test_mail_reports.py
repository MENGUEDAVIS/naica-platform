"""Envoi des rapports : un seul calcul, le fichier produit, expéditeur SMTP nu."""

from naica.database import db
from naica.reports import weekly_activity as wa
from naica.notify import mail_notifier
from naica.notify.mail_notifier import _send_smtp, send_period_report


class _Settings:
    def raw(self):
        return {
            "notifications": {
                "mail": {
                    "smtp_host": "127.0.0.1",
                    "smtp_port": 25,
                    "smtp_tls": False,
                    "from_name": "NAICA",
                    "from_addr": "naica@example.local",
                    "recipients_daily": ["ops@example.local"],
                    "recipients_weekly": ["ops@example.local"],
                    "recipients_critical": ["ops@example.local"],
                },
                "glpi": {"enabled": True, "ticket_email": "helpdesk@example.local"},
            }
        }


def _mail_cfg(**extra):
    mail = {
        "smtp_host": "127.0.0.1",
        "smtp_port": 25,
        "smtp_tls": False,
        "from_name": "NAICA",
        "from_addr": "naica@example.local",
    }
    mail.update(extra)
    # SMTP simulé : le déploiement a explicitement activé l'effet externe e-mail (sinon le profil bloque tout envoi).
    return {"notifications": {"mail": mail}, "deployment": {"external_effects": {"reports_mail": True}}}


def test_smtp_envelope_is_bare_address(monkeypatch):
    captured = {}

    class FakeSMTP:
        def __init__(self, host, port):
            captured["endpoint"] = (host, port)

        def starttls(self):
            captured["tls"] = True

        def sendmail(self, from_addr, recipients, msg):
            captured["from"] = from_addr
            captured["to"] = list(recipients)
            captured["msg"] = msg

        def quit(self):
            captured["quit"] = True

    monkeypatch.setattr(mail_notifier.smtplib, "SMTP", FakeSMTP)
    ok = _send_smtp("sujet", "corps", ["ops@example.local"], _mail_cfg())
    assert ok is True
    assert captured["endpoint"] == ("127.0.0.1", 25)
    assert captured["from"] == "naica@example.local"
    assert "NAICA <naica@example.local>" in captured["msg"]
    assert "tls" not in captured
    assert captured["quit"] is True


def test_smtp_unwraps_display_name_in_from_addr(monkeypatch):
    captured = {}

    class FakeSMTP:
        def __init__(self, host, port):
            pass

        def starttls(self):
            raise AssertionError("STARTTLS")

        def sendmail(self, from_addr, recipients, msg):
            captured["from"] = from_addr
            captured["msg"] = msg

        def quit(self):
            pass

    monkeypatch.setattr(mail_notifier.smtplib, "SMTP", FakeSMTP)
    ok = _send_smtp(
        "sujet", "corps", ["ops@example.local"],
        _mail_cfg(from_addr="NAICA <naica@example.local>"),
    )
    assert ok is True
    assert captured["from"] == "naica@example.local"
    assert captured["msg"].count("naica@example.local") >= 1
    assert "NAICA <NAICA" not in captured["msg"]


def test_smtp_refuses_to_connect_without_sender(monkeypatch):
    class Boom:
        def __init__(self, *_a, **_k):
            raise AssertionError("SMTP ne doit pas s'ouvrir")

    monkeypatch.setattr(mail_notifier.smtplib, "SMTP", Boom)
    assert _send_smtp("sujet", "corps", ["ops@example.local"], _mail_cfg(from_addr="")) is False


def test_send_period_report_builds_and_sends_one_file(monkeypatch, tmp_path):
    db.init_db()
    monkeypatch.setattr(wa, "reports_dir", lambda period_key="weekly": tmp_path)
    monkeypatch.setattr(mail_notifier, "load_settings", lambda: _Settings())

    def no_llm(_stats):
        raise AssertionError("LLM")

    monkeypatch.setattr("naica.analyze.llm_analyzer.generate_weekly_summary", no_llm)
    builds = {"n": 0}
    real_build = wa.build_activity_report

    def wrapped(**kw):
        builds["n"] += 1
        kw["include_llm_summary"] = False
        return real_build(**kw)

    monkeypatch.setattr(wa, "build_activity_report", wrapped)
    sent_mails = []

    def fake_smtp(subject, body, recipients, settings, attachments=None):
        sent_mails.append({
            "subject": subject,
            "body": body,
            "files": [a[0] for a in (attachments or [])],
        })
        return True

    monkeypatch.setattr(mail_notifier, "_send_smtp", fake_smtp)

    sent = send_period_report("daily", attach_pdf=False)
    assert builds["n"] == 1
    assert sent["ok"] is True
    assert len(list(tmp_path.glob("NAICA_rapport_*"))) == 1
    assert sent_mails[0]["files"] == [sent["file"]]
    assert "console fermée" in sent_mails[0]["body"]
    assert "hors ligne" in sent_mails[0]["body"]

    builds["n"] = 0
    again = send_period_report("daily", data=sent["data"], report_path=sent["path"])
    assert builds["n"] == 0
    assert again["ok"] is True
    assert again["file"] == sent["file"]
    assert len(list(tmp_path.glob("NAICA_rapport_*"))) == 1
    assert len(sent_mails) == 2


def test_generate_endpoint_sends_the_file_it_just_built(monkeypatch, tmp_path):
    db.init_db()
    monkeypatch.setattr(wa, "reports_dir", lambda period_key="weekly": tmp_path)
    monkeypatch.setattr(mail_notifier, "load_settings", lambda: _Settings())

    def no_llm(_stats):
        raise AssertionError("LLM")

    monkeypatch.setattr("naica.analyze.llm_analyzer.generate_weekly_summary", no_llm)
    builds = {"n": 0}
    real_build = wa.build_activity_report

    def wrapped(**kw):
        builds["n"] += 1
        kw["include_llm_summary"] = False
        return real_build(**kw)

    monkeypatch.setattr(wa, "build_activity_report", wrapped)
    smtp_calls = {"n": 0}

    def fake_smtp(*_a, **_k):
        smtp_calls["n"] += 1
        return True

    monkeypatch.setattr(mail_notifier, "_send_smtp", fake_smtp)

    from api.rest import ReportGenerateBody, reports_generate

    res = reports_generate(
        fmt="html",
        period="daily",
        create_ticket=True,
        send_email=True,
        body=ReportGenerateBody(period="daily", fmt="html", create_ticket=True, send_email=True),
        _op={"role": "operator"},
    )
    assert res["ok"] is True
    assert builds["n"] == 1
    assert smtp_calls["n"] == 2
    assert res["email"]["ok"] is True
    assert res["email"]["file"] == res["file"]
    assert res["glpi_ticket"]["ok"] is True
    assert res["glpi_ticket"]["file"] == res["file"]
    names = [p.name for p in tmp_path.glob("NAICA_rapport_*")]
    assert names == [res["file"]]
