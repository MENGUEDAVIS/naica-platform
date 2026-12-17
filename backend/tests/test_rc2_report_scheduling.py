"""RC2 Reporting Scheduling : envoi planifié des rapports par public (aucun SMTP réel, aucune base de production)."""

from datetime import datetime

import pytest

from naica.notify import mail_notifier
from naica.reports import audiences as A
from naica.reports import scheduled as SCH
from naica.reports import structured as S
from naica.reports import weekly_activity as wa
from tests.test_rc2_reporting import add_alert, add_device, add_incident, fake_sa, reports_tmp, stub_assurance  # noqa: F401

GOOD = ["noc@example.test"]
OK_AI = "Le périmètre compte 1 incident actif et 1 alerte ouverte."


def cfg(**aud):
    """Configuration de test : `aud` = {config_key: {...}}. Rien n'est actif sans `enabled: True`."""
    return {"reports": {"scheduled_audiences": aud},
            "notifications": {"mail": {"from_addr": "naica@example.test", "recipients_weekly": ["legacy@example.test"],
                                       "recipients_daily": ["legacy@example.test"], "recipients_critical": ["legacy@example.test"]}}}


def on(**over):
    return {"enabled": True, "recipients": list(GOOD), "include_ai": False, **over}


_year = [2040]


def clock():
    """Un lundi distinct par test : l'état de doublon est persisté dans la base de session partagée."""
    _year[0] += 1
    d = datetime(_year[0], 1, 1)
    return d.replace(day=1 + (7 - d.weekday()) % 7, hour=8)


@pytest.fixture
def smtp(monkeypatch):
    calls = []
    state = {"results": []}

    def fake(subject, body, recipients, settings, attachments=None):
        calls.append({"subject": subject, "body": body, "recipients": list(recipients), "attachments": attachments})
        return state["results"].pop(0) if state["results"] else True

    monkeypatch.setattr(mail_notifier, "_send_smtp", fake)
    monkeypatch.setattr(mail_notifier, "open_glpi_ticket_for_report",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("aucun ticket GLPI pour un rapport par public")))
    fake.calls, fake.state = calls, state
    return fake


@pytest.fixture
def scope(stub_assurance):
    site = f"SCH-{len(S._rows('SELECT 1 FROM devices'))}"
    add_device(f"{site.lower()}-sw", site)
    return site


# ------------------------------------------------------------------ défauts sûrs

def test_everything_is_disabled_by_default_and_plans_nothing():
    assert SCH.plan_audience_jobs({}) == []
    assert not any(c["enabled"] for c in SCH.audience_schedule_config({}).values())
    assert SCH.run_scheduled_audience_reports(settings={}) == []
    # `enabled: "true"` / 1 / "yes" n'active pas : seul le booléen true
    assert not SCH.audience_schedule_config({"reports": {"scheduled_audiences": {"operator": {"enabled": "true"}}}})["OPERATOR"]["enabled"]


def test_shipped_example_config_is_disabled():
    import yaml
    from pathlib import Path
    ex = yaml.safe_load((Path(__file__).parent.parent / "config" / "settings.example.yaml").read_text(encoding="utf-8"))
    assert SCH.plan_audience_jobs(ex) == []
    assert all(r["recipient_count"] == 0 and not r["enabled"] for r in SCH.audience_schedule_status(ex))


def test_default_cadences_and_plan():
    plan = {j["audience"]: j["period"] for j in SCH.plan_audience_jobs(cfg(
        operator=on(), it_manager=on(), management=on(), auditor=on()))}
    assert plan == {"OPERATOR": "weekly", "IT_MANAGER": "weekly", "MANAGEMENT": "monthly", "AUDITOR": "monthly"}
    only_one = SCH.plan_audience_jobs(cfg(management=on(schedule="daily")))
    assert [(j["audience"], j["period"]) for j in only_one] == [("MANAGEMENT", "daily")]


# ------------------------------------------------------------------ un test par public

@pytest.mark.parametrize("key, audience, marker", [
    ("operator", "OPERATOR", "Prochaines actions"),
    ("it_manager", "IT_MANAGER", "Santé de la flotte"),
    ("management", "MANAGEMENT", "Sites nécessitant une attention"),
    ("auditor", "AUDITOR", "Provenance du rapport"),
])
def test_scheduled_report_per_audience_sends_the_audience_report(key, audience, marker, smtp, scope, reports_tmp):
    r = SCH.run_audience_report(audience, now=clock(), settings=cfg(**{key: on(sites=[scope])}))
    assert r["status"] == SCH.SENT, r
    assert len(smtp.calls) == 1
    call = smtp.calls[0]
    assert call["recipients"] == GOOD and "legacy@example.test" not in call["recipients"]
    name, payload, subtype = call["attachments"][0]
    assert marker in (reports_tmp / name).read_text(encoding="utf-8") if subtype == "html" else True
    assert A.AUDIENCE_SLUGS[audience] in name
    assert A.AUDIENCE_LABELS[audience] in call["subject"]
    assert "Données arrêtées" in call["body"] and scope in call["body"]
    assert "aucune clôture GLPI" in call["body"]


def test_scheduled_pipeline_is_the_manual_pipeline(smtp, scope, reports_tmp, monkeypatch):
    seen = {}
    real_build, real_save = A.build_audience_report, A.save_audience_report

    def build_spy(*a, **k):
        seen["build"] = (a, k)
        seen["data"] = real_build(*a, **k)
        return seen["data"]

    def save_spy(*a, **k):
        seen["save_data"] = k.get("data")
        return real_save(*a, **k)

    monkeypatch.setattr(A, "build_audience_report", build_spy)
    monkeypatch.setattr(A, "save_audience_report", save_spy)
    r = SCH.run_audience_report("AUDITOR", period_key="weekly", now=clock(), settings=cfg(auditor=on(sites=[scope], format="html", schedule="weekly")))
    assert r["status"] == SCH.SENT
    assert seen["save_data"] is seen["data"]                  # le fichier envoyé est CELUI de la projection construite
    assert seen["build"][1]["sites"] == [scope] and seen["build"][1]["include_ai"] is False
    d = seen["data"]
    manual = A.project(S.build_structured_report("weekly", sites=[scope]), "AUDITOR")
    assert d["sections"].keys() == manual["sections"].keys() and d["section_order"] == manual["section_order"]
    assert d["provenance"]["scope"] == manual["provenance"]["scope"]
    assert d["provenance"]["known_limitations"] == manual["provenance"]["known_limitations"]
    assert d["provenance"]["data_cutoff"] and d["trends"]["status"] == manual["trends"]["status"]


# ------------------------------------------------------------------ désactivé / destinataires

def test_disabled_audience_sends_nothing(smtp, scope):
    r = SCH.run_scheduled_audience_reports(settings=cfg(operator={"enabled": False, "recipients": GOOD}), now=clock())
    assert r == [] and smtp.calls == []
    assert SCH.run_audience_report("OPERATOR", now=clock(), settings=cfg(operator={"enabled": False}))["status"] == SCH.DISABLED
    assert smtp.calls == []


def test_missing_recipient_fails_safe_and_is_audited(smtp, scope):
    c = clock()
    # destinataires historiques et expéditeur configurés : aucun repli autorisé
    r = SCH.run_audience_report("MANAGEMENT", now=c, settings=cfg(management={"enabled": True}))
    assert r["status"] == SCH.CONFIG_ERROR and "destinataire" in r["detail"]
    assert smtp.calls == []
    row = [x for x in SCH.list_runs(20) if x["audience"] == "MANAGEMENT" and x["period_stamp"] == SCH.period_stamp("monthly", c)][0]
    assert row["status"] == SCH.CONFIG_ERROR
    # adresses invalides ignorées => toujours aucune
    assert SCH.run_audience_report("MANAGEMENT", now=c, settings=cfg(management=on(recipients=["pas-une-adresse", ""])))["status"] == SCH.CONFIG_ERROR
    assert smtp.calls == []


def test_generic_group_fallback_is_explicit_only(smtp, scope, reports_tmp):
    s = cfg(operator={"enabled": True})
    s["reports"]["scheduled_audience_defaults"] = {"recipients": ["groupe@example.test"]}
    r = SCH.run_audience_report("OPERATOR", now=clock(), settings=s)
    assert r["status"] == SCH.SENT and smtp.calls[0]["recipients"] == ["groupe@example.test"]
    assert SCH.audience_schedule_status(s)[0]["recipients_source"] == "generic"
    # aucune adresse n'apparaît dans la vue d'état exposée à l'UI
    assert "example.test" not in str(SCH.audience_schedule_status(s))


def test_site_scoped_report_contains_only_that_site(smtp, scope, reports_tmp):
    other = scope + "-AUTRE"
    add_device(other.lower() + "-sw", other)
    r = SCH.run_audience_report("IT_MANAGER", now=clock(), settings=cfg(it_manager=on(sites=[scope], format="html")))
    html = (reports_tmp / r["file"]).read_text(encoding="utf-8")
    assert scope in html and other not in html and "sites sélectionnés" in html.lower()


# ------------------------------------------------------------------ IA

def test_ai_off_never_calls_the_model(smtp, scope, reports_tmp):
    def boom(prompt):
        raise AssertionError("modèle appelé alors que include_ai=false")
    r = SCH.run_audience_report("OPERATOR", now=clock(), llm=boom, settings=cfg(operator=on(include_ai=False, format="html")))
    assert r["status"] == SCH.SENT and r["ai_generated"] is False
    assert "Aucune synthèse IA" in smtp.calls[0]["body"]


def test_ai_on_keeps_the_mandatory_label(smtp, stub_assurance, reports_tmp):
    site = "SCH-AI"
    add_device("sch-ai-sw", site)
    add_incident("INC-SCH-AI", 9301, site)
    add_alert("ALT-SCH-AI", site)
    r = SCH.run_audience_report("IT_MANAGER", now=clock(), llm=lambda p: OK_AI,
                                settings=cfg(it_manager=on(include_ai=True, sites=[site], format="html")))
    assert r["status"] == SCH.SENT and r["ai_generated"] is True
    label = "Analyse générée par IA — informative, non autoritaire"
    assert label in (reports_tmp / r["file"]).read_text(encoding="utf-8") and label in smtp.calls[0]["body"]


@pytest.mark.parametrize("llm", [lambda p: (_ for _ in ()).throw(RuntimeError("modèle HS")), lambda p: None,
                                 lambda p: "Il y a 99 incidents."])
def test_ai_failure_never_blocks_delivery(llm, smtp, scope, reports_tmp):
    r = SCH.run_audience_report("MANAGEMENT", now=clock(), llm=llm, settings=cfg(management=on(include_ai=True, sites=[scope])))
    assert r["status"] == SCH.SENT and r["ai_generated"] is False and len(smtp.calls) == 1
    assert "Analyse générée par IA" not in smtp.calls[0]["body"]


# ------------------------------------------------------------------ pannes

def test_smtp_failure_is_recorded_and_other_audiences_still_run(smtp, scope, reports_tmp):
    smtp.state["results"] = [False]                                  # le 1er envoi échoue, les suivants passent
    s = cfg(operator=on(schedule="weekly", sites=[scope]), it_manager=on(schedule="weekly", sites=[scope]))
    res = SCH.run_scheduled_audience_reports("weekly", now=clock(), settings=s)
    assert [r["status"] for r in res] == [SCH.FAILED, SCH.SENT] and len(smtp.calls) == 2
    assert "SMTP" in res[0]["detail"]


def test_exception_in_one_audience_does_not_stop_the_others(smtp, scope, reports_tmp, monkeypatch):
    real = A.build_audience_report

    def flaky(aud, *a, **k):
        if aud == "OPERATOR":
            raise RuntimeError("table illisible")
        return real(aud, *a, **k)

    monkeypatch.setattr(A, "build_audience_report", flaky)
    s = cfg(operator=on(sites=[scope]), it_manager=on(sites=[scope]))
    res = {r["audience"]: r for r in SCH.run_scheduled_audience_reports("weekly", now=clock(), settings=s)}
    assert res["OPERATOR"]["status"] == SCH.FAILED and "RuntimeError" in res["OPERATOR"]["detail"]
    assert res["IT_MANAGER"]["status"] == SCH.SENT and len(smtp.calls) == 1


def test_pdf_failure_falls_back_to_html_and_still_delivers(smtp, scope, reports_tmp, monkeypatch):
    import naica.reports.renderer as R
    monkeypatch.setattr(R, "render_weekly_pdf", lambda html: None)
    r = SCH.run_audience_report("AUDITOR", now=clock(), settings=cfg(auditor=on(sites=[scope], format="pdf")))
    assert r["status"] == SCH.SENT and r["pdf_fallback"] is True
    assert smtp.calls[0]["attachments"][0][2] == "html" and "PDF indisponible" in smtp.calls[0]["body"]


# ------------------------------------------------------------------ doublons / redémarrage

def test_same_job_twice_in_a_period_sends_once(smtp, scope, reports_tmp):
    s, c = cfg(operator=on(sites=[scope])), clock()
    assert SCH.run_audience_report("OPERATOR", now=c, settings=s)["status"] == SCH.SENT
    again = SCH.run_audience_report("OPERATOR", now=c.replace(hour=9), settings=s)      # « redémarrage » : état relu en base
    assert again["status"] == SCH.SKIPPED_DUPLICATE and len(smtp.calls) == 1


def test_failed_delivery_can_be_retried_but_success_cannot_repeat(smtp, scope, reports_tmp):
    s, c = cfg(operator=on(sites=[scope])), clock()
    smtp.state["results"] = [False]
    assert SCH.run_audience_report("OPERATOR", now=c, settings=s)["status"] == SCH.FAILED
    assert SCH.run_audience_report("OPERATOR", now=c, settings=s)["status"] == SCH.SENT
    assert SCH.run_audience_report("OPERATOR", now=c, settings=s)["status"] == SCH.SKIPPED_DUPLICATE
    assert len(smtp.calls) == 2


def test_new_period_and_other_audiences_are_independent(smtp, scope, reports_tmp):
    s, c = cfg(operator=on(sites=[scope]), it_manager=on(sites=[scope])), clock()
    assert SCH.run_audience_report("OPERATOR", now=c, settings=s)["status"] == SCH.SENT
    assert SCH.run_audience_report("IT_MANAGER", now=c, settings=s)["status"] == SCH.SENT        # autre public, même période
    nxt = c.replace(day=c.day + 7)
    assert SCH.run_audience_report("OPERATOR", now=nxt, settings=s)["status"] == SCH.SENT        # période suivante
    assert len(smtp.calls) == 3
    assert SCH.period_stamp("weekly", c) != SCH.period_stamp("weekly", nxt)
    assert SCH.period_stamp("daily", c) == c.strftime("%Y-%m-%d") and SCH.period_stamp("monthly", c) == c.strftime("%Y-%m")


def test_disabled_audience_is_not_processed_alongside_enabled_one(smtp, scope, reports_tmp):
    s = cfg(operator=on(sites=[scope]), it_manager={"enabled": False, "recipients": GOOD})
    res = SCH.run_scheduled_audience_reports("weekly", now=clock(), settings=s)
    assert [r["audience"] for r in res] == ["OPERATOR"] and len(smtp.calls) == 1


# ------------------------------------------------------------------ historique préservé

def test_legacy_activity_report_and_glpi_path_are_untouched(monkeypatch, tmp_path):
    from naica.database import db
    db.init_db()
    monkeypatch.setattr(wa, "reports_dir", lambda period_key="weekly": tmp_path)
    sent = []
    monkeypatch.setattr(mail_notifier, "_send_smtp", lambda *a, **k: sent.append(a) or True)

    class _S:
        def raw(self):
            return {"notifications": {"mail": {"recipients_weekly": ["legacy@example.test"]}}}

    monkeypatch.setattr(mail_notifier, "load_settings", lambda: _S())
    out = mail_notifier.send_period_report("weekly", attach_pdf=False)
    assert out["ok"] is True and len(sent) == 1 and sent[0][2] == ["legacy@example.test"]
    assert wa.audience_of_report(out["file"]) is None                       # rapport d'activité, pas un rapport par public
    assert "kpis" in out["data"]                                           # même structure historique


def test_scheduler_wiring_registers_nothing_for_legacy_only_install(monkeypatch):
    import main
    called = []
    monkeypatch.setattr(SCH, "run_scheduled_audience_reports", lambda **k: called.append(k) or [])
    # job mensuel : hors du jour configuré => aucun traitement
    main.job_audience_report("MANAGEMENT", "monthly", month_day=(datetime.now().day % 28) + 1)
    assert called == []
    main.job_audience_report("MANAGEMENT", "monthly", month_day=datetime.now().day)
    assert called == [{"period_key": "monthly", "only": "MANAGEMENT"}]
    legacy_only = {"schedule": {"weekly_report_enabled": True, "daily_report_enabled": True}, "reports": {"weekly": {"enabled": True}}}
    assert SCH.plan_audience_jobs(legacy_only) == []
