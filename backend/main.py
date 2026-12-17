"""
NAICA v2 — Point d'entrée du backend (API JSON + planificateur).

Sert l'API REST consommée par le frontend Next.js (port 8000 par défaut) et fait
tourner les tâches planifiées (collecte, SNMP, scan CVE, rapports). L'ancienne UI
Jinja a été retirée — l'interface est désormais le frontend Next.js séparé.

Lancer :  python main.py       (depuis le dossier backend/)
Env :      NAICA_API_HOST, NAICA_API_PORT
"""

import os
import time
import threading
from datetime import datetime

import schedule

from config.loader import load_settings
from naica.database import db, init_db
from naica.collect.config_collector import ConfigCollector
from naica.collect.snmp_poller import poll_all, cleanup_old_metrics
from naica.collect.existing_apis import sync_existing_to_naica
from naica.analyze.cis_engine import run_full_analysis
from naica.analyze.cve_engine import run_cve_analysis
from naica.analyze.traffic_anomaly import run_anomaly_detection
from naica.notify.mail_notifier import send_period_report, send_weekly_report
from api.server import run_server as run_api_server

def _maybe_reindex_rag():
    try:
        cfg = load_settings().raw().get("assistant", {})
        if not cfg.get("auto_reindex_after_collect", True):
            return
        from naica.rag.indexer import rebuild_index
        n = rebuild_index()
        print(f"  Index RAG reconstruit : {n} documents")
    except Exception as e:
        print(f"  RAG reindex (graceful): {e}")


def job_collect_configs():
    print(f"[{datetime.now()}] JOB: collecte configs (auto)")
    from naica.runtime import set_collection_active
    set_collection_active(True)
    try:
        ConfigCollector().collect_all()
        _collect_fortigate_networks()
        _scan_inventory_drift()
        _scan_topology_drift()
        _discover_wifi_infrastructure()
        run_full_analysis(enrich_llm=False)
        try:
            from naica.analyze.l2_health import run_l2_health_analysis
            l2_res = run_l2_health_analysis()
            print(f"  Santé L2/STP : {l2_res['devices_checked']} équipement(s), {l2_res['alerts_raised']} alerte(s)")
            from naica.analyze.link_observability import run_link_observability_analysis
            link_res = run_link_observability_analysis()
            print(f"  Observabilité liaisons : {link_res['devices_checked']} équipement(s), {link_res['alerts_raised']} alerte(s)")
        except Exception as _l2e:
            print(f"  Santé L2 / Observabilité (graceful): {_l2e}")
        n_cve = run_cve_analysis(fleet=True)   # job planifié : parc entier, demandé explicitement
        print(f"  Analyse terminée — {n_cve} nouvelles CVE")
        _maybe_reindex_rag()
    except Exception as e:
        print(f"  ERROR collect: {e}")
    finally:
        set_collection_active(False)


def _scan_inventory_drift():
    """Écarts d'inventaire après collecte : corrige le sûr, propose le reste, notifie. Faits stockés uniquement."""
    try:
        from naica.inventory_drift import scan
        r = scan()
        print(f"  Inventaire: {r['detected']} écart(s), {r['auto_applied']} corrigé(s) auto, "
              f"{r['created']} nouveau(x), {r['resolved']} résolu(s)")
    except Exception as e:
        print(f"  ERROR dérive d'inventaire: {e}")


def _scan_topology_drift():
    """Détection continue de dérive topologique (câblage, VLANs, débits, STP root) et génération d'alertes proactives."""
    try:
        from naica.analyze.topology_drift import get_latest_drift_report
        r = get_latest_drift_report()
        score = r.get("drift_score", 100.0)
        sev = r.get("severity", "INFO")
        alerts = r.get("alerts", [])
        print(f"  Dérive topologique : score={score}%, sévérité={sev}, alertes={len(alerts)}")
        if r.get("has_drift"):
            for a in alerts:
                db.insert_alert(
                    alert_type="topology_drift",
                    severity="CRITIQUE" if a.get("severity") == "CRITICAL" else "HAUTE" if a.get("severity") == "WARNING" else "MOYENNE",
                    title=a.get("title", "Dérive de câblage détectée"),
                    description=a.get("description", ""),
                    device_id=None,
                )
    except Exception as e:
        print(f"  ERROR dérive topologique: {e}")


def _discover_wifi_infrastructure():
    """Cartographie continue des bornes Wi-Fi et de la consommation PoE."""
    try:
        from naica.analyze.wifi_engine import get_wifi_summary_metrics
        s = get_wifi_summary_metrics()
        print(f"  Wi-Fi/PoE : {s.get('total_aps', 0)} bornes actives sur {s.get('total_poe_switches', 0)} switchs PoE ({s.get('total_power_watts', 0):.1f} W)")
    except Exception as e:
        print(f"  ERROR cartographie Wi-Fi: {e}")


def _collect_fortigate_networks():
    """Faits réseau FortiGate (interfaces, routes, SD-WAN, HA, ARP) — lecture seule, best effort."""
    try:
        from naica.collect.fortigate_network import collect_fortigate_networks
        r = collect_fortigate_networks()
        print(f"  FortiGate réseau: {len(r['collected'])} instantané(s), {len(r['failed'])} échec(s)"
              + (f" ({r['skipped']})" if r.get("skipped") else ""))
    except Exception as e:
        print(f"  ERROR FortiGate réseau: {e}")


def job_ping_all():
    """Vérifie la connectivité IP (ping ICMP) de toute la flotte en parallèle."""
    try:
        from naica.collect.ping_checker import ping_all_devices
        res = ping_all_devices()
        print(f"[{datetime.now()}] PING: {res['online']}/{res['total']} en ligne (UP), {res['online_unreachable']} injoignables console")
    except Exception as e:
        print(f"  ERROR ping poller: {e}")
        return
    try:    # localisation de panne -> alerte (faits stockés uniquement ; un échec ne doit jamais casser le ping)
        from naica.outage_alerting import evaluate
        r = evaluate()
        if r.get("alerts_opened") or r.get("recovered") or r.get("alerts_updated"):
            print(f"  Pannes: {r['alerts_opened']} alerte(s) ouverte(s), {r['alerts_updated']} mise(s) à jour, {r['recovered']} rétablie(s)")
    except Exception as e:
        print(f"  ERROR alerte de panne: {e}")


def job_snmp_poll():
    try:
        n = poll_all()
        run_anomaly_detection()
        print(f"[{datetime.now()}] SNMP: {n} métriques")
    except Exception as e:
        print(f"  ERROR poll: {e}")


def job_daily_report():
    """Rapport journalier : un seul document, archivé puis envoyé."""
    try:
        sent = send_period_report("daily", attach_pdf=True)
        print(
            f"[{datetime.now()}] Rapport journalier : {sent.get('file') or '—'} "
            f"(mail={'ok' if sent.get('ok') else 'non envoyé'})"
        )
    except Exception as e:
        print(f"  daily report error: {e}")


def job_weekly_report():
    try:
        send_weekly_report()
    except Exception as e:
        print(f"  weekly error: {e}")


def job_monthly_report():
    try:
        from naica.notify.mail_notifier import open_glpi_ticket_for_report
        sent = send_period_report("monthly", attach_pdf=True)
        print(
            f"[{datetime.now()}] Rapport mensuel : {sent.get('file') or '—'} "
            f"(mail={'ok' if sent.get('ok') else 'non envoyé'})"
        )
        glpi = load_settings().raw().get("notifications", {}).get("glpi", {})
        from naica import deploy_policy as dp
        if (glpi.get("enabled", True) and glpi.get("auto_ticket_monthly", False) and sent.get("data")
                and dp.external_effect("glpi_monthly_ticket", load_settings().raw())):
            open_glpi_ticket_for_report(
                period="monthly", report_path=sent.get("path"), data=sent.get("data"),
            )
    except Exception as e:
        print(f"  monthly report error: {e}")


def job_audience_report(audience: str, period: str, month_day: int = 1):
    """Rapport par public (reports.scheduled_audiences) : pipeline partagé, doublons protégés, jamais bloquant."""
    try:
        if period == "monthly" and datetime.now().day != month_day:
            return
        from naica.reports.scheduled import run_scheduled_audience_reports
        for r in run_scheduled_audience_reports(period_key=period, only=audience):
            print(f"[{datetime.now()}] Rapport {r['audience']} ({period}) : {r['status']}"
                  f"{' — ' + r['detail'] if r.get('detail') else ''}")
    except Exception as e:
        print(f"  audience report error: {e}")


def job_wal_checkpoint():
    """Purge le journal WAL (sinon il peut croître jusqu'à bloquer l'ouverture de la base)."""
    try:
        res = db.checkpoint_wal()
        print(f"[{datetime.now()}] WAL checkpoint: {res}")
    except Exception as e:
        print(f"  WAL checkpoint error: {e}")


def job_cleanup():
    """Purges quotidiennes. Chaque étape est isolée : l'échec de l'une n'empêche pas les autres.
    Les durées viennent de la section `retention:` (naica.retention.DEFAULTS), jamais de valeurs codées ici."""
    try:
        from naica.retention import load_policy, run_retention
        policy = load_policy(load_settings().raw())
        with db.get_conn() as conn:
            res = run_retention(conn, policy)
        print(f"[{datetime.now()}] Retention: {res['total_deleted']} lignes, {res['errors']} erreur(s)")
    except Exception as e:
        print(f"  retention error: {e}")
    try:
        db.cleanup_alert_spam()
    except Exception as e:
        print(f"  alert spam cleanup error: {e}")


def job_executive_snapshot():
    """Snapshot exécutif quotidien (lecture des faits stockés uniquement ; écriture locale idempotente)."""
    try:
        from naica.executive.facts import get_overview
        from naica.executive.snapshot import write_daily_snapshot
        overview = get_overview(fresh=True)
        with db.get_conn() as conn:
            row = write_daily_snapshot(conn, overview)
        print(f"[{datetime.now()}] Executive snapshot {row['snapshot_date']}: {row['overall_state']}")
    except Exception as e:
        print(f"  executive snapshot error: {e}")


def job_sync_opennms():
    try:
        res = sync_existing_to_naica()
        print(f"[{datetime.now()}] OpenNMS sync: {res}")
    except Exception as e:
        print(f"  ERROR OpenNMS sync: {e}")


def job_line_weather():
    try:
        from naica import deploy_policy as dp
        from naica.analyze.line_weather import send_weather_reports
        raw = load_settings().raw()
        send_weather_reports(mail=dp.external_effect("line_weather_mail", raw),
                             teams=dp.external_effect("line_weather_teams", raw))
    except Exception as e:
        print(f"  ERROR météo WAN: {e}")


def job_wan_probe():
    """Supervision active : ping des liens WAN (MTN/Orange) + alerte e-mail sur nouveau lien down."""
    try:
        from naica.analyze.wan_monitor import probe_sites
        res = probe_sites()
        print(f"[{datetime.now()}] WAN probe: {res['summary']}")
        # Observations WAN -> événements/alertes canoniques (hystérésis, dédoublonnage) — sans réseau supplémentaire.
        try:
            from naica.operational.wan import ingest_probe_result
            print(f"  WAN opérationnel: {ingest_probe_result(res)}")
        except Exception as e:
            print(f"  ERROR WAN opérationnel: {e}")
        # RC2 : plus AUCUN courriel émis depuis le statut brut de la sonde. La notification suit la transition
        # CANONIQUE (hystérésis, incident, politique, déduplication persistée) — voir operational/downstream.py.
    except Exception as e:
        print(f"  ERROR WAN probe: {e}")


def register_jobs(raw, sched=None):
    """Enregistre UNIQUEMENT les travaux autorisés par le profil de déploiement (`naica.deploy_policy`).

    Un travail désactivé n'est pas planifié du tout : il n'ouvre aucune socket, aucun SMTP, aucun Teams, aucune IA et ne
    crée aucun ticket (même pas « un démarrage puis un retour »). Retourne le plan [(travail, cadence)] — testable sans
    horloge ni réseau."""
    from naica import deploy_policy as dp
    sched = sched or schedule
    plan = []
    coll = raw.get("collection", {})
    sch = raw.get("schedule", {})

    def add(name, cadence, fn, *args, **kwargs):
        plan.append((name, cadence))
        return fn

    if dp.job_enabled("fleet_ping", raw):
        m = int(coll.get("ping_interval_minutes", 2))
        sched.every(m).minutes.do(job_ping_all)
        add("fleet_ping", f"{m} min", job_ping_all)
    if dp.job_enabled("snmp_poll", raw):
        m = int(coll.get("snmp_interval_minutes", 5))
        sched.every(m).minutes.do(job_snmp_poll)
        add("snmp_poll", f"{m} min", job_snmp_poll)
    if dp.job_enabled("opennms_sync", raw):
        m = int(sch.get("opennms_sync_minutes", 15))
        sched.every(m).minutes.do(job_sync_opennms)
        add("opennms_sync", f"{m} min", job_sync_opennms)
    if dp.job_enabled("wan_probe", raw):
        m = dp.wan_probe_minutes(raw)          # plancher sûr : jamais sous SAFE_WAN_PROBE_MINUTES (sessions FortiOS)
        sched.every(m).minutes.do(job_wan_probe)
        add("wan_probe", f"{m} min", job_wan_probe)
    if sch.get("auto_collect", False) and dp.job_enabled("auto_collect", raw):
        h = int(coll.get("config_interval_hours", 6))
        sched.every(h).hours.do(job_collect_configs)
        add("auto_collect", f"{h} h", job_collect_configs)
    if dp.job_enabled("topology_drift_scan", raw):
        h_drift = int(sch.get("topology_drift_interval_hours", 6))
        sched.every(h_drift).hours.do(_scan_topology_drift)
        add("topology_drift_scan", f"{h_drift} h", _scan_topology_drift)

    # Veille externe : jamais enregistrée sans `watch.scheduler.enabled: true` (défaut : désactivée), un bail par travail.
    try:
        from naica.watch import scheduler as watch_scheduler
        watch_scheduler.register(sched, raw, add)
    except Exception as e:
        print(f"[NAICA] Planification de la veille ignorée : {e}")

    # Effets externes : planifiés seulement si le profil ET l'effet externe correspondant sont explicitement activés.
    mail_ok = dp.external_effect("reports_mail", raw)
    if dp.job_enabled("line_weather", raw) and (dp.external_effect("line_weather_mail", raw) or dp.external_effect("line_weather_teams", raw)):
        for t in (sch.get("line_weather_times") or ["08:00", "17:00"]):
            try:
                sched.every().day.at(t).do(job_line_weather)
                add("line_weather", t, job_line_weather)
            except Exception as e:
                print(f"[NAICA] Heure météo invalide '{t}': {e}")

    if mail_ok and dp.job_enabled("daily_report", raw) and sch.get("daily_report_enabled", True):
        dtime = sch.get("daily_report_time", "07:00")
        try:
            sched.every().day.at(dtime).do(job_daily_report)
            add("daily_report", dtime, job_daily_report)
        except Exception as e:
            print(f"[NAICA] Planif. journalière invalide '{dtime}': {e}")

    if mail_ok and dp.job_enabled("weekly_report", raw) and sch.get("weekly_report_enabled", True):
        day = str(sch.get("weekly_report_day", "monday")).lower()
        wtime = sch.get("weekly_report_time", "08:00")
        try:
            getattr(sched.every(), day).at(wtime).do(job_weekly_report)
            add("weekly_report", f"{day} {wtime}", job_weekly_report)
        except Exception as e:
            print(f"[NAICA] Planif. hebdomadaire invalide '{day} {wtime}' ({e}) — repli lundi 08:00")
            sched.every().monday.at("08:00").do(job_weekly_report)
            add("weekly_report", "monday 08:00", job_weekly_report)

    if mail_ok and dp.job_enabled("monthly_report", raw) and sch.get("monthly_report_enabled", True):
        mtime = sch.get("monthly_report_time", "08:30")
        try:
            mday = max(1, min(28, int(sch.get("monthly_report_day", 1) or 1)))
        except (TypeError, ValueError):
            mday = 1
        try:
            sched.every().day.at(mtime).do(lambda: job_monthly_report() if datetime.now().day == mday else None)
            add("monthly_report", f"jour {mday} {mtime}", job_monthly_report)
        except Exception as e:
            print(f"[NAICA] Planif. mensuelle invalide '{mtime}': {e}")

    if mail_ok and dp.job_enabled("audience_reports", raw):
        try:
            from naica.reports.scheduled import plan_audience_jobs
            for j in plan_audience_jobs(raw):
                try:
                    if j["period"] == "weekly":
                        getattr(sched.every(), j["weekday"]).at(j["time"]).do(job_audience_report, j["audience"], "weekly")
                    else:  # daily, ou monthly (contrôle du jour du mois dans le job)
                        sched.every().day.at(j["time"]).do(job_audience_report, j["audience"], j["period"], j["month_day"])
                    add(f"audience_report:{j['audience']}", f"{j['period']} {j['time']}", job_audience_report)
                except Exception as e:
                    print(f"[NAICA] Planif. rapport {j['audience']} invalide ({e})")
        except Exception as e:
            print(f"[NAICA] Rapports par public non planifiés : {e}")

    if dp.job_enabled("cleanup", raw):
        sched.every().day.at("03:00").do(job_cleanup)
        add("cleanup", "03:00", job_cleanup)
    if dp.job_enabled("executive_snapshot", raw):
        sched.every().day.at("03:30").do(job_executive_snapshot)
        add("executive_snapshot", "03:30", job_executive_snapshot)
    if dp.job_enabled("wal_checkpoint", raw):
        # Purge horaire du journal WAL : empêche la dérive qui avait rendu la base inouvrable.
        sched.every().hour.do(job_wal_checkpoint)
        add("wal_checkpoint", "1 h", job_wal_checkpoint)
    return plan


def start_scheduler():
    # NE PAS ré-appeler init_db() ici : main() l'a déjà fait AVANT de lancer ce thread.
    # Deux init_db() concurrents = deux migrations de schéma simultanées sur la même base
    # SQLite (bind mount) -> blocage mutuel, l'API ne se liait jamais à son port.
    from naica import deploy_policy as dp
    raw = load_settings().raw()
    plan = register_jobs(raw)
    for name, cadence in plan:
        print(f"[NAICA] Travail planifié : {name} ({cadence})")
    print(f"[NAICA] Profil de déploiement : {len(plan)} travail(aux) actif(s) ; les autres sont désactivés (jamais planifiés).")

    # Initialisation ping immédiate en tâche de fond (seulement si le ping de flotte est autorisé).
    if dp.job_enabled("fleet_ping", raw):
        threading.Thread(target=job_ping_all, daemon=True).start()
    if dp.job_enabled("wal_checkpoint", raw):
        job_wal_checkpoint()  # une première fois au démarrage

    print("[NAICA] Planificateur démarré.")
    while True:
        schedule.run_pending()
        time.sleep(30)


def main():
    init_db()
    # Planificateur en tâche de fond
    threading.Thread(target=start_scheduler, daemon=True).start()

    # Collecteur NetFlow si activé
    try:
        from naica import deploy_policy as dp
        if not dp.job_enabled("netflow_collector", load_settings().raw()):
            raise RuntimeError("désactivé par le profil de déploiement (deployment.jobs.netflow_collector)")
        from naica.collect.flow_collector import start_flow_collector
        start_flow_collector()
    except Exception as e:
        print(f"[NAICA] Collecteur de flux non démarré: {e}")

    # API JSON (bloquant, thread principal)
    host = os.environ.get("NAICA_API_HOST", "0.0.0.0")
    port = int(os.environ.get("NAICA_API_PORT") or load_settings().get("grafana.simpleJSON_port", 8000))
    print(f"[NAICA] API JSON sur {host}:{port}")
    run_api_server(host=host, port=port)


if __name__ == "__main__":
    main()
