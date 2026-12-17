"""Politique de déploiement RC2 : profil d'exécution, effets externes, profil IA (SÛRS PAR DÉFAUT).

Principe : un travail, un envoi ou un appel IA à EFFET EXTERNE n'existe que si le déploiement l'a explicitement activé
dans `settings.yaml` (`deployment.*`). L'absence d'une variable d'environnement (`NAICA_*_DELIVERY=mock`) ne doit JAMAIS
suffire à déclencher un effet réel : la configuration elle-même est sûre.

    deployment:
      ai_profile: A                  # A = IA désactivée (repli déterministe) · B = IA activée (approbation requise)
      jobs:                          # travaux du planificateur (défauts : voir RUNTIME_PROFILE)
        fleet_ping: true
      external_effects:              # tout est FAUX par défaut
        reports_mail: false
        ...

La matrice `RUNTIME_PROFILE` est la source unique (lisible par machine) du profil d'exécution initial.
"""

from typing import Any, Dict, List, Optional

# Cadence minimale de la sonde WAN (D7) : chaque passage ouvre une session FortiOS par FortiGate (login/logout).
SAFE_WAN_PROBE_MINUTES = 5

# COMPONENT · clé de réglage · ENABLED_INITIAL · CADENCE · SIDE_EFFECT · OWNER · KILL_SWITCH
RUNTIME_PROFILE: List[Dict[str, Any]] = [
    {"component": "outbox_worker", "key": "outbox_worker", "enabled_initial": True, "cadence": "2 s (NAICA_OUTBOX_POLL_SECONDS)",
     "side_effect": "événements aval ; livraisons réelles interdites tant que notifications_live/ticketing_live = false",
     "owner": "Exploitation", "kill_switch": "NAICA_RUNTIME_ENABLED=0 ou deployment.jobs.outbox_worker=false"},
    {"component": "operational_evaluator", "key": "operational_evaluator", "enabled_initial": True, "cadence": "120 s (NAICA_OPERATIONAL_EVAL_SECONDS)",
     "side_effect": "alertes/incidents canoniques et événements outbox (aucun réseau)",
     "owner": "Exploitation", "kill_switch": "NAICA_RUNTIME_ENABLED=0 ou deployment.jobs.operational_evaluator=false"},
    {"component": "fleet_ping", "key": "fleet_ping", "enabled_initial": True, "cadence": "collection.ping_interval_minutes (2 min)",
     "side_effect": "ICMP vers la flotte", "owner": "Réseau", "kill_switch": "deployment.jobs.fleet_ping=false"},
    {"component": "snmp_poll", "key": "snmp_poll", "enabled_initial": True, "cadence": "collection.snmp_interval_minutes (5 min)",
     "side_effect": "SNMP vers les équipements", "owner": "Réseau", "kill_switch": "deployment.jobs.snmp_poll=false"},
    {"component": "wan_probe", "key": "wan_probe", "enabled_initial": True, "cadence": f"schedule.wan_probe_minutes (plancher {SAFE_WAN_PROBE_MINUTES} min)",
     "side_effect": "ICMP + sessions FortiOS (POST /logincheck, /logout) si fortigate.allow_password_auth",
     "owner": "Réseau", "kill_switch": "deployment.jobs.wan_probe=false ; fortigate.allow_password_auth=false"},
    {"component": "opennms_sync", "key": "opennms_sync", "enabled_initial": False, "cadence": "schedule.opennms_sync_minutes (15 min)",
     "side_effect": "HTTP vers OpenNMS", "owner": "Supervision", "kill_switch": "deployment.jobs.opennms_sync=false"},
    {"component": "fortigate_collection", "key": "auto_collect", "enabled_initial": False, "cadence": "collection.config_interval_hours (6 h)",
     "side_effect": "SSH/Telnet flotte + FortiOS + PSIRT (cloud)", "owner": "Réseau",
     "kill_switch": "deployment.jobs.auto_collect=false ; schedule.auto_collect=false"},
    {"component": "line_weather", "key": "line_weather", "enabled_initial": False, "cadence": "schedule.line_weather_times",
     "side_effect": "SMTP + Teams", "owner": "Exploitation",
     "kill_switch": "deployment.external_effects.line_weather_mail/line_weather_teams=false"},
    {"component": "daily_report", "key": "daily_report", "enabled_initial": False, "cadence": "07:00",
     "side_effect": "SMTP (+ IA si activée)", "owner": "Exploitation", "kill_switch": "deployment.external_effects.reports_mail=false"},
    {"component": "weekly_report", "key": "weekly_report", "enabled_initial": False, "cadence": "lundi 08:00",
     "side_effect": "SMTP (+ IA si activée)", "owner": "Exploitation", "kill_switch": "deployment.external_effects.reports_mail=false"},
    {"component": "monthly_report", "key": "monthly_report", "enabled_initial": False, "cadence": "le 1er, 08:30",
     "side_effect": "SMTP, ticket GLPI mensuel si glpi_monthly_ticket", "owner": "Exploitation",
     "kill_switch": "deployment.external_effects.reports_mail=false ; glpi_monthly_ticket=false"},
    {"component": "audience_reports", "key": "audience_reports", "enabled_initial": False, "cadence": "reports.scheduled_audiences",
     "side_effect": "SMTP", "owner": "Exploitation", "kill_switch": "deployment.external_effects.reports_mail=false"},
    {"component": "notification_dispatch", "key": "notifications_live", "enabled_initial": False, "cadence": "événementiel (outbox)",
     "side_effect": "SMTP / Teams réels", "owner": "Exploitation", "kill_switch": "deployment.external_effects.notifications_live=false"},
    {"component": "ticket_retry", "key": "ticketing_live", "enabled_initial": False, "cadence": "événementiel (outbox)",
     "side_effect": "e-mail GLPI réel (tickets)", "owner": "Support", "kill_switch": "deployment.external_effects.ticketing_live=false ; ticketing.auto_create.enabled=false"},
    {"component": "netflow_collector", "key": "netflow_collector", "enabled_initial": False, "cadence": "continu (UDP 2055)",
     "side_effect": "écoute UDP", "owner": "Réseau", "kill_switch": "deployment.jobs.netflow_collector=false"},
    {"component": "remote_ai", "key": "remote_ai", "enabled_initial": False, "cadence": "à la demande / rapports",
     "side_effect": "données hors réseau local (endpoint distant)", "owner": "Sécurité", "kill_switch": "deployment.ai_profile=A"},
    {"component": "cleanup", "key": "cleanup", "enabled_initial": True, "cadence": "03:00", "side_effect": "purge locale",
     "owner": "Exploitation", "kill_switch": "deployment.jobs.cleanup=false"},
    {"component": "executive_snapshot", "key": "executive_snapshot", "enabled_initial": True, "cadence": "03:30",
     "side_effect": "écriture locale d'un snapshot exécutif quotidien (aucun réseau)", "owner": "Exploitation",
     "kill_switch": "deployment.jobs.executive_snapshot=false"},
    {"component": "wal_maintenance", "key": "wal_checkpoint", "enabled_initial": True, "cadence": "horaire", "side_effect": "checkpoint WAL local",
     "owner": "Exploitation", "kill_switch": "deployment.jobs.wal_checkpoint=false"},
    {"component": "topology_drift_scan", "key": "topology_drift_scan", "enabled_initial": True, "cadence": "6 h",
     "side_effect": "instantanés L2/L3 et alertes de dérive de câblage (aucun réseau)", "owner": "Réseau",
     "kill_switch": "deployment.jobs.topology_drift_scan=false"},
]

_JOB_DEFAULTS = {r["key"]: r["enabled_initial"] for r in RUNTIME_PROFILE}

# Effets externes : TOUS faux par défaut.
EXTERNAL_EFFECTS = ("reports_mail", "line_weather_mail", "line_weather_teams", "glpi_monthly_ticket",
                    "notifications_live", "ticketing_live", "remote_ai")


def _dep(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    d = (raw or {}).get("deployment") or {}
    return d if isinstance(d, dict) else {}


def job_enabled(name: str, raw: Optional[Dict[str, Any]]) -> bool:
    """Un travail du planificateur est-il autorisé par le profil ? (défaut : matrice RUNTIME_PROFILE)"""
    jobs = _dep(raw).get("jobs") or {}
    if isinstance(jobs, dict) and name in jobs:
        return jobs[name] is True
    return bool(_JOB_DEFAULTS.get(name, False))


def external_effect(name: str, raw: Optional[Dict[str, Any]]) -> bool:
    """Effet externe explicitement activé ? Faux sauf `deployment.external_effects.<name>: true`."""
    ee = _dep(raw).get("external_effects") or {}
    return isinstance(ee, dict) and ee.get(name) is True


def smtp_allowed(raw: Optional[Dict[str, Any]]) -> bool:
    """Dernier garde-fou avant toute socket SMTP : au moins un effet externe e-mail doit être activé explicitement."""
    return any(external_effect(e, raw) for e in ("reports_mail", "line_weather_mail", "notifications_live", "ticketing_live"))


def teams_allowed(raw: Optional[Dict[str, Any]]) -> bool:
    """Dernier garde-fou avant tout POST Teams."""
    return any(external_effect(e, raw) for e in ("line_weather_teams", "notifications_live"))


def wan_probe_minutes(raw: Optional[Dict[str, Any]]) -> int:
    """Cadence de la sonde WAN, jamais inférieure au plancher sûr (D7)."""
    try:
        v = int(((raw or {}).get("schedule") or {}).get("wan_probe_minutes", SAFE_WAN_PROBE_MINUTES))
    except (TypeError, ValueError):
        v = SAFE_WAN_PROBE_MINUTES
    return max(SAFE_WAN_PROBE_MINUTES, v)


def ai_profile(raw: Optional[Dict[str, Any]]) -> str:
    """Profil IA : « A » (désactivée, défaut) ou « B » (activée, approbation de la frontière de données requise)."""
    p = str(_dep(raw).get("ai_profile") or "A").strip().upper()
    return "B" if p == "B" else "A"


def ai_allowed(raw: Optional[Dict[str, Any]], remote: bool) -> bool:
    """L'IA peut-elle être appelée ? Profil B obligatoire ; en plus `remote_ai: true` si le fournisseur est distant."""
    if ai_profile(raw) != "B":
        return False
    return external_effect("remote_ai", raw) if remote else True


def ai_status(raw: Optional[Dict[str, Any]], remote: bool, enabled_in_settings: bool = True) -> Dict[str, Any]:
    """État IA lisible : « désactivée par politique de déploiement » n'est PAS « cassée »."""
    prof = ai_profile(raw)
    if not ai_allowed(raw, remote):
        return {"profile": prof, "active": False, "disabled_by_policy": True, "reason": "deployment_policy",
                "status_label": "IA désactivée par la politique de déploiement (profil A) — repli déterministe actif"}
    if not enabled_in_settings:
        return {"profile": prof, "active": False, "disabled_by_policy": False, "reason": "disabled_in_settings",
                "status_label": "IA désactivée dans les réglages"}
    return {"profile": prof, "active": True, "disabled_by_policy": False, "reason": "ok", "status_label": "IA active"}


def runtime_profile_table() -> List[Dict[str, Any]]:
    """Matrice lisible par machine (COMPONENT · ENABLED_INITIAL · CADENCE · SIDE_EFFECT · OWNER · KILL_SWITCH)."""
    return [{k.upper(): v for k, v in r.items() if k != "key"} for r in RUNTIME_PROFILE]
