"""Génération de rapports NAICA (activité journalière / hebdomadaire / mensuelle)."""

from naica.reports.weekly_activity import (
    PERIODS,
    build_activity_report,
    build_weekly_report,
    find_report,
    list_saved_reports,
    normalize_period,
    period_settings,
    report_schedules,
    reports_dir,
    resolve_period,
    save_activity_report,
    save_weekly_report,
)

__all__ = [
    "PERIODS",
    "build_activity_report",
    "build_weekly_report",
    "find_report",
    "list_saved_reports",
    "normalize_period",
    "period_settings",
    "report_schedules",
    "reports_dir",
    "resolve_period",
    "save_activity_report",
    "save_weekly_report",
]
