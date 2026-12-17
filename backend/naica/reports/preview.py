"""Deterministic preview reads and explicitly acquired AI summaries.

Persisted summaries are keyed by audience, period and deterministic facts, so an
old summary cannot silently describe new observations. No schema work on reads.
"""
import hashlib
import json
from typing import Any, Dict

from naica.assurance import store
from naica.reports.audiences import build_audience_report, attach_ai_summary


def _key(report: Dict[str, Any], period: str) -> str:
    facts = {"audience": report["audience"], "period": period,
             "summary_lines": report["summary_lines"]}
    return hashlib.sha256(json.dumps(facts, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def read_preview(audience: str, period: str, include_cached_ai: bool = False) -> Dict[str, Any]:
    report = build_audience_report(audience, period=period, include_ai=False)
    report["ai_summary_status"] = "NOT_REQUESTED"
    if include_cached_ai:
        row = store.cache_get("report_ai_summary", _key(report, period))
        if row and row.get("payload"):
            report["ai_summary"] = row["payload"]
            report["ai_summary_status"] = "CACHED"
        else:
            report["ai_summary_status"] = "NO_CACHED_AI_SUMMARY"
    return report


def acquire_summary(audience: str, period: str) -> Dict[str, Any]:
    """Authorized write side only; caller must audit this explicit action."""
    from naica.llm_client import is_enabled
    if not is_enabled():
        raise PermissionError("IA désactivée par la politique de déploiement ou la configuration.")
    report = build_audience_report(audience, period=period, include_ai=False)
    attach_ai_summary(report, enabled=True)
    if report["ai_summary"].get("ai_generated"):
        store.cache_put("report_ai_summary", _key(report, period), report["ai_summary"], 86400)
        report["ai_summary_status"] = "CACHED"
    else:
        report["ai_summary_status"] = "NOT_AVAILABLE"
    return report
