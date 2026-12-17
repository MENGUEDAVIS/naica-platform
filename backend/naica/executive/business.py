"""Declared business context. Network role never supplies business criticality."""
from datetime import datetime

VALUES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SCOPES = ("asset", "site", "service")
MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS business_criticality (
        scope TEXT NOT NULL, subject TEXT NOT NULL, value TEXT NOT NULL,
        declared_by TEXT NOT NULL, declared_at TEXT NOT NULL, reason TEXT NOT NULL,
        PRIMARY KEY(scope, subject))""",
    """CREATE TABLE IF NOT EXISTS business_criticality_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, subject TEXT NOT NULL,
        previous_value TEXT NOT NULL, value TEXT NOT NULL, actor TEXT NOT NULL,
        declared_at TEXT NOT NULL, reason TEXT NOT NULL)""",
]


def unknown(scope, subject):
    return {"scope": scope, "subject": subject, "value": "UNKNOWN", "source_type": "UNKNOWN",
            "source_id": None, "declared_by": None, "declared_at": None, "reason": None}


def _public(row):
    data = dict(row)
    return {**data, "source_type": "DECLARED",
            "source_id": f"business_criticality:{data['scope']}:{data['subject']}"}


def list_declarations(conn):
    return [_public(row) for row in conn.execute(
        "SELECT scope,subject,value,declared_by,declared_at,reason FROM business_criticality ORDER BY scope,subject").fetchall()]


def get_declaration(conn, scope, subject):
    row = conn.execute("SELECT scope,subject,value,declared_by,declared_at,reason FROM business_criticality WHERE scope=? AND subject=?",
                       (scope, subject)).fetchone()
    return _public(row) if row else unknown(scope, subject)


def declare(conn, scope, subject, value, actor, reason):
    """Caller owns transaction. Declaration and immutable audit append are atomic."""
    from naica.events.envelope import assert_non_ai_authoritative_actor
    assert_non_ai_authoritative_actor(actor, operation="declare_business_criticality")
    if scope not in SCOPES or value not in VALUES or not subject.strip() or not reason.strip():
        raise ValueError("Valid scope, value, subject and declaration reason required")
    previous = get_declaration(conn, scope, subject)["value"]
    at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("""INSERT INTO business_criticality(scope,subject,value,declared_by,declared_at,reason)
        VALUES (?,?,?,?,?,?) ON CONFLICT(scope,subject) DO UPDATE SET value=excluded.value,
        declared_by=excluded.declared_by,declared_at=excluded.declared_at,reason=excluded.reason""",
        (scope, subject, value, actor, at, reason))
    conn.execute("""INSERT INTO business_criticality_audit
        (scope,subject,previous_value,value,actor,declared_at,reason) VALUES (?,?,?,?,?,?,?)""",
        (scope, subject, previous, value, actor, at, reason))
    return get_declaration(conn, scope, subject)


def context_for(declarations, scope, subject):
    return next((d for d in declarations if d.get("scope") == scope and d.get("subject") == subject),
                unknown(scope, subject))


DECISION_TYPES = ("BUDGET", "MAINTENANCE_WINDOW", "RISK_ACCEPTANCE", "ESCALATION", "RENEWAL",
                  "INVESTIGATION", "POLICY", "NO_EXECUTIVE_ACTION")


def decision_type(item):
    """Normalize existing governed actions, without creating a new approval need.

    A cyber intervention is an investigation until an actual maintenance need
    is supplied as evidence. Neither CVSS nor a core role proves a reboot.
    """
    if not item.get("decision_required"):
        return "NO_EXECUTIVE_ACTION"
    prefix = str(item.get("id") or "").split(":", 1)[0]
    if prefix in ("renewal-core", "renewal-wave"):
        return "BUDGET"
    if prefix in ("incident", "wan-isolated"):
        return "ESCALATION"
    if item.get("maintenance_required") is True and item.get("maintenance_evidence"):
        return "MAINTENANCE_WINDOW"
    if item.get("risk_acceptance_requested") is True and item.get("risk_acceptance_evidence"):
        return "RISK_ACCEPTANCE"
    if item.get("policy_approval_requested") is True and item.get("policy_evidence"):
        return "POLICY"
    if prefix == "knowledge" or item.get("category") == "cyber":
        return "INVESTIGATION"
    return "RENEWAL" if item.get("category") == "renewal" else "INVESTIGATION"


def decision_contract(item, declarations):
    context = context_for(declarations, "site", item.get("site"))
    return {"what": item.get("executive_summary") or item.get("title"),
            "so_what": item.get("operational_impact"),
            "now_what": item.get("recommendation") or item.get("technical_action"),
            "who": item.get("owner"), "who_state": "KNOWN" if item.get("owner") else "UNKNOWN",
            "when": item.get("deadline"), "horizon": item.get("horizon"),
            "when_state": item.get("deadline_state", "UNAVAILABLE"),
            "decision_required": bool(item.get("decision_required")),
            "confidence": item.get("confidence", "unknown"),
            "business_criticality": context}
