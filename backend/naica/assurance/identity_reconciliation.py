"""Pure, conservative asset identity review. Never merges, writes, or deletes assets."""
from ipaddress import ip_address
import re
from typing import Any, Dict, Mapping, Optional

RULE_VERSION = "r4.1-1"
_FIELDS = ("hostname", "observed_hostname", "management_ip", "serial", "pid", "mac",
           "vendor", "site", "role", "inventory_identity")
_MISSING = {"", "UNKNOWN", "N/A", "NONE", "NULL", "NOT SPECIFIED", "NOT AVAILABLE"}
_ORIGINS = {"confirmed": "UNKNOWN", "observed": "OBSERVED", "declared": "DECLARED",
            "inferred": "INFERRED", "correlated": "CORRELATED", "external": "EXTERNAL", "unknown": "UNKNOWN"}


def _normalize(field: str, value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if text.upper() in _MISSING:
        return None
    if field == "management_ip":
        try:
            return str(ip_address(text))
        except ValueError:
            return None
    if field == "mac":
        text = re.sub(r"[:.\-]", "", text).lower()
        if not re.fullmatch(r"[0-9a-f]{12}", text) or int(text, 16) in (0, (1 << 48) - 1) or int(text[:2], 16) & 1:
            return None
        return text
    if field in ("hostname", "observed_hostname"):
        return text.casefold().rstrip(".")  # Preserve domain: no short-name guessing.
    return text.upper()


def _fact(field: str, raw: Any, default_origin: str = "DECLARED") -> Dict[str, Any]:
    data = dict(raw) if isinstance(raw, Mapping) else {"value": raw}
    origin = data.get("source_type") or data.get("provenance")
    if origin is None:
        origin = _ORIGINS.get(str(data.get("state", "")).lower(), default_origin)
    origin = str(origin).upper()
    if origin not in set(_ORIGINS.values()):
        origin = "UNKNOWN"
    value = _normalize(field, data.get("value"))
    return {"value": value, "raw_value": data.get("value"),
            "source_type": origin if value is not None else "UNKNOWN",
            "source_id": data.get("source_id") or data.get("source"),
            "observed_at": data.get("observed_at"), "confidence": data.get("confidence"),
            "freshness": str(data.get("freshness") or "UNKNOWN").upper()}


def canonical_identity(asset: Mapping[str, Any], identity: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Normalize inventory plus existing AssetIdentity facts without upgrading provenance.

    `mac` means explicitly supplied chassis/base/management MAC, never an arbitrary
    interface, neighbor, virtual HA or stack-member MAC. Caller must enforce scope.
    Freshness is caller-supplied evidence; absent freshness remains UNKNOWN.
    """
    identity = identity or {}
    product = identity.get("product") or {}
    values = {field: asset.get(field) for field in _FIELDS}
    values["management_ip"] = asset.get("management_ip", asset.get("ip"))
    values["inventory_identity"] = asset.get("inventory_identity")  # DB row id is not an asset identity.
    facts = {field: _fact(field, value) for field, value in values.items()}
    alternatives = []
    for field, raw in (("serial", identity.get("chassis_serial")), ("pid", product.get("exact_pid"))):
        if not raw or not isinstance(raw, Mapping) or not _normalize(field, raw.get("value")):
            continue
        # Only this adapter knows these legacy parser facts are device output.
        # Generic `confirmed` can also mean external/curated evidence.
        adapted = dict(raw)
        device_sources = {"serial": {"show_inventory", "show_version"}, "pid": {"show_inventory"}}
        if (not adapted.get("source_type") and not adapted.get("provenance") and
                adapted.get("state") == "confirmed" and adapted.get("source") in device_sources[field]):
            adapted["source_type"] = "OBSERVED"
        observed = _fact(field, adapted, "UNKNOWN")
        if facts[field]["value"] and facts[field]["value"] != observed["value"]:
            alternatives.append({"field": field, "inventory": facts[field], "identity": observed})
        facts[field] = observed
    return {"record_id": asset.get("id"), "fields": facts, "internal_conflicts": alternatives,
            "rule_version": RULE_VERSION}


def reconcile_pair(left: Mapping[str, Any], right: Mapping[str, Any]) -> Dict[str, Any]:
    """Classify canonical records for review, with an explicit rule and evidence.

    distinct_asset with certainty UNKNOWN means only no duplicate evidence found.
    Even confirmed_duplicate is advisory; no operational merge is authorized.
    """
    evidence, equal, different = [], set(), set()
    for field in _FIELDS:
        a, b = left["fields"][field], right["fields"][field]
        if a["value"] is None or b["value"] is None:
            continue
        relation = "equal" if a["value"] == b["value"] else "different"
        (equal if relation == "equal" else different).add(field)
        evidence.append({"field": field, "relation": relation, "left": dict(a), "right": dict(b)})
    aliases = {left["fields"][k]["value"] for k in ("hostname", "observed_hostname")} & {
        right["fields"][k]["value"] for k in ("hostname", "observed_hostname")}
    aliases.discard(None)
    linked = bool(equal & {"serial", "mac", "management_ip", "inventory_identity"} or aliases)
    strong_difference = different & {"serial", "mac", "pid", "vendor"}
    internal = list(left.get("internal_conflicts", [])) + list(right.get("internal_conflicts", []))
    def observed_current(field):
        return all(record["fields"][field]["source_type"] == "OBSERVED" and
                   record["fields"][field]["freshness"] == "CURRENT" and
                   record["fields"][field]["observed_at"] and
                   record["fields"][field]["source_id"] for record in (left, right))
    if linked and (strong_difference or internal):
        status, rule, certainty = "identity_conflict", "linked_records_have_contradictory_identity", "REVIEW_REQUIRED"
    elif {"serial", "mac"} <= equal and all(observed_current(f) for f in ("serial", "mac")) and not different & {"site", "inventory_identity"}:
        status, rule, certainty = "confirmed_duplicate", "current_observed_chassis_serial_and_base_mac_agree", "CONFIRMED_BY_POLICY"
    elif linked:
        status, rule, certainty = "duplicate_candidate", "shared_identity_requires_review", "REVIEW_REQUIRED"
    else:
        status, rule = "distinct_asset", "no_shared_identity_evidence"
        certainty = "SUPPORTED" if {"serial", "mac"} <= different and all(observed_current(f) for f in ("serial", "mac")) else "UNKNOWN"
    return {"classification": status, "certainty": certainty, "rule_id": rule, "rule_version": RULE_VERSION,
            "source": "internal_governance_policy", "left_id": left.get("record_id"), "right_id": right.get("record_id"),
            "evidence": evidence, "hostname_alias_overlap": sorted(aliases), "internal_conflicts": internal,
            "automatic_merge_allowed": False, "automatic_delete_allowed": False}
