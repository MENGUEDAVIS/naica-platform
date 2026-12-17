"""Explicit evidence provenance, independent of confidence and freshness.

This additive contract does not rewrite historical evidence or reinterpret the
legacy `confirmed` state: confirmed alone cannot prove direct observation.
"""
from dataclasses import dataclass, asdict
from datetime import datetime
from enum import Enum
import math
from typing import Any, Optional


class SourceType(str, Enum):
    OBSERVED = "OBSERVED"
    DECLARED = "DECLARED"
    INFERRED = "INFERRED"
    CORRELATED = "CORRELATED"
    EXTERNAL = "EXTERNAL"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class EvidenceFact:
    value: Any = None
    source_type: SourceType = SourceType.UNKNOWN
    source_id: Optional[str] = None
    observed_at: Optional[datetime] = None
    confidence: Optional[float] = None
    valid_until: Optional[datetime] = None

    def __post_init__(self):
        object.__setattr__(self, "source_type", SourceType(self.source_type))
        if self.confidence is not None and (isinstance(self.confidence, bool) or
                not math.isfinite(self.confidence) or not 0 <= self.confidence <= 1):
            raise ValueError("confidence must be finite and within [0, 1]")
        if self.source_type == SourceType.UNKNOWN and (self.value is not None or self.confidence is not None):
            raise ValueError("UNKNOWN evidence cannot assert a value or confidence")
        if self.source_type != SourceType.UNKNOWN and not self.source_id:
            raise ValueError("known evidence requires a source_id")
        if self.observed_at and self.valid_until:
            if self.valid_until < self.observed_at:
                raise ValueError("valid_until cannot precede observation")

    def freshness(self, now: datetime) -> str:
        if self.observed_at is None:
            return "UNKNOWN"
        if self.observed_at > now:
            return "UNKNOWN"  # clock skew is not fresh evidence
        if self.valid_until is None:
            return "UNKNOWN"
        return "CURRENT" if now <= self.valid_until else "STALE"

    def to_dict(self, now: datetime):
        result = asdict(self)
        result["source_type"] = self.source_type.value
        for name in ("observed_at", "valid_until"):
            result[name] = result[name].isoformat() if result[name] else None
        result["freshness"] = self.freshness(now)
        return result


def legacy_source_type(state: str, explicit_source_type: Optional[str] = None) -> SourceType:
    """No confidence-based promotion, and no implicit confirmed→OBSERVED mapping."""
    if explicit_source_type is not None:
        return SourceType(explicit_source_type)
    return {"declared": SourceType.DECLARED, "inferred": SourceType.INFERRED,
            "correlated": SourceType.CORRELATED, "external": SourceType.EXTERNAL}.get(state, SourceType.UNKNOWN)
