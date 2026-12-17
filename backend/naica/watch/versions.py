"""Version specs of vendor advisories (FortiOS-style dotted versions) and their evaluation against an installed version.

Selector kinds (all produced by the CSAF parser from real Fortinet documents):
  exact      {"kind": "exact", "version": "7.4.9"}
  range      {"kind": "range", "min": "7.4.0", "max": "7.4.12", "min_inclusive": True, "max_inclusive": True}  (either bound may be absent)
  train_all  {"kind": "train_all", "train": "7.0"}            e.g. "FortiOS 7.0 all versions"

`in_spec` returns True / False / None. None means "cannot be decided" (unparseable installed version): NEVER coerced to False.
Cisco IOS/IOS-XE release trains are NOT handled here: the existing assurance engine (naica.assurance.identity) owns them.
"""
import re
from typing import Any, Dict, Optional, Tuple

_NUM = re.compile(r"\d+(?:\.\d+)*")


def parse_version(text: Optional[str]) -> Optional[Tuple[int, ...]]:
    """'v7.4.9,build1517' -> (7, 4, 9). Returns None if no dotted number is present."""
    if not text:
        return None
    m = _NUM.search(str(text).strip().lstrip("vV"))
    return tuple(int(p) for p in m.group(0).split(".")) if m else None


def compare(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    pa, pb = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (pa > pb) - (pa < pb)


def parse_spec(text: str) -> Optional[Dict[str, Any]]:
    """Parses the text found after 'Product/' in a CSAF version branch. None if it is not a recognised spec."""
    t = (text or "").strip()
    m = re.fullmatch(r"(\d+(?:\.\d+)*)\s+all versions", t, re.I)
    if m:
        return {"kind": "train_all", "train": m.group(1)}
    if re.fullmatch(r"v?\d+(?:\.\d+)*", t):
        return {"kind": "exact", "version": t.lstrip("vV")}
    spec: Dict[str, Any] = {"kind": "range"}
    for tok in [x.strip() for x in t.split("|") if x.strip()]:
        m = re.fullmatch(r"(>=|<=|>|<)\s*v?(\d+(?:\.\d+)*)", tok)
        if not m:
            return None
        op, ver = m.groups()
        if op in (">=", ">"):
            spec.update(min=ver, min_inclusive=(op == ">="))
        else:
            spec.update(max=ver, max_inclusive=(op == "<="))
    return spec if ("min" in spec or "max" in spec) else None


def in_spec(installed: Optional[str], spec: Dict[str, Any]) -> Optional[bool]:
    v = parse_version(installed)
    if v is None:
        return None
    kind = spec.get("kind", "exact")
    if kind == "exact":
        want = parse_version(spec.get("version"))
        return None if want is None else compare(v, want) == 0
    if kind == "train_all":
        train = parse_version(spec.get("train"))
        return None if train is None else v[:len(train)] == train
    if kind == "range":
        if "min" in spec:
            c = compare(v, parse_version(spec["min"]))
            if c < 0 or (c == 0 and not spec.get("min_inclusive", True)):
                return False
        if "max" in spec:
            c = compare(v, parse_version(spec["max"]))
            if c > 0 or (c == 0 and not spec.get("max_inclusive", True)):
                return False
        return True
    return None
