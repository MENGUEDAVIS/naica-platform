"""Bounded, versioned parsers for structured advisories, not HTML scraping."""
import csv
from datetime import datetime
from email.utils import parsedate_to_datetime
import io
import json
import math
import re
import xml.etree.ElementTree as ET

from naica.watch import versions as _vs

MAX_BYTES = 4 * 1024 * 1024
MAX_ITEMS = 10000
PARSER_VERSION = "r4-watch-1"
CVE = re.compile(r"^CVE-\d{4}-\d{4,19}$")


class InvalidFeed(ValueError):
    pass


def _text(value, limit=2000):
    if value is None:
        return ""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise InvalidFeed("invalid_text")
    return re.sub(r"<[^>]*>", " ", str(value)).strip()[:limit]


def _list(value):
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise InvalidFeed("invalid_or_oversized_list")
    return value


def _obj(value):
    if not isinstance(value, dict):
        raise InvalidFeed("expected_object")
    return value


def _date(value):
    if not value:
        return None
    text = _text(value, 100)
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
        return text
    except ValueError:
        try:
            return parsedate_to_datetime(text).isoformat()
        except (ValueError, TypeError):
            raise InvalidFeed("invalid_date")


def _number(value, maximum=1):
    try:
        score = float(value)
    except (ValueError, TypeError):
        raise InvalidFeed("invalid_score")
    if isinstance(value, bool) or not math.isfinite(score) or not 0 <= score <= maximum:
        raise InvalidFeed("invalid_score")
    return score


def _cve(value):
    text = _text(value, 64).upper()
    if not CVE.fullmatch(text):
        raise InvalidFeed("invalid_cve")
    return text


def _item(external_id, title, *, kind="VULNERABILITY", vendor=None, cves=None, **kw):
    external_id = _text(external_id, 300)
    if not external_id:
        raise InvalidFeed("missing_external_id")
    item = {"external_id": external_id, "kind": kind, "vendor": vendor,
            "title": _text(title, 500) or external_id, "summary": "", "cve_ids": cves or [],
            "selectors": [], "factors": {}, "source_type": "EXTERNAL", "advisory_id": None}
    item.update(kw)
    item["published_at"] = _date(item.get("published_at"))
    item["updated_at"] = _date(item.get("updated_at"))
    return item


def _json(payload):
    if isinstance(payload, (str, bytes)):
        try:
            payload = json.loads(payload)
        except (ValueError, RecursionError, UnicodeError):
            raise InvalidFeed("invalid_json")
    return _obj(payload)


def _psirt(doc, context):
    out = []
    for adv in _list(doc.get("advisories")):
        adv = _obj(adv)
        cves = adv.get("cves", [])
        if isinstance(cves, str):
            cves = [v.strip() for v in cves.split(",") if v.strip()]
        factors = {}
        if adv.get("cvssBaseScore") not in (None, ""):
            factors["cvss"] = _number(adv["cvssBaseScore"], 10)
        item = _item(adv.get("advisoryId"), adv.get("advisoryTitle"), vendor="cisco", advisory_id=_text(adv.get("advisoryId"), 200) or None,
            cves=[_cve(v) for v in _list(cves)], summary=_text(adv.get("summary")),
            severity=_text(adv.get("sir"), 30), url=_text(adv.get("publicationUrl"), 1000),
            published_at=adv.get("firstPublished"), updated_at=adv.get("lastUpdated"), factors=factors)
        # Query context is evidence of candidate retrieval, not applicability proof.
        if context.get("os_family") and context.get("version"):
            item["selectors"] = [{"vendor": "cisco", "product_family": _text(context["os_family"], 80).lower(),
                                   "version": _text(context["version"], 100), "basis": "psirt_query_context"}]
        out.append(item)
    return out


def _eox(doc, context):
    out = []
    for row in _list(doc.get("EOXRecord")):
        row = _obj(row)
        if row.get("EOXError"):
            continue
        pid = context.get("pid") or row.get("EOXInputValue") or row.get("EOLProductID")
        if not isinstance(pid, str) or not pid.strip():
            raise InvalidFeed("eox_exact_pid_required")
        milestones = {}
        for key, field in (("end_of_sale", "EndOfSaleDate"), ("last_date_of_support", "LastDateOfSupport"),
                           ("end_of_security_support", "EndOfSecurityVulSupportDate")):
            raw = row.get(field)
            if raw is not None:
                raw = _obj(raw).get("value")
            milestones[key] = _date(raw) if raw else None
        out.append(_item(pid.upper(), "Cisco lifecycle: " + pid, kind="LIFECYCLE", vendor="cisco",
            product_id=pid.upper(), factors={"milestones": milestones},
            url=_text(row.get("LinkToProductBulletinURL"), 1000),
            selectors=[{"vendor": "cisco", "product_id": pid.upper(), "basis": "eox_exact_pid"}]))
    return out


def _kev(doc):
    rows = _list(doc.get("vulnerabilities"))
    if not isinstance(doc.get("catalogVersion"), str) or doc.get("count") != len(rows):
        raise InvalidFeed("kev_schema_changed")
    _date(doc.get("dateReleased"))
    out = []
    for row in rows:
        row = _obj(row)
        cve = _cve(row.get("cveID"))
        out.append(_item(cve, row.get("vulnerabilityName"), kind="EXPLOITED_VULNERABILITY",
            vendor=_text(row.get("vendorProject"), 100).lower(), cves=[cve],
            product_family=_text(row.get("product"), 150), summary=_text(row.get("shortDescription")),
            published_at=row.get("dateAdded"), factors={"cisa_kev": True,
                "required_action": _text(row.get("requiredAction")), "cisa_due_date": _date(row.get("dueDate")),
                "deadline_scope": "CISA directive scope; not automatically an enterprise deadline"}))
    return out


def _epss(payload):
    rows = None
    if isinstance(payload, (str, bytes)):
        text = payload.decode("utf-8-sig") if isinstance(payload, bytes) else payload.lstrip("\ufeff")
        if not text.lstrip().startswith("{"):
            # FIRST daily CSV has one metadata comment, then cve,epss,percentile.
            text = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
            reader = csv.DictReader(io.StringIO(text))
            if not {"cve", "epss", "percentile"} <= set(reader.fieldnames or []):
                raise InvalidFeed("epss_csv_schema_changed")
            rows = []
            for row in reader:
                rows.append(row)
                if len(rows) > MAX_ITEMS:
                    raise InvalidFeed("too_many_items")
    if rows is None:
        rows = _list(_json(payload).get("data"))
    return [_item(_cve(_obj(row).get("cve")), "FIRST EPSS " + _cve(row.get("cve")), kind="ENRICHMENT",
                  cves=[_cve(row.get("cve"))], published_at=row.get("date"),
                  factors={"epss_score": _number(row.get("epss")), "epss_percentile": _number(row.get("percentile"))}) for row in rows]


FG_ADVISORY = re.compile(r"FG-IR-\d{2}-\d+", re.I)


def _csaf_product_map(tree):
    """product_id -> {family, selector}. Real Fortinet documents describe versions as branch names under a product
    branch ('FortiOS/>=7.4.0|<=7.4.12', 'FortiOS/7.0 all versions', 'FortiOS/8.0.0'); exact simple CPE 2.3 is also read."""
    products = {}

    def add(product, family):
        product = _obj(product)
        pid = _text(product.get("product_id"), 200)
        if not pid or pid in products:
            raise InvalidFeed("ambiguous_csaf_product")
        selector = None
        cpe = _obj(product.get("product_identification_helper", {})).get("cpe", "")
        if isinstance(cpe, str) and "\\" not in cpe:
            parts = cpe.split(":")
            if len(parts) == 13 and parts[:2] == ["cpe", "2.3"] and parts[3].lower() == "fortinet" and parts[4] not in ("", "*", "-") and parts[5] not in ("", "*", "-"):
                selector = {"kind": "exact", "vendor": "fortinet", "product_family": parts[4].lower(), "version": parts[5],
                            "basis": "csaf_known_affected_exact_cpe", "product_id": pid}
        products[pid] = {"family": family, "selector": selector, "name": _text(product.get("name"), 200)}

    def walk(nodes, family, depth=0):
        if depth > 20:
            raise InvalidFeed("csaf_tree_too_deep")
        for node in _list(nodes):
            node = _obj(node)
            fam = family
            if node.get("category") == "product":
                fam = _text(node.get("name"), 120)
            if "product" in node:
                add(node["product"], fam)
                if products[_text(node["product"].get("product_id"), 200)]["selector"] is None \
                        and node.get("category") in ("product_version", "product_version_range") and fam:
                    spec = _vs.parse_spec(_text(node.get("name"), 200).split("/", 1)[-1])
                    if spec:
                        pid = _text(node["product"].get("product_id"), 200)
                        products[pid]["selector"] = {**spec, "vendor": "fortinet", "product_family": fam.lower(),
                                                     "basis": "csaf_" + node["category"], "product_id": pid}
            if node.get("branches"):
                walk(node["branches"], fam, depth + 1)

    for product in _list(tree.get("full_product_names", [])):
        add(product, None)
    walk(tree.get("branches", []), None)
    return products


_NOT_AFFECTED_ID = re.compile(r"^(?P<fam>[A-Za-z][A-Za-z ]*?)[- /](?P<ver>\d+(?:\.\d+)*)$")


def _csaf(doc):
    document = _obj(doc.get("document"))
    if document.get("csaf_version") != "2.0":
        raise InvalidFeed("unsupported_csaf_version")
    tracking = _obj(document.get("tracking"))
    advisory = _text(tracking.get("id"), 200)
    if not advisory:
        raise InvalidFeed("missing_csaf_tracking")
    products = _csaf_product_map(_obj(doc.get("product_tree", {})))
    common = dict(vendor="fortinet", advisory_id=advisory.upper(), published_at=tracking.get("initial_release_date"),
                  updated_at=tracking.get("current_release_date"))
    vulns = doc.get("vulnerabilities")
    if vulns is None or vulns == []:
        # Valid but carries no structured affected-product data (e.g. third-party component bulletins): keep it,
        # never invent applicability from its title.
        return [_item(advisory.upper(), document.get("title"), kind="ADVISORY", factors={"structured_scope": "none"}, **common)]
    out = []
    for index, vulnerability in enumerate(_list(vulns)):
        vulnerability = _obj(vulnerability)
        cves = [_cve(vulnerability["cve"])] if vulnerability.get("cve") else []
        status = _obj(vulnerability.get("product_status", {}))
        affected = _list(status.get("known_affected", []))
        if any(not isinstance(pid, str) or pid not in products for pid in affected):
            raise InvalidFeed("unknown_csaf_product_reference")
        selectors = [products[pid]["selector"] for pid in affected if products[pid]["selector"]]
        not_affected = []
        for pid in _list(status.get("known_not_affected", [])):
            ref = products.get(pid) if isinstance(pid, str) else None
            if ref and ref["selector"] and ref["selector"].get("kind") == "exact":
                not_affected.append(dict(ref["selector"]))
            elif isinstance(pid, str) and _NOT_AFFECTED_ID.match(pid.strip()):
                m = _NOT_AFFECTED_ID.match(pid.strip())
                not_affected.append({"kind": "exact", "vendor": "fortinet", "product_family": m.group("fam").strip().lower(),
                                     "version": m.group("ver"), "basis": "csaf_known_not_affected_id", "product_id": pid})
        summaries = [_text(_obj(n).get("text")) for n in _list(vulnerability.get("notes", [])) if isinstance(n, dict)]
        remediations = [_obj(r) for r in _list(vulnerability.get("remediations", []))]
        fix = [r for r in remediations if r.get("category") == "vendor_fix"]
        factors = {"unresolved_product_ids": [pid for pid in affected if products[pid]["selector"] is None],
                   "known_affected_product_ids": affected, "known_not_affected": not_affected,
                   "fix_available": bool(fix), "fix_text": _text(fix[0].get("details"), 800) if fix else "",
                   "mitigation_available": any(r.get("category") == "mitigation" for r in remediations)}
        scores = []
        for score in _list(vulnerability.get("scores", [])):
            cvss = _obj(score).get("cvss_v3")
            if cvss:
                scores.append(_number(_obj(cvss).get("baseScore"), 10))
        if scores:
            factors["cvss"] = max(scores)
        out.append(_item(advisory.upper() + ":" + (cves[0] if cves else str(index)), vulnerability.get("title") or document.get("title"),
                         cves=cves, summary=" ".join(summaries)[:2000], selectors=selectors, factors=factors, **common))
    return _merge_same_cve(out)


def _merge_same_cve(items):
    """Real CSAF documents may list one CVE in several vulnerability entries (per product group): merge them instead of failing."""
    merged = {}
    for it in items:
        cur = merged.get(it["external_id"])
        if cur is None:
            merged[it["external_id"]] = it
            continue
        seen = {json.dumps(x, sort_keys=True) for x in cur["selectors"]}
        cur["selectors"] += [x for x in it["selectors"] if json.dumps(x, sort_keys=True) not in seen]
        f, g = cur["factors"], it["factors"]
        for key in ("known_not_affected", "unresolved_product_ids", "known_affected_product_ids"):
            have = {json.dumps(x, sort_keys=True) for x in f.get(key, [])}
            f[key] = f.get(key, []) + [x for x in g.get(key, []) if json.dumps(x, sort_keys=True) not in have]
        f["fix_available"] = f.get("fix_available") or g.get("fix_available")
        f["mitigation_available"] = f.get("mitigation_available") or g.get("mitigation_available")
        if isinstance(g.get("cvss"), (int, float)):
            f["cvss"] = max(f.get("cvss", 0), g["cvss"])
        if not f.get("fix_text"):
            f["fix_text"] = g.get("fix_text", "")
    return list(merged.values())


def _rss(payload):
    if not isinstance(payload, (str, bytes)):
        raise InvalidFeed("rss_text_required")
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    # Reject alternate encodings, DTDs and entities before the stdlib XML parser.
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise InvalidFeed("rss_utf8_required")
    if "\x00" in text or re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I):
        raise InvalidFeed("unsafe_xml")
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError):
        raise InvalidFeed("invalid_rss")
    if root.tag != "rss" or root.find("channel") is None:
        raise InvalidFeed("rss_schema_changed")
    csaf_link = "{https://fortiguard.fortinet.com/rss/ns/csaf}link"
    rows = _list(root.findall("./channel/item"))
    out = []
    for row in rows:
        title, summary, link = row.findtext("title"), row.findtext("description"), row.findtext("link")
        guid = row.findtext("guid") or link
        m = FG_ADVISORY.search(guid or "") or FG_ADVISORY.search(link or "")
        advisory = m.group(0).upper() if m else None
        cves = sorted(set(re.findall(r"\bCVE-\d{4}-\d{4,19}\b", (title or "") + " " + (summary or ""), re.I)))
        factors = {"rss_discovery_only": True}
        sm = re.search(r"CVSSv3 Score:\s*</strong>\s*([0-9]+(?:\.[0-9]+)?)", summary or "", re.I)
        if sm and 0 <= float(sm.group(1)) <= 10:
            factors["cvss"] = float(sm.group(1))
        csaf_url = (row.findtext(csaf_link) or "").strip()
        if csaf_url:
            factors["csaf_url"] = csaf_url[:500]
        out.append(_item(advisory or guid, title, kind="ADVISORY_DISCOVERY", vendor="fortinet", advisory_id=advisory,
                         cves=[_cve(c.upper()) for c in cves], summary=_text(summary), url=_text(link, 1000),
                         published_at=row.findtext("pubDate"), factors=factors))
    return out


def _nvd(doc):
    out = []
    for entry in _list(doc.get("vulnerabilities")):
        row = _obj(_obj(entry).get("cve"))
        cve = _cve(row.get("id"))
        factors = {}
        metrics = _obj(row.get("metrics", {}))
        for metric in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            if metrics.get(metric):
                scores = [_number(_obj(_obj(s).get("cvssData")).get("baseScore"), 10) for s in _list(metrics[metric])]
                factors["cvss"] = max(scores)
                break
        summary = ""
        descs = row.get("descriptions")
        if isinstance(descs, list):
            for lang in ("fr", "en"):
                found = next((d.get("value") for d in descs if isinstance(d, dict) and d.get("lang") == lang and d.get("value")), None)
                if found:
                    summary = _text(found)
                    break
        out.append(_item(cve, "NVD enrichment " + cve, kind="ENRICHMENT", cves=[cve], summary=summary, factors=factors,
                         published_at=row.get("published"), updated_at=row.get("lastModified")))
    return out


def parse(source_id, payload, context=None):
    """Normalize one bounded payload atomically; malformed entries fail the run."""
    try:
        size = len(payload.encode("utf-8")) if isinstance(payload, str) else len(payload) if isinstance(payload, bytes) else len(json.dumps(payload, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError, RecursionError, UnicodeError):
        raise InvalidFeed("invalid_payload")
    if size > MAX_BYTES:
        raise InvalidFeed("feed_too_large")
    try:
        if source_id == "first_epss":
            items = _epss(payload)
        elif source_id == "fortinet_rss":
            items = _rss(payload)
        else:
            doc = _json(payload)
            parsers = {"cisco_psirt": lambda: _psirt(doc, context or {}), "cisco_eox": lambda: _eox(doc, context or {}),
                       "cisa_kev": lambda: _kev(doc), "fortinet_csaf": lambda: _csaf(doc), "nvd": lambda: _nvd(doc)}
            if source_id not in parsers:
                raise InvalidFeed("unknown_source")
            items = parsers[source_id]()
        if len(items) > MAX_ITEMS or len({i["external_id"] for i in items}) != len(items):
            raise InvalidFeed("duplicate_or_oversized_items")
        return items
    except (KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise InvalidFeed("schema_changed") from exc
