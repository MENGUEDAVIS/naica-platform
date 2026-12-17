"""
Construction déterministe du contexte RAG depuis la base NAICA.
Parse les intentions courantes (site, score, Telnet, sévérité…) puis interroge SQLite.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from naica.database import db
from naica.status import classify_reachability, reachability_label
from naica.rag import device_focus as focus

KNOWN_SITES = [
    "Bonaberi", "Beach", "Yaounde", "Bafoussam",
    "Garoua", "Bertoua", "Ngaoundere",
]

# Correspondance mot-clé -> identifiant de règle du moteur CIS (naica/analyze/cis_engine.RULES).
# Doit rester aligné avec les identifiants réels, sinon le contexte renvoie les mauvais équipements.
RULE_KEYWORDS = {
    "telnet": "CIS-1.5.2",      # No Telnet on VTY
    "ssh": "CIS-1.5.2",
    "snmp": "CIS-3.2.1",        # SNMP community not default
    "community": "CIS-3.2.1",
    "http": "CIS-1.3.1",        # HTTP server disabled
    "stp": "ISO-A.8.14",        # Rapid-PVST or MSTP
    "vlan": "ANSSI-R15",        # Management VLAN not 1
    "trunk": "ANSSI-R12",       # Explicit allowed VLAN on trunks
    "acl": "CIS-1.5.3",         # VTY access-class ACL
    "enable": "CIS-1.1.2",      # enable secret only (no type 7)
}

SEVERITY_KEYWORDS = {
    "critique": "CRITIQUE",
    "critical": "CRITIQUE",
    "haute": "HAUTE",
    "high": "HAUTE",
    "moyenne": "MOYENNE",
    "medium": "MOYENNE",
}

ROLE_KEYWORDS = {
    "core": "core",
    "cœur": "core",
    "coeur": "core",
    "distribution": "distribution",
    "access": "access",
    "poe": "poe",
    "firewall": "firewall",
}


@dataclass
class QueryIntent:
    site: Optional[str] = None
    hostname: Optional[str] = None
    score_op: Optional[str] = None
    score_value: Optional[int] = None
    rule_id: Optional[str] = None
    telnet_vty: bool = False
    telnet_protocol: bool = False
    unreachable: bool = False
    reachable: bool = False
    severity: Optional[str] = None
    role: Optional[str] = None
    cve: bool = False
    keywords: List[str] = field(default_factory=list)


def parse_question(question: str) -> QueryIntent:
    """Extrait les filtres structurés d'une question en langage naturel."""
    q = question.strip()
    q_lower = q.lower()
    intent = QueryIntent()

    for site in KNOWN_SITES:
        if site.lower() in q_lower:
            intent.site = site
            break
        # variantes sans accent
        norm = site.lower().replace("é", "e")
        if norm in q_lower.replace("é", "e"):
            intent.site = site
            break

    host_match = re.search(r"\b(CMA[A-Z0-9]+|CM[0-9A-Z]+)\b", q, re.I)
    if host_match:
        intent.hostname = host_match.group(1).upper()

    score_match = re.search(
        r"score\s*(?:de\s+conformit[ée]\s*)?([<>=≤≥]|inf[ée]rieur|sup[ée]rieur)\s*(\d+)",
        q_lower,
    )
    if score_match:
        op_raw, val = score_match.group(1), int(score_match.group(2))
        if op_raw in ("<", "≤", "inférieur", "inferieur"):
            intent.score_op, intent.score_value = "<", val
        elif op_raw in (">", "≥", "supérieur", "superieur"):
            intent.score_op, intent.score_value = ">", val
        else:
            intent.score_op, intent.score_value = "=", val

    if "telnet" in q_lower:
        if any(w in q_lower for w in ("vty", "actif", "activé", "active", "autorisé", "ouvert", "non-conform")):
            intent.telnet_vty = True
            intent.rule_id = "CIS-1.5.2"
        elif any(w in q_lower for w in ("protocole", "collecte", "connexion", "reachable", "joignable")):
            intent.telnet_protocol = True
        else:
            intent.telnet_vty = True
            intent.rule_id = "CIS-1.5.2"

    if any(w in q_lower for w in ("hors ligne", "indisponible", "injoignable", "down", "offline")):
        intent.unreachable = True
    if any(w in q_lower for w in ("en ligne", "joignable", "reachable", "online")):
        intent.reachable = True

    for kw, sev in SEVERITY_KEYWORDS.items():
        if kw in q_lower:
            intent.severity = sev
            break

    for kw, role in ROLE_KEYWORDS.items():
        if re.search(rf"\b{re.escape(kw)}\b", q_lower):
            intent.role = role
            break

    if "cve" in q_lower or "vulnérabilit" in q_lower or "vulnerabil" in q_lower:
        intent.cve = True

    for kw, rule in RULE_KEYWORDS.items():
        if kw in q_lower and not intent.rule_id:
            intent.rule_id = rule

    intent.keywords = [w for w in re.findall(r"\w{4,}", q_lower) if w not in ("quel", "quels", "quelle", "equipement", "équipement")]
    return intent


def _latest_score_subquery() -> str:
    return """
        (SELECT score FROM compliance_scores cs2
         WHERE cs2.device_id = d.id ORDER BY cs2.scored_at DESC LIMIT 1)
    """


def query_structured(intent: QueryIntent) -> List[Dict[str, Any]]:
    """Requête SQL déterministe selon l'intention détectée."""
    score_expr = _latest_score_subquery()
    sql = f"""
        SELECT d.id, d.hostname, d.ip, d.site, d.role, d.protocol,
               d.is_reachable, d.is_online, d.last_ping, d.last_seen, {score_expr} AS score
        FROM devices d
        WHERE 1=1
    """
    params: list = []

    if intent.site:
        sql += " AND d.site = ?"
        params.append(intent.site)
    if intent.hostname:
        sql += " AND d.hostname LIKE ?"
        params.append(f"%{intent.hostname}%")
    if intent.role:
        sql += " AND d.role = ?"
        params.append(intent.role)
    if intent.reachable:
        sql += " AND d.is_reachable = 1"
    if intent.unreachable:
        sql += " AND d.is_reachable = 0"
    if intent.telnet_protocol:
        sql += " AND d.protocol = 'telnet'"
    if intent.score_op and intent.score_value is not None:
        sql += f" AND {score_expr} {intent.score_op} ?"
        params.append(intent.score_value)

    sql += " ORDER BY d.site, d.hostname"

    with db.get_conn() as conn:
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]

    if intent.telnet_vty or intent.rule_id:
        rule = intent.rule_id or "CIS-1.5.2"
        findings = db.list_active_findings()
        by_device = {}
        for f in findings:
            if f.get("rule_id") == rule:
                by_device.setdefault(f["device_id"], []).append(f)
        rows = [r for r in rows if r["id"] in by_device]
        for r in rows:
            r["findings"] = by_device.get(r["id"], [])

    if intent.severity:
        findings = db.list_active_findings(severity=intent.severity)
        device_ids = {f["device_id"] for f in findings}
        if intent.site:
            device_ids = {f["device_id"] for f in findings if f.get("site") == intent.site}
        rows = [r for r in rows if r["id"] in device_ids]
        for r in rows:
            r["findings"] = [f for f in findings if f["device_id"] == r["id"]]

    if intent.cve:
        cves = db.list_active_cves()
        cve_by_dev = {}
        for c in cves:
            cve_by_dev.setdefault(c["device_id"], []).append(c)
        if rows:
            rows = [r for r in rows if r["id"] in cve_by_dev]
        else:
            rows = []
            for dev_id, cve_list in cve_by_dev.items():
                dev = db.get_device(dev_id)
                if not dev:
                    continue
                if intent.site and dev.get("site") != intent.site:
                    continue
                score_row = db.get_latest_score(dev_id)
                rows.append({
                    **dev,
                    "score": score_row["score"] if score_row else None,
                    "cves": cve_list,
                })
        for r in rows:
            r["cves"] = cve_by_dev.get(r["id"], [])

    return rows


def search_fts(question: str, limit: int = 8) -> List[Dict[str, Any]]:
    """Recherche plein-texte sur l'index RAG (FTS5)."""
    return db.rag_search(question, limit=limit)


def _tagged_devices_context(question: str, allowed: Any = None):
    """Contexte riche pour les équipements taggés avec @hostname (config + état)."""
    from naica.parsers import parse_services
    tags = re.findall(r"@([A-Za-z0-9._\-]+)", question)
    lines: List[str] = []
    sources: List[Dict[str, Any]] = []
    seen = set()
    for tag in tags:
        key = tag.lower()
        if key in seen:
            continue
        seen.add(key)
        d = db.get_device_by_hostname(tag) or db.get_device_by_hostname(tag.upper())
        if not d:
            continue
        sc = db.get_latest_score(d["id"])
        findings = db.list_active_findings(device_id=d["id"]) if (allowed is None or "conformite" in allowed) else []
        cves = db.list_active_cves(device_id=d["id"], min_cvss=0) if (allowed is None or "vulnerabilites" in allowed) else []
        cfg = db.get_last_config(d["id"])
        services = parse_services(cfg.get("running_config", "") if cfg else "")
        lines.append(f"\nÉQUIPEMENT CIBLÉ @{d['hostname']} :")
        lines.append(
            f"  IP {d.get('ip')} · site {d.get('site')} · rôle {d.get('role')} · "
            f"modèle {d.get('model') or '?'} · {reachability_label(d)} · "
            f"score {sc['score'] if sc else 'N/A'}/100"
        )
        active = [s for s in services if s["status"] != "off"]
        if active:
            lines.append("  Services actifs : " + ", ".join(
                f"{s['name']}{(':' + str(s['port'])) if s['port'] else ''}"
                f"{' (à risque)' if s['status'] == 'warn' else ''}" for s in active))
        if findings:
            lines.append(f"  Non-conformités ({len(findings)}) : " + "; ".join(
                f"{f['rule_id']} [{f['severity']}]" for f in findings[:10]))
        if cves:
            crit = sum(1 for c in cves if (c.get("cvss_score") or 0) >= 9)
            mx = max((c.get("cvss_score") or 0) for c in cves)
            lines.append(f"  CVE : {len(cves)} active(s), {crit} critique(s), CVSS max {mx}")
        sources.append({
            "type": "device", "hostname": d["hostname"], "ip": d.get("ip"),
            "site": d.get("site"), "role": d.get("role"),
            "score": sc["score"] if sc else None, "is_reachable": bool(d.get("is_reachable")),
        })
    return lines, sources


_OUTAGE_WORDS = ("panne", "pourquoi", "injoignable", "hors ligne", "coupure", "down", "ne répond")


def _diagnose(question: str, targets: List[str], site: Optional[str], known: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Explications issues du moteur de panne : pour les équipements cités, sinon pour le site si la question porte sur une panne."""
    if not targets and not (site and any(w in question.lower() for w in _OUTAGE_WORDS)):
        return []
    from naica.analyze.outage_rca import analyze
    from naica.site_intel import build_site_topology
    by_name = {d.get("hostname"): d for d in known}
    cache: Dict[str, Dict[str, Any]] = {}

    def analysis(name: str) -> Dict[str, Any]:
        if name not in cache:
            try:
                cache[name] = analyze(build_site_topology(name))
            except Exception:  # noqa: BLE001 - analyse indisponible : dit tel quel, jamais inventé
                cache[name] = {"unavailable": True}
        return cache[name]

    out: List[Dict[str, Any]] = []
    for host in targets[:5]:
        d = by_name.get(host) or {}
        res = analysis(d.get("site")) if d.get("site") else {"unavailable": True}
        lines = (["Analyse de panne indisponible pour cet équipement."] if res.get("unavailable")
                 else focus.explain_device(host, res, d))
        out.append({"title": f"{host} ({d.get('ip')}) — {d.get('site')}, {d.get('role')}", "lines": lines})
    if not targets and site:
        res = analysis(site)
        lines = ["Analyse de panne indisponible pour ce site."] if res.get("unavailable") else [res.get("headline") or "Aucun résultat."]
        if res.get("unverified"):
            lines.append("Non vérifiables : " + ", ".join(res["unverified"][:8]) + ".")
        if res.get("domains"):
            lines.append("La cause reste probable tant qu'elle n'est pas vérifiée sur place.")
        out.append({"title": f"Site {site}", "lines": lines})
    return out


def build_context(question: str, allowed: Any = None) -> Dict[str, Any]:
    """
    Assemble le contexte factuel pour le chat.
    Retourne des faits structurés + sources citables.
    """
    # `allowed` : vues lisibles du compte (None = non restreint). L'assistant ne lit que ce que l'interface montrerait.
    def can(view: str) -> bool:
        return allowed is None or view in allowed

    intent = parse_question(question)
    # Équipements et sites reconnus d'après la base, quels que soient leurs noms.
    known = db.list_devices() if can("parc") else []
    targets = focus.mentioned_devices(question, known)
    site = focus.mentioned_site(question, known)
    if site:
        intent.site = site
    if targets:
        # Question sur des équipements précis : on ne répond que sur eux (les autres filtres ne s'appliquent pas).
        intent.hostname = None
        rows = query_structured(QueryIntent(cve=intent.cve))
        structured = [r for r in rows if r.get("hostname") in targets]
        if not structured:
            structured = [r for r in query_structured(QueryIntent()) if r.get("hostname") in targets]
        fts_hits = []
    else:
        structured = query_structured(intent) if can("parc") else []
        fts_hits = search_fts(question, limit=6) if can("parc") else []
    diagnosis = _diagnose(question, targets, intent.site, known) if (can("pannes") or can("cartographie")) else []
    if not can("vulnerabilites"):
        for _r in structured:
            _r.pop("cves", None)
    if not can("conformite"):
        for _r in structured:
            _r.pop("findings", None)

    # Contexte de base TOUJOURS fourni (peu coûteux) : donne une assise à l'assistant
    q_lower = question.lower()
    if can("parc"):
        stats = db.get_global_stats()
        stats["site_scores"] = db.get_latest_scores_by_site() if can("conformite") else {}
    else:
        stats = {}
    top_findings = db.get_top_findings(limit=10) if can("conformite") else []

    sources: List[Dict[str, Any]] = []
    for row in structured:
        src = {
            "type": "device",
            "hostname": row.get("hostname"),
            "ip": row.get("ip"),
            "site": row.get("site"),
            "score": row.get("score"),
            "role": row.get("role"),
            "is_reachable": classify_reachability(row)[1],
            "reachability": reachability_label(row),
        }
        if row.get("findings"):
            src["findings"] = [
                {"rule_id": f["rule_id"], "severity": f["severity"], "description": f["description"]}
                for f in row["findings"][:5]
            ]
        if row.get("cves"):
            src["cves"] = [
                {"cve_id": c["cve_id"], "cvss": c["cvss_score"]}
                for c in row["cves"][:3]
            ]
        sources.append(src)

    for hit in fts_hits:
        from naica.security.redaction import redact_sensitive_text
        sources.append({
            "type": hit.get("source_type", "fts"),
            "hostname": hit.get("hostname"),
            "site": hit.get("site"),
            "excerpt": redact_sensitive_text((hit.get("content") or "")[:300]),
        })

    context_lines: List[str] = []
    context_lines.append(f"Question interprétée : site={intent.site}, score {intent.score_op}{intent.score_value}, "
                         f"rule={intent.rule_id}, telnet_vty={intent.telnet_vty}")

    if stats:
        context_lines.append(
            f"Statistiques globales : {stats['total_devices']} équipements, "
            f"score moyen {stats['avg_score']}/100, {stats['unreachable']} hors ligne, "
            + (f"{stats['critical_findings']} findings CRITIQUE." if can("conformite") else "")
        )
        for site, sc in (stats.get("site_scores") or {}).items():
            context_lines.append(f"  - Site {site} : score moyen {sc}/100")

    if structured:
        context_lines.append(f"Équipements correspondants ({len(structured)}) :")
        for row in structured:
            line = (
                f"  - {row['hostname']} ({row['ip']}) site={row['site']} "
                f"rôle={row['role']} score={row.get('score', 'N/A')}/100 "
                f"joignabilité={reachability_label(row)}"
            )
            context_lines.append(line)
            for f in _dedup_findings(row.get("findings")):
                fl = f"    → {f['rule_id']} [{f['severity']}] : {f['description']}"
                if f.get("remediation_cmd"):
                    fl += f"  (corriger : {f['remediation_cmd']})"
                context_lines.append(fl)
            for c in row.get("cves") or []:
                context_lines.append(f"    → CVE {c['cve_id']} CVSS {c['cvss_score']}")

    if top_findings:
        context_lines.append("Top non-conformités actives :")
        for tf in top_findings:
            context_lines.append(f"  - {tf['rule_id']} [{tf['severity']}] : {tf['count']} occurrences — {tf['rule_name']}")

    # Catalogue de remédiation (règle → commande + référence) : pour « comment corriger … »
    from naica.analyze.references import reference_for
    rem_seen: Dict[str, tuple] = {}
    for f in (db.list_active_findings() if can("conformite") else []):
        rid = f.get("rule_id")
        if rid and rid not in rem_seen and (f.get("remediation_cmd") or "").strip():
            rem_seen[rid] = (f.get("rule_name"), f["remediation_cmd"], reference_for(rid))
    if rem_seen:
        context_lines.append("Catalogue de remédiation (par règle) :")
        for rid, (name, cmd, ref) in sorted(rem_seen.items()):
            context_lines.append(f"  - {rid} ({name}) : `{cmd}` — réf. {ref['label']} ({ref['url']})")

    if fts_hits and not structured:
        from naica.security.redaction import redact_sensitive_text
        context_lines.append("Extraits indexés (FTS) :")
        for hit in fts_hits:
            context_lines.append(
                f"  - [{hit.get('source_type')}] {hit.get('hostname')} @ {hit.get('site')} : "
                f"{redact_sensitive_text((hit.get('content') or '')[:200])}"
            )

    if not structured and not fts_hits and not stats and not top_findings:
        # Dernier recours : liste des équipements du site mentionné
        if intent.site and can("parc"):
            devs = db.list_devices(site=intent.site)
            if devs:
                context_lines.append(f"Inventaire site {intent.site} ({len(devs)} équipements) :")
                for d in devs[:20]:
                    sc = db.get_latest_score(d["id"])
                    context_lines.append(
                        f"  - {d['hostname']} score={sc['score'] if sc else 'N/A'}"
                    )
                    sources.append({
                        "type": "device",
                        "hostname": d["hostname"],
                        "site": d["site"],
                        "score": sc["score"] if sc else None,
                    })

    # Équipements explicitement ciblés via @hostname → contexte prioritaire
    tag_lines, tag_sources = _tagged_devices_context(question, allowed) if can("parc") else ([], [])
    if tag_lines:
        context_lines = tag_lines + context_lines
        existing = {s.get("hostname") for s in tag_sources}
        sources = tag_sources + [s for s in sources if s.get("hostname") not in existing]

    has_data = bool(structured or fts_hits or stats or top_findings or tag_lines or len(context_lines) > 1)
    from naica.security.redaction import redact_sensitive_text

    if diagnosis:
        context_lines = ["ANALYSE DE PANNE (cause probable, jamais confirmée) :"] + [
            f"  {d['title']} : {' '.join(d['lines'])}" for d in diagnosis] + context_lines
        has_data = True

    return {
        "intent": intent,
        "diagnosis": diagnosis,
        "structured_results": structured,
        "fts_hits": fts_hits,
        "stats": stats,
        "top_findings": top_findings,
        "context_text": redact_sensitive_text("\n".join(context_lines)),
        "sources": sources,
        "has_data": has_data,
    }


def _dedup_findings(findings):
    """Une seule occurrence par règle (les findings peuvent contenir des doublons)."""
    seen, out = set(), []
    for f in findings or []:
        rid = f.get("rule_id")
        if rid not in seen:
            seen.add(rid)
            out.append(f)
    return out


def format_deterministic_answer(ctx: Dict[str, Any]) -> str:
    """Réponse 100 % déterministe sans LLM — fallback et mode strict.
    Formulation sobre, sans répétition."""
    if not ctx.get("has_data"):
        return (
            "Aucune donnée ne correspond à cette question dans la base actuelle. "
            "Reformulez (par exemple : un site, un seuil de score, une règle de sécurité), "
            "ou lancez une collecte puis une analyse."
        )

    lines = []
    structured = ctx.get("structured_results") or []
    diagnosis = ctx.get("diagnosis") or []
    if diagnosis:
        for d in diagnosis:
            lines.append(f"**{d['title']}**")
            lines.extend(f"- {text}" for text in d["lines"])
            host = d["title"].split(" (")[0]
            for row in structured:
                if row.get("hostname") == host:
                    for f in _dedup_findings(row.get("findings"))[:3]:
                        lines.append(f"- Non-conformité {f['rule_id']} : {f['description']}")
                    for c in (row.get("cves") or [])[:3]:
                        lines.append(f"- {c['cve_id']} (CVSS {c['cvss_score']})")
            lines.append("")
        lines.append("Sources : base NAICA — dernières mesures de ping et liens CDP/LLDP observés ; aucune inférence externe.")
        return "\n".join(lines)
    intent = ctx.get("intent")
    filtered_rule = getattr(intent, "rule_id", None) if intent else None
    LIMIT = 40

    if structured:
        n = len(structured)
        if filtered_rule:
            # Tous les équipements listés partagent la même règle : on l'annonce une fois.
            name = ""
            try:
                from naica.analyze.cis_engine import RULES
                name = RULES.get(filtered_rule, {}).get("name", "")
            except Exception:
                pass
            entete = f"**{n} équipement(s)** concernés par la règle {filtered_rule}"
            entete += f" ({name}) :" if name else " :"
            lines.append(entete)
        else:
            lines.append(f"**{n} équipement(s)** correspondent aux critères :")

        for row in structured[:LIMIT]:
            sc = row.get("score")
            status = focus.freshness_label(row, reachability_label(row))
            lines.append(
                f"- **{row['hostname']}** ({row['ip']}) — {row['site']}, "
                f"score {sc if sc is not None else 'n/d'}/100, {status}"
            )
            # On ne répète pas la règle filtrée ; on montre les autres findings éventuels.
            extra = [f for f in _dedup_findings(row.get("findings")) if f.get("rule_id") != filtered_rule]
            for f in extra[:3]:
                lines.append(f"  • {f['rule_id']} — {f['description']}")
            for c in (row.get("cves") or [])[:3]:
                lines.append(f"  • {c['cve_id']} (CVSS {c['cvss_score']})")
        if n > LIMIT:
            lines.append(f"… et {n - LIMIT} autre(s). Affinez la question pour réduire la liste.")
    elif ctx.get("stats"):
        s = ctx["stats"]
        lines.append(
            f"Parc : **{s['total_devices']}** équipements, score moyen **{s['avg_score']}/100**, "
            f"**{s['critical_findings']}** findings CRITIQUE, **{s['unreachable']}** hors ligne."
        )
    elif ctx.get("top_findings"):
        lines.append("Principales non-conformités :")
        for tf in ctx["top_findings"]:
            lines.append(f"- {tf['rule_id']} ({tf['count']}×) — {tf['rule_name']}")
    elif ctx.get("fts_hits"):
        lines.append("Passages trouvés dans l'index :")
        for hit in ctx["fts_hits"][:5]:
            lines.append(f"- {hit.get('hostname')} : {(hit.get('content') or '')[:150]}…")

    lines.append("")
    lines.append("Sources : base NAICA (SQLite), données collectées — aucune inférence externe.")
    return "\n".join(lines)