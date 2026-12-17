"""
Index FTS5 local pour la recherche textuelle RAG.
Alimenté depuis devices, findings, scores et extraits de configuration.
"""

from __future__ import annotations

import re
from typing import List

from naica.database import db
from naica.status import reachability_label
from naica.security.redaction import redact_sensitive_text


def _config_excerpts(running_config: str, max_lines: int = 12) -> List[str]:
    """Extrait les lignes de config les plus pertinentes pour l'audit (secrets expurgés)."""
    if not running_config:
        return []
    safe_config = redact_sensitive_text(running_config)
    keywords = re.compile(
        r"transport input|snmp-server|ip http|spanning-tree|vlan|trunk|"
        r"enable secret|access-class|line vty|username|aaa|ntp|logging",
        re.I,
    )
    hits = [ln.strip() for ln in safe_config.splitlines() if keywords.search(ln)]
    return hits[:max_lines] if hits else safe_config.splitlines()[:6]


def rebuild_index() -> int:
    """
    Reconstruit l'index FTS5 depuis la base NAICA.
    Retourne le nombre de documents indexés.
    """
    db.init_rag_fts()
    documents: list[tuple] = []

    for dev in db.list_devices():
        hostname = dev["hostname"]
        site = dev.get("site", "")
        dev_id = dev["id"]

        score_row = db.get_latest_score(dev_id)
        score_txt = f"score conformité {score_row['score']}/100" if score_row else "score non calculé"
        reach = reachability_label(dev)
        meta = (
            f"Équipement {hostname} IP {dev.get('ip')} site {site} "
            f"rôle {dev.get('role')} protocole {dev.get('protocol')} {reach} {score_txt}"
        )
        documents.append(("device", str(dev_id), hostname, site, meta))

        cfg = db.get_latest_config(dev_id)
        if cfg and cfg.get("running_config"):
            excerpts = _config_excerpts(cfg["running_config"])
            if excerpts:
                content = f"Config {hostname} : " + " | ".join(excerpts)
                documents.append(("config", str(cfg["id"]), hostname, site, content[:2000]))

    for f in db.list_active_findings():
        content = (
            f"Non-conformité {f['rule_id']} {f['rule_name']} "
            f"[{f['severity']}] sur {f.get('hostname')} site {f.get('site')} : {f['description']}"
        )
        documents.append(("finding", str(f["id"]), f.get("hostname", ""), f.get("site", ""), content))

    for c in db.list_active_cves(min_cvss=0):
        content = (
            f"CVE {c['cve_id']} CVSS {c['cvss_score']} sur {c.get('hostname')} "
            f"site {c.get('site')} IOS {c.get('ios_version')} : {c.get('description', '')[:200]}"
        )
        documents.append(("cve", str(c["id"]), c.get("hostname", ""), c.get("site", ""), content))

    count = db.rag_reindex(documents)
    return count