"""
NAICA — Audit global du parc (analyse de toute la base + configurations).

Agrège l'ensemble des non-conformités (écarts systémiques) et des vulnérabilités (CVE)
pour produire un rapport en 3 volets :
  1. Synthèse des écarts systémiques (récurrents sur le parc) ;
  2. Configuration type de durcissement (template IOS corrigeant ces écarts) ;
  3. Vulnérabilités : correction/atténuation des CVE (mise à niveau cible, palliatifs).

Repose sur les données réelles (findings + remediation_cmd + références, CVE + versions IOS).
L'IA rédige la synthèse et le template ; un repli déterministe garantit un rapport même sans LLM.
"""

from __future__ import annotations

import uuid
import threading
from typing import Any, Dict, List, Optional
from datetime import datetime

from naica.database import db
from naica.analyze.references import reference_for
from naica.ai_meta import ai_metadata, with_ai_disclaimer

# --- Exécution asynchrone des audits (évite le timeout ~30s du proxy front) ---
_audit_jobs: Dict[str, Dict[str, Any]] = {}
_audit_lock = threading.Lock()


def start_audit(kind: str, session_id=None, username=None) -> str:
    """Lance un audit (global ou par type) en arrière-plan. Retourne un job_id."""
    job_id = uuid.uuid4().hex[:12]
    with _audit_lock:
        if len(_audit_jobs) > 20:  # borne mémoire
            for k in list(_audit_jobs)[:-20]:
                _audit_jobs.pop(k, None)
        _audit_jobs[job_id] = {"status": "running", "result": None}

    def _run():
        try:
            fn = run_type_audit if kind == "type" else run_global_audit
            res = fn(session_id=session_id, username=username)
            with _audit_lock:
                _audit_jobs[job_id] = {"status": "done", "result": res}
        except Exception as e:
            import traceback
            traceback.print_exc()
            with _audit_lock:
                _audit_jobs[job_id] = {"status": "error", "result": {
                    "answer": f"Génération impossible : {e}", "llm_used": False,
                    "sources": [], "session_id": session_id,
                    **ai_metadata(llm_used=False, has_context=False), "grounded": False}}

    threading.Thread(target=_run, daemon=True).start()
    return job_id


def get_audit_job(job_id: str) -> Optional[Dict[str, Any]]:
    with _audit_lock:
        return _audit_jobs.get(job_id)


def _email_audit_async(title: str, answer: str, ai_generated: bool = False) -> None:
    """Envoie le rapport en PDF par e-mail (arrière-plan, non bloquant)."""
    def _run():
        try:
            from naica.notify.mail_notifier import send_audit_pdf
            send_audit_pdf(title, answer, ai_generated=ai_generated)
        except Exception as e:
            print(f"[AUDIT] envoi PDF e-mail: {e}")
    threading.Thread(target=_run, daemon=True).start()


def build_audit_context() -> Dict[str, Any]:
    """Agrège la base en une synthèse compacte et exploitable."""
    devices = db.list_devices()
    total = len(devices) or 1
    stats = db.get_global_stats()
    site_scores = db.get_latest_scores_by_site()

    # --- Écarts systémiques : findings agrégés par règle ---
    findings = db.list_active_findings()
    by_rule: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        rid = f.get("rule_id")
        if not rid:
            continue
        r = by_rule.setdefault(rid, {
            "rule_id": rid, "rule_name": f.get("rule_name"), "severity": f.get("severity"),
            "remediation_cmd": f.get("remediation_cmd"), "devices": set(),
        })
        r["devices"].add(f.get("hostname"))
    systemic = []
    for rid, r in by_rule.items():
        n = len(r["devices"])
        systemic.append({
            "rule_id": rid, "rule_name": r["rule_name"], "severity": r["severity"],
            "count": n, "pct": round(100 * n / total),
            "remediation_cmd": r["remediation_cmd"], "reference": reference_for(rid),
        })
    sev_order = {"CRITIQUE": 0, "HAUTE": 1, "MOYENNE": 2}
    systemic.sort(key=lambda x: (sev_order.get(x["severity"], 3), -x["count"]))

    # --- CVE : agrégation par version IOS et par CVE ---
    cves = db.list_active_cves(min_cvss=0)
    by_version: Dict[str, Dict[str, Any]] = {}
    by_cve: Dict[str, Dict[str, Any]] = {}
    for c in cves:
        ver = (c.get("ios_version") or "inconnue").strip()
        v = by_version.setdefault(ver, {"version": ver, "cve": set(), "devices": set(), "max_cvss": 0})
        v["cve"].add(c.get("cve_id"))
        v["devices"].add(c.get("hostname"))
        v["max_cvss"] = max(v["max_cvss"], c.get("cvss_score") or 0)
        cid = c.get("cve_id")
        cc = by_cve.setdefault(cid, {"cve_id": cid, "cvss": c.get("cvss_score") or 0, "devices": set()})
        cc["devices"].add(c.get("hostname"))
    versions = sorted(
        ({"version": v["version"], "cve": len(v["cve"]), "devices": len(v["devices"]), "max_cvss": v["max_cvss"]}
         for v in by_version.values()),
        key=lambda x: -x["cve"],
    )
    top_cve = sorted(
        ({"cve_id": c["cve_id"], "cvss": c["cvss"], "devices": len(c["devices"])} for c in by_cve.values()),
        key=lambda x: (-x["cvss"], -x["devices"]),
    )[:15]
    cve_critical = sum(1 for c in cves if (c.get("cvss_score") or 0) >= 9)

    # --- Inventaire : rôles / versions ---
    roles: Dict[str, int] = {}
    models: Dict[str, int] = {}
    for d in devices:
        roles[d.get("role") or "?"] = roles.get(d.get("role") or "?", 0) + 1
        m = (d.get("model") or d.get("os_version") or "inconnu")
        models[m] = models.get(m, 0) + 1

    # --- Texte de contexte compact pour le LLM ---
    L: List[str] = []
    L.append(f"PARC : {total} équipements, score moyen {stats['avg_score']}/100, "
             f"{stats['unreachable']} hors ligne, {stats['critical_findings']} findings CRITIQUE, "
             f"{stats['cve_critical']} CVE critiques.")
    L.append("Scores par site : " + ", ".join(f"{s}={sc}" for s, sc in sorted(site_scores.items())))
    L.append("Rôles : " + ", ".join(f"{k}×{v}" for k, v in sorted(roles.items(), key=lambda x: -x[1])))
    L.append("")
    L.append("ÉCARTS SYSTÉMIQUES (règle — sévérité — nb équipements/%% — remédiation — référence) :")
    for s in systemic:
        L.append(f"- {s['rule_id']} [{s['severity']}] {s['rule_name']} : {s['count']} équip. ({s['pct']}%%)"
                 f" | corriger : {s['remediation_cmd']} | réf. {s['reference']['label']}")
    L.append("")
    L.append("VULNÉRABILITÉS par version IOS (version — nb CVE — nb équip. — CVSS max) :")
    for v in versions[:20]:
        L.append(f"- {v['version']} : {v['cve']} CVE sur {v['devices']} équip. (CVSS max {v['max_cvss']})")
    L.append("Top CVE (id — CVSS — nb équip.) :")
    for c in top_cve:
        L.append(f"- {c['cve_id']} CVSS {c['cvss']} sur {c['devices']} équip.")

    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "total_devices": total,
        "stats": stats,
        "site_scores": site_scores,
        "systemic": systemic,
        "versions": versions,
        "top_cve": top_cve,
        "cve_critical": cve_critical,
        "roles": roles,
        "models": models,
        "context_text": "\n".join(L),
    }


def deterministic_audit(ctx: Dict[str, Any]) -> str:
    """Rapport structuré sans LLM (agrégations + template de durcissement data-driven)."""
    s = ctx["stats"]
    out: List[str] = []
    out.append(f"# Audit global du parc — {ctx['generated_at']}")
    out.append(f"\n**{ctx['total_devices']} équipements** · score moyen **{s['avg_score']}/100** · "
               f"{s['critical_findings']} constats critiques · {ctx['cve_critical']} CVE critiques.\n")

    out.append("## 1. Écarts systémiques (non-conformités récurrentes)\n")
    out.append("| Règle | Sévérité | Équip. | % parc |")
    out.append("|---|---|---:|---:|")
    for r in ctx["systemic"]:
        out.append(f"| {r['rule_id']} — {r['rule_name']} | {r['severity']} | {r['count']} | {r['pct']}% |")

    out.append("\n## 2. Configuration type de durcissement\n")
    out.append("Template IOS corrigeant les écarts systémiques ci-dessus (à adapter par équipement) :\n")
    out.append("```")
    for r in ctx["systemic"]:
        if (r.get("remediation_cmd") or "").strip():
            out.append(f"! {r['rule_id']} — {r['rule_name']}")
            out.append(r["remediation_cmd"])
    out.append("end")
    out.append("write memory")
    out.append("```")

    out.append("\n## 3. Vulnérabilités (CVE) — correction / atténuation\n")
    out.append("Versions IOS les plus vulnérables (prioriser la mise à niveau) :\n")
    out.append("| Version IOS | CVE | Équip. | CVSS max |")
    out.append("|---|---:|---:|---:|")
    for v in ctx["versions"][:12]:
        out.append(f"| {v['version']} | {v['cve']} | {v['devices']} | {v['max_cvss']} |")
    out.append("\n**Recommandations :**")
    out.append("- Planifier la **mise à niveau IOS** des versions ci-dessus vers une révision corrigée (voir advisories Cisco PSIRT).")
    out.append("- À défaut d'upgrade immédiat : **atténuer** (ACL de gestion, désactivation des services exposés, restriction des accès VTY/SNMP, segmentation VLAN).")
    return "\n".join(out)


AUDIT_SYSTEM_PROMPT = """Tu es un auditeur réseau/sécurité senior (Cisco, ANSSI, CIS) pour CFAO Mobility.
On te fournit une SYNTHÈSE AGRÉGÉE du parc (écarts systémiques réels + vulnérabilités réelles).

Produis un rapport d'audit clair en Markdown, en 3 sections numérotées :
1. **Synthèse des écarts systémiques** : les non-conformités récurrentes, leur ampleur (% du parc),
   les risques associés. Appuie-toi UNIQUEMENT sur les chiffres fournis (n'invente aucun équipement).
2. **Configuration type de durcissement** : un template de configuration IOS (bloc de commandes)
   corrigeant les écarts systémiques, en t'appuyant sur les remédiations fournies et ton expertise.
   Commente chaque bloc. Précise que c'est un modèle à adapter par équipement.
3. **Vulnérabilités (CVE)** : pour les versions IOS les plus touchées, recommande la démarche de
   correction (mise à niveau vers une révision corrigée) et, à défaut, des mesures d'atténuation
   concrètes (ACL, désactivation de services, segmentation).

Style : concis, opérationnel, listes et blocs de commandes. Français. Ne termine pas par des
généralités : reste factuel et actionnable."""


def run_global_audit(session_id=None, username=None) -> Dict[str, Any]:
    ctx = build_audit_context()
    answer = deterministic_audit(ctx)
    llm_used = False

    try:
        from naica.rag.chat_service import _ollama_enabled
        from naica.llm_client import get_client
        from config.loader import load_settings
        if _ollama_enabled():
            # L'audit est une opération lourde (long rapport) : timeout dédié généreux.
            client = get_client(timeout=200)
            if client:
                cfg = load_settings().raw().get("ollama", {})
                model = cfg.get("model", "gemma3:27b")
                user_prompt = (
                    "SYNTHÈSE AGRÉGÉE DU PARC (source des faits) :\n```\n"
                    + ctx["context_text"]
                    + "\n```\n\nRédige le rapport d'audit en 3 sections."
                )
                resp = client.chat(
                    model=model,
                    messages=[
                        {"role": "system", "content": AUDIT_SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    options={"temperature": 0.2, "num_predict": 2600},
                )
                content = resp.get("message", {}).get("content", "").strip()
                if content:
                    answer = content
                    llm_used = True
    except Exception as e:
        print(f"[AUDIT] LLM indisponible, repli déterministe: {e}")

    meta = ai_metadata(llm_used=llm_used, has_context=True, fallback=not llm_used)
    if llm_used:
        # Le bandeau fait partie du texte : il suit le rapport dans l'UI, le PDF, l'e-mail et l'historique.
        answer = with_ai_disclaimer(answer, meta)
    _email_audit_async("Analyse globale du parc", answer, ai_generated=llm_used)
    # Persistance session (apparaît dans l'historique) — ne doit jamais faire échouer l'audit
    try:
        if session_id is None:
            session_id = db.create_chat_session(username=username, title="Analyse globale du parc")
        db.add_chat_message(session_id, "user", "Analyse globale du parc")
        db.add_chat_message(session_id, "assistant", answer)
    except Exception as e:
        print(f"[AUDIT] persistance session: {e}")

    return {
        "answer": answer,
        "sources": [],
        "llm_used": llm_used,
        "session_id": session_id,
        **meta,
        "generated_at": ctx["generated_at"],
    }


TYPE_SYSTEM_PROMPT = """Tu es un architecte réseau/sécurité (Cisco, ANSSI, CIS) pour CFAO Mobility.
On te fournit, PAR TYPE d'équipement (cœur, distribution, accès, PoE), les règles de durcissement
applicables et un template de commandes, ainsi que le taux de conformité moyen des équipements.

Produis, en Markdown, une **configuration standardisée par type** :
- Pour CHAQUE type : rappelle brièvement les enjeux du rôle, puis présente le **template de
  durcissement** (bloc de commandes IOS commenté) en t'appuyant sur les règles fournies et ton
  expertise (ne cite pas d'équipement inventé).
- Termine par une courte note sur l'**écart moyen au standard** et la priorité de mise en conformité.
Style : structuré, opérationnel, blocs de commandes. Français."""


def build_type_context() -> Dict[str, Any]:
    from naica.analyze.baselines import build_type_baselines
    b = build_type_baselines()
    L: List[str] = []
    L.append(f"Conformité moyenne au standard de type : {b.get('avg_conformity')}%.")
    for t in b["types"]:
        L.append(f"\n### Type {t['label']} ({t['device_count']} équipements)")
        for r in t["rules"]:
            L.append(f"- {r['rule_id']} [{r['severity']}] {r['rule_name']} → {r['remediation_cmd']}")
    return {"baselines": b, "context_text": "\n".join(L),
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M")}


def deterministic_type_audit(ctx: Dict[str, Any]) -> str:
    b = ctx["baselines"]
    out = [f"# Configurations standardisées par type — {ctx['generated_at']}",
           f"\nConformité moyenne au standard de type : **{b.get('avg_conformity')}%**.\n"]
    for t in b["types"]:
        out.append(f"## {t['label']} ({t['device_count']} équipements)\n")
        out.append("| Règle | Sévérité |")
        out.append("|---|---|")
        for r in t["rules"]:
            out.append(f"| {r['rule_id']} — {r['rule_name']} | {r['severity']} |")
        out.append("\n**Template de durcissement :**\n")
        out.append("```")
        out.append(t["template"])
        out.append("```\n")
    worst = b["conformity"][:8]
    if worst:
        out.append("## Équipements les plus éloignés de leur standard\n")
        out.append("| Équipement | Type | Conformité | Règles en écart |")
        out.append("|---|---|---:|---:|")
        for c in worst:
            out.append(f"| {c['hostname']} | {c['role']} | {c['conformity']}% | {c['failed']}/{c['applicable']} |")
    return "\n".join(out)


def run_type_audit(session_id=None, username=None) -> Dict[str, Any]:
    ctx = build_type_context()
    answer = deterministic_type_audit(ctx)
    llm_used = False
    try:
        from naica.rag.chat_service import _ollama_enabled
        from naica.llm_client import get_client
        from config.loader import load_settings
        if _ollama_enabled():
            client = get_client(timeout=200)
            if client:
                model = load_settings().raw().get("ollama", {}).get("model", "gemma3:27b")
                resp = client.chat(
                    model=model,
                    messages=[
                        {"role": "system", "content": TYPE_SYSTEM_PROMPT},
                        {"role": "user", "content": "DONNÉES PAR TYPE :\n```\n" + ctx["context_text"]
                         + "\n```\n\nRédige la configuration standardisée par type."},
                    ],
                    options={"temperature": 0.2, "num_predict": 2600},
                )
                content = resp.get("message", {}).get("content", "").strip()
                if content:
                    answer, llm_used = content, True
    except Exception as e:
        print(f"[AUDIT-TYPE] LLM indisponible, repli déterministe: {e}")

    meta = ai_metadata(llm_used=llm_used, has_context=True, fallback=not llm_used)
    if llm_used:
        answer = with_ai_disclaimer(answer, meta)
    _email_audit_async("Configuration standardisée par type", answer, ai_generated=llm_used)
    try:
        if session_id is None:
            session_id = db.create_chat_session(username=username, title="Config standardisée par type")
        db.add_chat_message(session_id, "user", "Configuration standardisée par type d'équipement")
        db.add_chat_message(session_id, "assistant", answer)
    except Exception as e:
        print(f"[AUDIT-TYPE] persistance session: {e}")
    return {"answer": answer, "sources": [], "llm_used": llm_used, "session_id": session_id,
            **meta, "generated_at": ctx["generated_at"]}
