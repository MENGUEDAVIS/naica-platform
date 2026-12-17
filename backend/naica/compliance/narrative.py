"""
Frontière LLM : le modèle EXPLIQUE, il ne juge pas.

  - l'état (PASS/FAIL/…) vient uniquement des évaluateurs déterministes ; il est recopié tel quel, jamais recalculé ;
  - le LLM ne reçoit que des faits structurés (évaluation, preuves, plan de traitement) et la liste fermée des
    références / équipements autorisés ;
  - sa sortie est validée : toute citation normative (contrôle ISO/CIS/ANSSI, URL) ou tout équipement absent des faits
    fournis est supprimé et signalé (`flags`) — pas de citation ni de dépendance inventée ;
  - sans LLM (désactivé, erreur, sortie rejetée) : texte déterministe équivalent construit depuis les faits.
"""

import json
import re
from typing import Any, Dict, List, Optional

SYSTEM = ("Tu rédiges une explication courte, factuelle et en français d'un constat de conformité réseau. "
          "Tu n'as PAS le droit de changer l'état du constat, ni de citer un contrôle, une norme, une URL ou un équipement "
          "qui ne figure pas dans les FAITS fournis. Si une information manque, dis qu'elle est inconnue.")

_BENIGN = {"VLAN1", "SSH", "HSRP", "VRRP", "LACP", "SNMP", "CDP", "LLDP", "NAICA", "IOS", "TLS", "ACL", "VTY", "AAA", "RSA", "STP", "IPAM"}
_CITATION = re.compile(r"\bA\.\d+\.\d+\b|\b(?:CIS|ANSSI|ISO|NIST)[-\s/]?[\w.:]*\d[\w.:-]*\b|\bR\d{1,2}\b|https?://\S+", re.I)
_ASSET = re.compile(r"\b[A-Z][A-Z0-9]*(?:[-_][A-Z0-9]+)+\b|\b[A-Z]{2,}\d[A-Z0-9]*\b")


def build_facts(evaluation: Dict[str, Any], policy: Dict[str, Any], plan: Optional[Dict[str, Any]] = None,
                hostname: Optional[str] = None) -> Dict[str, Any]:
    """Faits structurés transmis au LLM (et utilisés par le texte déterministe)."""
    allowed_refs = [policy["id"], *policy.get("legacy_ids", [])]
    for m in policy.get("framework_mappings", []):
        if m.get("control_id"):
            allowed_refs.append(m["control_id"])
    allowed_urls = [r["url"] for r in policy.get("references", [])]
    facts = {
        "hostname": hostname, "policy": {"id": policy["id"], "title": policy["title"], "objective": policy["security_objective"],
                                         "rationale": policy["rationale"], "severity": policy["severity"]},
        "technical_state": evaluation["state"], "reason": evaluation["reason"],
        "evidence": [{"kind": e["kind"], "collected_at": e.get("collected_at"), "excerpt": e.get("excerpt", [])} for e in evaluation.get("evidence", [])],
        "framework_mappings": [{"framework": m["framework"], "control_id": m.get("control_id"), "topic": m.get("topic"),
                                "review_status": m["review_status"]} for m in policy.get("framework_mappings", [])],
        "allowed_references": sorted(set(allowed_refs)), "allowed_urls": allowed_urls,
        "treatment": None,
    }
    assets = {hostname} if hostname else set()
    if plan:
        facts["treatment"] = {
            "recommended": plan.get("recommended_option_id"), "recommendation": plan.get("recommendation", []),
            "safety": plan.get("safety", {}) and {k: v for k, v in plan["safety"].items() if k in ("immediate_ssh_only", "reasons", "dependents", "management_subnet")},
            "options": [{"id": o["id"], "title": o["title"], "ready": o["ready"], "blockers": o["blockers"], "automation_level": o["automation_level"],
                         "operational_impact": o["operational_impact"], "affected_assets": o["affected_assets"]} for o in plan.get("options", [])]}
        for o in plan.get("options", []):
            assets.update(o["affected_assets"])
        assets.update(plan.get("safety", {}).get("dependents", []) or [])
    facts["allowed_assets"] = sorted(a for a in assets if a)
    return facts


def deterministic_text(f: Dict[str, Any]) -> str:
    """Explication sans LLM, construite uniquement depuis les faits."""
    lines = [f"[{f['technical_state']}] {f['policy']['title']} ({f['policy']['id']})" + (f" — {f['hostname']}" if f.get("hostname") else "") + ".",
             f"Objectif : {f['policy']['objective']}", f"Résultat : {f['reason']}"]
    ev = [x for e in f["evidence"] for x in e["excerpt"]][:3]
    if ev:
        lines.append("Preuves examinées : " + " | ".join(ev) + ".")
    t = f.get("treatment")
    if t and t.get("recommendation"):
        lines.append("Traitement : " + " ".join(t["recommendation"]))
    return "\n".join(lines)


def _validate(text: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    allowed_l = ({a.lower() for a in facts["allowed_references"]} | {u.lower() for u in facts["allowed_urls"]}
                 | {a.lower() for a in facts["allowed_assets"]})
    kept, flags = [], []
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        if not sentence.strip():
            continue
        bad: List[str] = []
        for m in _CITATION.finditer(sentence):
            tok = m.group(0).lower().rstrip(".,;)")
            if tok not in allowed_l:
                bad.append(m.group(0))
        for m in _ASSET.finditer(sentence):
            tok = m.group(0)
            if tok.lower() not in allowed_l and tok not in _BENIGN and not re.fullmatch(r"VLAN\d+", tok):
                bad.append(tok)
        if bad:
            flags.append({"removed": sentence.strip(), "unknown_terms": sorted(set(bad))})
        else:
            kept.append(sentence.strip())
    return {"text": " ".join(kept), "flags": flags}


def explain(facts: Dict[str, Any], client: Any = None, model: Optional[str] = None) -> Dict[str, Any]:
    """{text, source, technical_state, flags}. `technical_state` est TOUJOURS celui des faits."""
    base = {"technical_state": facts["technical_state"], "flags": []}
    if client is None:
        return {**base, "text": deterministic_text(facts), "source": "deterministic"}
    safe_facts = {k: v for k, v in facts.items()}
    prompt = ("FAITS (JSON, seule source autorisée) :\n" + json.dumps(safe_facts, ensure_ascii=False, indent=1) +
              "\n\nRédige 4 à 6 phrases : objectif, ce qui a été observé, pourquoi c'est un écart, et comment comparer les options de traitement. "
              "N'ajoute aucune référence ni équipement hors des listes allowed_*.")
    try:
        resp = client.chat(model=model or "default", messages=[{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
                           options={"temperature": 0.1})
        raw = (resp.get("message", {}).get("content") or "").strip() if isinstance(resp, dict) else str(resp)
    except Exception as e:
        return {**base, "text": deterministic_text(facts), "source": "deterministic", "error": f"LLM indisponible : {type(e).__name__}"}
    v = _validate(raw, facts)
    if not v["text"]:
        return {**base, "text": deterministic_text(facts), "source": "deterministic", "flags": v["flags"]}
    return {**base, "text": v["text"], "source": "llm", "flags": v["flags"]}
