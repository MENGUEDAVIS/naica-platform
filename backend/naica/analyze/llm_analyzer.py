"""
NAICA LLM Analyzer (Ollama) — completely optional.
If ollama.enabled=false or server unreachable → all functions return None / empty and never crash the pipeline.
"""

import json
from typing import Optional, Dict, Any, List

try:
    import ollama
except ImportError:
    ollama = None

from config.loader import load_settings
from naica.database import db


SYSTEM_PROMPT = """Tu es un expert sécurité réseau Cisco et ANSSI.
Tu analyses des configurations de switches Cisco pour identifier des risques.
Tu réponds toujours en français, de façon concise et opérationnelle.
Tu ne génères que du JSON valide en sortie, sans texte autour."""

USER_PROMPT_TEMPLATE = """Équipement : {hostname}
Rôle dans la topologie : {role}
Site : {site}
Version IOS : {ios_version}

Configuration (extrait pertinent) :
{config_excerpt}

Non-conformités déjà détectées par le moteur CIS :
{cis_findings}

Analyse les risques supplémentaires spécifiques au rôle {role} de cet équipement.
Retourne un JSON avec cette structure :
{{
  "summary": "résumé en 2 phrases",
  "additional_risks": [
    {{"risk": "description", "severity": "CRITIQUE|HAUTE|MOYENNE", "remediation": "commande exacte"}}
  ],
  "priority_action": "l'action la plus urgente à effectuer"
}}
"""

WEEKLY_SUMMARY_PROMPT = """Voici les statistiques de la semaine pour l'infrastructure réseau supervisée par NAICA :

- Équipements supervisés : {total_devices}
- Score de conformité moyen : {avg_score}/100 (semaine précédente : {prev_score}/100)
- Nouvelles non-conformités détectées : {new_findings}
- Alertes trafic : {traffic_alerts}
- Équipements hors ligne (ne répondent plus au ping) : {down_devices}
- Équipements en ligne dont la console SSH/Telnet est fermée : {console_down}

Rédige un paragraphe de synthèse en français pour la Direction des Systèmes d'Information.
Mets en avant les points critiques nécessitant une action immédiate.
Sois direct et factuel, évite le jargon technique excessif.
"""


def _is_enabled() -> bool:
    from naica.llm_client import is_enabled
    return is_enabled()


def _get_client():
    # Fabrique centrale : gère le local et Ollama Cloud/Turbo (URL + clé API).
    from naica.llm_client import get_client
    return get_client()


def analyze_config_with_llm(device: Dict[str, Any], config_text: str, cis_findings: List[Dict]) -> Optional[Dict[str, Any]]:
    """
    Call LLM only for core/distribution devices when enabled.
    Returns parsed JSON or None on any failure.
    """
    if not _is_enabled():
        return None

    cfg = load_settings().raw().get("ollama", {})
    roles = cfg.get("analyze_roles", ["all"])
    # "all" (or empty) → analyser tous les équipements, quel que soit le rôle
    if roles and "all" not in roles and device.get("role") not in roles:
        return None

    client = _get_client()
    if client is None:
        return None

    model = cfg.get("model", "qwen2.5-coder:7b")
    # Frontière de données : la configuration brute n'est JAMAIS envoyée en clair au modèle
    # (local ou distant). Expurgation AVANT troncature, puis garde-fou du client.
    from naica.security.redaction import redact_sensitive_text
    safe_config = redact_sensitive_text(config_text or "")
    excerpt = safe_config[:3500] if len(safe_config) > 3500 else safe_config
    findings_str = redact_sensitive_text(
        "\n".join([f"- {f['rule_id']}: {f['description']}" for f in cis_findings[:8]]) or "aucune"
    )

    prompt = USER_PROMPT_TEMPLATE.format(
        hostname=device.get("hostname"),
        role=device.get("role", "access"),
        site=device.get("site", ""),
        ios_version=device.get("ios_version", ""),
        config_excerpt=excerpt,
        cis_findings=findings_str,
    )

    try:
        resp = client.chat(
            model=model,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            options={
                "temperature": cfg.get("temperature", 0.1),
                "num_predict": cfg.get("max_tokens", 1024),
            },
        )
        content = resp.get("message", {}).get("content", "").strip()
        # Extract JSON
        if content.startswith("```"):
            content = content.split("```")[1].strip()
            if content.lower().startswith("json"):
                content = content[4:].strip()
        parsed = json.loads(content)
        return parsed
    except Exception as e:
        print(f"[LLM] analyze_config failed (graceful): {e}")
        return None


def generate_weekly_summary(stats: Dict[str, Any]) -> Optional[str]:
    if not _is_enabled():
        return None
    client = _get_client()
    if not client:
        return None

    cfg = load_settings().raw().get("ollama", {})
    model = cfg.get("model", "qwen2.5-coder:7b")

    try:
        resp = client.chat(
            model=model,
            messages=[{"role": "user", "content": WEEKLY_SUMMARY_PROMPT.format(
                total_devices=stats.get("total_devices", 0),
                avg_score=stats.get("avg_score", 0),
                prev_score=stats.get("prev_score", 0),
                new_findings=stats.get("new_findings", 0),
                traffic_alerts=stats.get("traffic_alerts", 0),
                down_devices=stats.get("down_devices", 0),
                console_down=stats.get("console_down", 0),
            )}],
            options={"temperature": 0.3, "num_predict": 400},
        )
        return resp.get("message", {}).get("content", "").strip()
    except Exception as e:
        print(f"[LLM] weekly summary failed: {e}")
        return None


def enrich_finding_with_llm(finding_id: int, device: Dict, config: str, cis_findings: List) -> None:
    """Optional: store llm_context into an existing finding row."""
    analysis = analyze_config_with_llm(device, config, cis_findings)
    if analysis and finding_id:
        with db.get_conn() as conn:
            conn.execute(
                "UPDATE findings SET llm_context = ? WHERE id = ?",
                (json.dumps(analysis, ensure_ascii=False), finding_id),
            )
