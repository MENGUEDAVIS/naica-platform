"""
NAICA — Météo de ligne (WAN line weather)
Croise les nœuds et pannes OpenNMS pour produire un état "météo" des liens WAN,
puis le fait synthétiser par l'agent IA (Ollama, optionnel) et le diffuse via mail/Teams.

État par lien :
  ☀️  UP        — aucun incident
  🌧️  DEGRADED  — incidents récents / intermittents (alarmes ouvertes sans outage courant)
  ⛈️  DOWN      — panne en cours (outage CURRENT)
"""

import time
import threading
from datetime import datetime
from typing import Dict, List, Any, Optional

from naica.collect.existing_apis import (
    fetch_opennms_nodes,
    fetch_opennms_outages,
    fetch_opennms_alarms,
)

WEATHER = {
    "UP":       {"emoji": "🟢", "label": "Opérationnel", "color": "Good"},
    "DEGRADED": {"emoji": "🟠", "label": "Perturbé",     "color": "Warning"},
    "DOWN":     {"emoji": "🔴", "label": "Hors service",  "color": "Attention"},
    "UNKNOWN":  {"emoji": "⚪", "label": "Inconnu",       "color": "Default"},
}


def get_line_weather() -> Dict[str, Any]:
    """
    Build a per-node weather map from OpenNMS data.
    Returns {generated_at, links:[{node, ip, status, emoji, label, detail}], summary_counts}.
    """
    nodes = fetch_opennms_nodes()
    outages = fetch_opennms_outages(current_only=True)
    alarms = fetch_opennms_alarms(100)

    # node id / label -> détail de la panne en cours (service + depuis quand)
    down_detail = {}
    for o in outages:
        nid = (o.get("nodeId") or o.get("monitoredService", {}).get("nodeId")
               or (o.get("ipInterface", {}) or {}).get("nodeId"))
        label = o.get("nodeLabel") or o.get("foreignSource")
        svc = (o.get("monitoredService", {}) or {}).get("serviceName") or o.get("serviceType", {}).get("name", "service")
        since = o.get("ifLostService") or o.get("serviceLostDate") or ""
        detail = {"service": svc, "since": str(since)[:16]}
        if nid:
            down_detail[str(nid)] = detail
        if label:
            down_detail[str(label)] = detail

    # nodes with open alarms (degraded)
    degraded_nodes = set()
    for a in alarms:
        if a.get("severity") in ("Minor", "Warning", "Major", 4, 5, 6):
            nl = a.get("nodeLabel") or a.get("nodeId")
            if nl:
                degraded_nodes.add(str(nl))

    INTERNAL = {"localhost", "127.0.0.1"}
    links = []
    for n in nodes:
        nid = str(n.get("id"))
        label = str(n.get("label") or nid)
        # Ignorer les nœuds d'auto-supervision OpenNMS
        if label.lower() in INTERNAL or str(n.get("ip") or "") in INTERNAL:
            continue
        detail = down_detail.get(nid) or down_detail.get(label)
        if detail:
            status = "DOWN"
        elif label in degraded_nodes or nid in degraded_nodes:
            status = "DEGRADED"
        else:
            status = "UP"
        meta = WEATHER[status]
        links.append({
            "node": label,
            "ip": n.get("ip"),
            "status": status,
            "emoji": meta["emoji"],
            "label": meta["label"],
            "service": detail["service"] if detail else "",
            "since": detail["since"] if detail else "",
        })

    counts = {"UP": 0, "DEGRADED": 0, "DOWN": 0}
    for l in links:
        counts[l["status"]] = counts.get(l["status"], 0) + 1

    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "links": links,
        "counts": counts,
        "total": len(links),
        "available": not (len(links) == 0),
    }


def analyze_weather_with_llm(weather: Dict[str, Any]) -> Optional[str]:
    """Ask the local agent to summarize the WAN weather in plain French (optional)."""
    try:
        from naica.analyze.llm_analyzer import _is_enabled, _get_client
        from config.loader import load_settings
        if not _is_enabled():
            return None
        client = _get_client()
        if not client:
            return None
        cfg = load_settings().raw().get("ollama", {})
        model = cfg.get("model", "qwen2.5-coder:7b")

        down = [l for l in weather["links"] if l["status"] == "DOWN"]
        degraded = [l for l in weather["links"] if l["status"] == "DEGRADED"]
        down_txt = "\n".join(
            f"  - {l['node']} : service {l['service'] or 'inconnu'} hors service" + (f" depuis {l['since']}" if l['since'] else "")
            for l in down
        ) or "  (aucun)"
        deg_txt = ", ".join(l["node"] for l in degraded) or "aucun"

        prompt = f"""Tu es un analyste réseau. Voici l'état FACTUEL des nœuds supervisés par OpenNMS, au {weather['generated_at']} :

Nœuds totaux : {weather['total']}
Opérationnels : {weather['counts'].get('UP', 0)}
Perturbés (alarmes ouvertes) : {weather['counts'].get('DEGRADED', 0)} — {deg_txt}
Hors service (panne en cours) : {weather['counts'].get('DOWN', 0)}
{down_txt}

Rédige une synthèse factuelle en français (3-4 phrases) pour la DSI.
RÈGLES :
- Cite nommément les équipements hors service et le service concerné.
- Ne mentionne QUE les faits ci-dessus, n'invente aucun équipement ni cause.
- Termine par l'action prioritaire concrète.
Pas de métaphore météo, reste technique et direct."""

        resp = client.chat(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            options={"temperature": 0.3, "num_predict": 400},
        )
        return resp.get("message", {}).get("content", "").strip()
    except Exception as e:
        # Ollama not running or temporary disconnect is expected (LLM is optional)
        msg = str(e)
        if "disconnected" in msg.lower() or "connection" in msg.lower() or "timeout" in msg.lower():
            # Silent for common "Ollama not available" cases to avoid log spam
            pass
        else:
            print(f"[LINE-WEATHER LLM] {e}")
        return None


# Cache du rapport météo : la route UI ne doit JAMAIS interroger OpenNMS/Ollama
# en direct (appels bloquants de plusieurs minutes). Le LLM n'est invoqué que par
# build_weather_report() (scheduler / envoi manuel) ; l'UI lit le cache.
CACHE_TTL_SECONDS = 300
_cache_lock = threading.Lock()
_cache: Dict[str, Any] = {"report": None, "ts": 0.0, "ai_summary": None}


def _cache_store(report: Dict[str, Any], ai_summary: Optional[str] = None) -> None:
    with _cache_lock:
        _cache["report"] = report
        _cache["ts"] = time.time()
        if ai_summary is not None:
            _cache["ai_summary"] = ai_summary


def get_cached_weather(ttl: int = CACHE_TTL_SECONDS, refresh: bool = True) -> Dict[str, Any]:
    """Payload météo pour l'UI. Pas d'appel LLM.

    refresh=False ne contacte jamais OpenNMS : cache frais, sinon le dernier
    rapport, sinon {available: False}. La page Rapports s'en sert pour ne pas
    bloquer la génération sur un appel réseau.
    """
    with _cache_lock:
        report = _cache["report"]
        fresh = report is not None and (time.time() - _cache["ts"]) < ttl
        if fresh or (report is not None and not refresh):
            return report
        if not refresh:
            return {"available": False}
        last_summary = _cache["ai_summary"]
    weather = get_line_weather()
    weather["ai_summary"] = last_summary
    from naica.ai_meta import ai_metadata
    weather["ai_summary_meta"] = ai_metadata(llm_used=True) if last_summary else None
    _cache_store(weather)
    return weather


def build_weather_report() -> Dict[str, Any]:
    """Full report payload: weather map + optional IA summary."""
    weather = get_line_weather()
    weather["ai_summary"] = analyze_weather_with_llm(weather) if weather["available"] else None
    from naica.ai_meta import ai_metadata
    weather["ai_summary_meta"] = ai_metadata(llm_used=True) if weather["ai_summary"] else None
    _cache_store(weather, ai_summary=weather["ai_summary"])
    return weather


def send_weather_reports(mail: bool = True, teams: bool = True) -> Dict[str, bool]:
    """Generate the line-weather report and push to mail + Teams. Returns send status."""
    report = build_weather_report()
    result = {"mail": False, "teams": False, "available": report["available"]}

    if not report["available"]:
        print("[LINE-WEATHER] Aucune donnée OpenNMS — rapport non envoyé.")
        return result

    if teams:
        try:
            from naica.notify.teams_notifier import send_line_weather_card
            result["teams"] = send_line_weather_card(report)
        except Exception as e:
            print(f"[LINE-WEATHER] Teams: {e}")

    if mail:
        try:
            from naica.notify.mail_notifier import send_line_weather_mail
            result["mail"] = send_line_weather_mail(report)
        except Exception as e:
            print(f"[LINE-WEATHER] Mail: {e}")

    return result
