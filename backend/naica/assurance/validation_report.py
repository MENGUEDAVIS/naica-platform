"""Rapport de validation en réel (outil de diagnostic, pas un tableau de bord exécutif) : une section par équipement testé."""

from typing import Any, Dict, List


def render_markdown(rep: Dict[str, Any]) -> str:
    L: List[str] = [f"# Validation de découverte {rep['id']}", "",
                    f"- mode : **{rep['mode']}** · statut : **{rep['status']}** · démarrée : {rep.get('started_at')} · terminée : {rep.get('finished_at')}",
                    f"- périmètre : `{rep.get('scope')}`",
                    f"- totaux : {rep['totals']['attempted']} commandes tentées, {rep['totals']['supported']} prises en charge, "
                    f"{rep['totals']['unsupported']} non prises en charge ; lacunes levées {rep['totals']['gaps_resolved']}, restantes {rep['totals']['gaps_remaining']}", ""]
    for d in rep.get("devices", []):
        L += [f"## {d['hostname']} — {d.get('status')}", "",
              f"- authentification : `{d.get('auth')}` · temps de réponse moyen : {d.get('response_ms_avg')} ms · durée : {d.get('duration_s')} s",
              f"- commandes : tentées {d.get('attempted', 0)} · ok {d.get('supported', 0)} · vides {d.get('empty', 0)} · non prises en charge {d.get('unsupported', 0)} · erreurs {d.get('errors', 0)}",
              f"- preuves mises à jour : {', '.join(d.get('evidence_updated') or []) or '—'}",
              f"- lacunes résolues : {', '.join(d.get('gaps_resolved') or []) or '—'} · restantes : {', '.join(d.get('gaps_remaining') or []) or '—'}"]
        if d.get("parser_errors"):
            L.append(f"- **erreurs de parseur** : {d['parser_errors']}")
        L += ["", "| commande | statut | ms | octets |", "|---|---|---|---|"]
        for c in d.get("commands", []):
            L.append(f"| `{c.get('command')}` | {c.get('status')} | {c.get('duration_ms')} | {c.get('output_bytes', '')} |")
        if d.get("parser_results"):
            L += ["", "| parseur | état | éléments |", "|---|---|---|"]
            for k, v in d["parser_results"].items():
                L.append(f"| {k} | {v['status']} | {v['count']} |")
        L.append("")
    L += ["", "Garanties : " + " ; ".join(rep.get("guarantees", []))]
    return "\n".join(L)
