"""Conflit d'identité d'équipement (RC2 remédiation live) — VISIBLE, jamais résolu automatiquement.

Constat live : l'inventaire déclare CMASOYDENET2 (10.68.48.251) alors que la configuration collectée porte
`hostname CMACAYDENET9`. Ce conflit n'apparaissait ni dans les lacunes de connaissance, ni dans la vérité de site.

Ce module est PUR (aucune écriture) : il compare l'identité d'inventaire à l'identité observée dans la configuration
collectée et expose le désaccord. Il ne renomme rien, ne fusionne rien, ne modifie jamais l'identité canonique.
"""

import re
from typing import Any, Dict, List

IDENTITY_CONFLICT = "IDENTITY_CONFLICT"

_RUN_HOSTNAME = re.compile(r"^\s*hostname\s+(\S+)\s*$", re.MULTILINE | re.IGNORECASE)
_SHOW_VERSION_HOST = re.compile(r"^\s*(\S+)\s+uptime\s+is\b", re.MULTILINE | re.IGNORECASE)


def observed_hostnames(cfg: Dict[str, Any]) -> Dict[str, str]:
    """{source: hostname} observés dans la dernière configuration collectée."""
    out: Dict[str, str] = {}
    m = _RUN_HOSTNAME.search(cfg.get("running_config") or "")
    if m:
        out["running-config"] = m.group(1)
    m = _SHOW_VERSION_HOST.search(cfg.get("show_version") or "")
    if m:
        out["show version"] = m.group(1)
    return out


def detect_identity_conflicts(devices: List[Dict[str, Any]], latest_configs: Dict[int, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Un conflit par équipement dont le hostname observé diffère (insensible à la casse) du hostname d'inventaire.
    Même identité (ou aucune configuration) => aucun conflit."""
    conflicts: List[Dict[str, Any]] = []
    for d in devices:
        cfg = latest_configs.get(d.get("id")) if d.get("id") is not None else None
        inv = (d.get("hostname") or "").strip()
        if not cfg or not inv:
            continue
        seen = observed_hostnames(cfg)
        if not seen:
            continue
        # la configuration fait foi en premier ; show version corrobore
        primary_src = "running-config" if "running-config" in seen else next(iter(seen))
        observed = seen[primary_src]
        if observed.lower() == inv.lower():
            continue
        conflicts.append({
            "code": IDENTITY_CONFLICT,
            "inventory_identity": {"hostname": inv, "ip": d.get("ip"), "device_id": d.get("id")},
            "observed_identity": {"hostname": observed},
            "source_evidence": {"source": primary_src, "corroborated_by": sorted(s for s, h in seen.items()
                                                                              if s != primary_src and h.lower() == observed.lower()),
                                "config_id": cfg.get("id")},
            "observed_at": cfg.get("observed_at") or cfg.get("collected_at"),
            "resolution_state": "unresolved",
            "action_required": "Validation humaine : corriger l'inventaire ou la configuration. NAICA ne renomme ni ne fusionne.",
        })
    return conflicts


def as_knowledge_gap(c: Dict[str, Any]) -> Dict[str, Any]:
    inv, obs = c["inventory_identity"], c["observed_identity"]
    return {
        "code": IDENTITY_CONFLICT,
        "subject": inv["hostname"],
        "message": (f"Conflit d'identité : l'inventaire déclare {inv['hostname']} ({inv.get('ip')}) mais la configuration "
                    f"collectée porte le hostname {obs['hostname']} (observé le {c.get('observed_at')}). Non résolu — aucune fusion ni renommage automatique."),
        "layer": None,
        "impact": "warning",
        "suggestions": ["Confirmer l'identité réelle de l'équipement", "Corriger l'inventaire ou le hostname configuré"],
    }
