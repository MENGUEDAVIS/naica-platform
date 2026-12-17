"""NAICA — Agent d'investigation déterministe en lecture seule.

Chaîne des outils strictement lecture seule avec isolation RBAC par vue,
états de preuve explicites (MEASURED / DEDUCED / DECLARED / UNKNOWN)
et séparation stricte entre faits, hypothèses, inconnues et vérifications.
"""

from naica.investigate.agent import run_investigation
from naica.investigate.tools import (
    TOOL_REGISTRY,
    extract_target_from_question,
    inspect_fleet_hotspots,
    list_tools_metadata,
    ollama_tool_schemas,
)

__all__ = [
    "TOOL_REGISTRY",
    "extract_target_from_question",
    "inspect_fleet_hotspots",
    "list_tools_metadata",
    "ollama_tool_schemas",
    "run_investigation",
]
