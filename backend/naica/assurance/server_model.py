"""
Modèle normalisé des serveurs (Windows Server) — PRÉPARATION D'ARCHITECTURE uniquement.

Aucune fonction de gestion de postes n'est implémentée ici : pas de déploiement de correctifs, pas d'identifiants Windows requis,
pas de collecte active. Les fournisseurs ci-dessous sont des contrats de lecture seule pour des ingestions futures (export ou API
d'outils faisant autorité : WSUS, SCCM, Intune, Defender, GLPI, CMDB, export manuel). Voir docs/architecture/server-assurance.md.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from naica.assurance.model import fact


@dataclass
class ServerAsset:
    hostname: str
    site: Optional[str] = None
    os_family: str = "windows-server"
    os_edition: Dict[str, Any] = field(default_factory=fact)          # Standard | Datacenter …
    os_version: Dict[str, Any] = field(default_factory=fact)          # 2016 | 2019 | 2022
    build: Dict[str, Any] = field(default_factory=fact)               # ex. 20348.2527
    patch_state: Dict[str, Any] = field(default_factory=fact)         # up_to_date | behind | unknown
    last_cumulative_update: Dict[str, Any] = field(default_factory=fact)   # {kb, installed_at}
    lifecycle_state: Dict[str, Any] = field(default_factory=fact)     # calculé à partir de jalons (même modèle que le réseau)
    pending_reboot: Dict[str, Any] = field(default_factory=fact)
    server_role: Dict[str, Any] = field(default_factory=fact)         # AD | hyperviseur | fichier | DHCP …
    criticality: Dict[str, Any] = field(default_factory=fact)         # déclarée
    sources: List[Dict[str, Any]] = field(default_factory=list)       # {provider, retrieved_at, kind}

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ServerInventoryProvider(ABC):
    """Contrat de lecture seule. `enabled=False` : aucun accès, aucune identité requise. Un échec n'efface pas la dernière valeur (stale)."""
    id: str = "server"
    enabled: bool = False
    needs_credentials: bool = True

    @abstractmethod
    def servers(self) -> List[ServerAsset]: ...


class WsusProvider(ServerInventoryProvider):
    id = "wsus"
    def servers(self) -> List[ServerAsset]: return []


class SccmProvider(ServerInventoryProvider):
    id = "sccm"
    def servers(self) -> List[ServerAsset]: return []


class IntuneProvider(ServerInventoryProvider):
    id = "intune"
    def servers(self) -> List[ServerAsset]: return []


class DefenderProvider(ServerInventoryProvider):
    id = "defender"
    def servers(self) -> List[ServerAsset]: return []


class GlpiProvider(ServerInventoryProvider):
    id = "glpi"
    def servers(self) -> List[ServerAsset]: return []


class CmdbProvider(ServerInventoryProvider):
    id = "cmdb"
    def servers(self) -> List[ServerAsset]: return []


class ManualExportProvider(ServerInventoryProvider):
    """Export CSV/JSON fourni par l'exploitant : seul fournisseur utilisable sans aucun identifiant. Déclaré (`declared`), daté."""
    id = "manual_export"
    enabled = True
    needs_credentials = False

    def __init__(self, rows: Optional[List[Dict[str, Any]]] = None, retrieved_at: Optional[str] = None):
        self.rows, self.retrieved_at = rows or [], retrieved_at

    def servers(self) -> List[ServerAsset]:
        out = []
        for r in self.rows:
            def f(k):
                return fact(r.get(k), "declared", "manual", self.retrieved_at, 0.6) if r.get(k) not in (None, "") else fact()
            out.append(ServerAsset(hostname=r["hostname"], site=r.get("site"), os_edition=f("os_edition"), os_version=f("os_version"), build=f("build"),
                                   patch_state=f("patch_state"), last_cumulative_update=f("last_cumulative_update"), pending_reboot=f("pending_reboot"),
                                   server_role=f("server_role"), criticality=f("criticality"),
                                   sources=[{"provider": self.id, "kind": "file", "retrieved_at": self.retrieved_at}]))
        return out
