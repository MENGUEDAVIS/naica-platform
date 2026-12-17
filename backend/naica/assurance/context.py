"""
Contexte d'assurance de site unifié et délimité à la requête (request-scoped).
Élimine les requêtes redondantes (N+1) et fournit un accès direct et immuable aux données
communes requises par l'ensemble des domaines d'assurance (Topologie, Conformité,
Vulnérabilités, Cycle de vie, Renouvellement, Traitements, Opérations).
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from naica.assurance import service, store
from naica.database import db
from naica.multisite import get_site_trust_and_provenance
from naica.site_intel import build_site_topology


@dataclass
class SiteAssuranceContext:
    site: str
    devices: List[Dict[str, Any]]
    canonical_device_ids: List[int]
    latest_configs: Dict[int, Dict[str, Any]]
    device_aliases: Dict[str, str]
    identities: Dict[int, Dict[str, Any]]
    lifecycle_records: Dict[str, Any]
    topology: Dict[str, Any]
    provenance: Dict[str, Any]
    operations: Dict[str, Any]
    compliance_findings: List[Dict[str, Any]] = field(default_factory=list)
    vulnerability_records: List[Dict[str, Any]] = field(default_factory=list)
    treatment_dependencies: Dict[str, Any] = field(default_factory=dict)
    evidence_index: Dict[str, Any] = field(default_factory=dict)

    # Dictionnaires d'accès direct et mémoïsations
    device_by_hostname: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    device_by_id: Dict[int, Dict[str, Any]] = field(default_factory=dict)
    lifecycles_by_id: Dict[int, Dict[str, Any]] = field(default_factory=dict)
    assessments_by_id: Dict[int, Dict[str, Any]] = field(default_factory=dict)
    contexts_by_id: Dict[int, Dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def build(cls, site_name: str, fresh: bool = False, topo: Optional[Dict[str, Any]] = None) -> "SiteAssuranceContext":
        """Construit le contexte d'assurance en batch sans requêtes N+1."""
        now = datetime.now()

        # 1. Topologie du site
        if topo is None:
            topo = build_site_topology(site_name) or {}

        # 2. Inventaire des équipements du site (une seule fois)
        devices = db.list_devices(site=site_name)
        canonical_device_ids = [d["id"] for d in devices if d.get("id")]
        device_by_hostname = {d.get("hostname", ""): d for d in devices if d.get("hostname")}
        device_by_id = {d["id"]: d for d in devices if d.get("id")}

        # 3. Dernières configs en batch (une seule requête)
        latest_configs = db.get_latest_configs_by_device_ids(canonical_device_ids)
        try:
            from naica.edit.guardrails import get_protected_ports
            for did in canonical_device_ids:
                cfg = latest_configs.get(did)
                get_protected_ports(did, cfg=cfg or {})
        except Exception:
            pass

        # 4. Identités d'actifs en batch (une seule requête)
        identities: Dict[int, Optional[Dict[str, Any]]] = store.get_identities_by_device_ids(canonical_device_ids)
        for d in devices:
            did = d.get("id")
            if did and did not in identities:
                cfg = latest_configs.get(did)
                identities[did] = service.compute_identity(d, cfg) if cfg else None

        # 5. Cycle de vie et évaluations d'applicabilité en batch
        lifecycles_by_id: Dict[int, Dict[str, Any]] = {}
        for did, ident in identities.items():
            if ident:
                lifecycles_by_id[did] = service.lifecycle_view(ident)

        assessments_by_id = service.batch_stored_assessments(canonical_device_ids)
        contexts_by_id = service.batch_ctx_for_devices(canonical_device_ids)

        # 6. Provenance du site (réutilise les timestamps de latest_configs)
        dev_cfgs = {
            did: {"last_obs": cfg.get("observed_at"), "last_coll": cfg.get("collected_at")}
            for did, cfg in latest_configs.items()
            if cfg
        }
        provenance = get_site_trust_and_provenance(site_name, topo=topo, devs=devices, dev_cfgs=dev_cfgs)

        # 7. Opérations (alertes et incidents) avec réutilisation de la topologie déjà assemblée
        try:
            from naica.operational.service import read_site_operations
            # PURETÉ DE LECTURE (RC2) : la construction du workspace est une PROJECTION. `fresh` reconstruit la topologie
            # en mémoire, mais n'évalue JAMAIS les opérations : l'évaluation crée alertes, incidents et événements
            # outbox et reste réservée à la commande explicite (POST /operations/evaluate, runner opérationnel).
            operations = read_site_operations(site_name)
        except Exception:
            operations = {
                "site": site_name,
                "trust_state": provenance.get("trust_state", "UNKNOWN"),
                "open_alerts": [],
                "acknowledged_alerts": [],
                "active_incidents": [],
                "recently_resolved": [],
                "suppressed": [],
                "summary": {
                    "open_alerts_count": 0,
                    "acknowledged_alerts_count": 0,
                    "active_incidents_count": 0,
                    "critical_alerts_count": 0,
                    "suppressed_count": 0,
                    "recently_resolved_count": 0,
                },
            }

        # 8. Vulnérabilités CVE du site (une seule requête)
        vulnerability_records: List[Dict[str, Any]] = []
        try:
            with db.get_conn() as conn:
                rows = conn.execute(
                    """
                    SELECT c.*, d.hostname, d.role, d.ios_version as dev_ios_version
                    FROM cve_findings c
                    JOIN devices d ON d.id = c.device_id
                    WHERE d.site = ? AND c.is_resolved = 0
                    ORDER BY c.cvss_score DESC
                    """,
                    (site_name,)
                ).fetchall()
                vulnerability_records = [dict(r) for r in rows]
        except Exception:
            vulnerability_records = []

        # 9. Alias d'équipements & index de preuves
        device_aliases: Dict[str, str] = {}
        for d in devices:
            h = d.get("hostname", "")
            ip = d.get("ip", "")
            if h and ip:
                device_aliases[ip] = h

        evidence_index: Dict[str, Any] = {
            "discovery_sessions": provenance.get("evidence_sessions", []),
            "latest_session": provenance.get("latest_discovery_session_id"),
            "latest_collection": provenance.get("latest_live_collection_at"),
        }

        lifecycle_records = {
            "cached_entries": len(store._LIFECYCLE_ENTRIES_CACHE),
        }

        return cls(
            site=site_name,
            devices=devices,
            canonical_device_ids=canonical_device_ids,
            latest_configs=latest_configs,
            device_aliases=device_aliases,
            identities=identities,
            lifecycle_records=lifecycle_records,
            topology=topo,
            provenance=provenance,
            operations=operations,
            compliance_findings=[],
            vulnerability_records=vulnerability_records,
            treatment_dependencies={},
            evidence_index=evidence_index,
            device_by_hostname=device_by_hostname,
            device_by_id=device_by_id,
            lifecycles_by_id=lifecycles_by_id,
            assessments_by_id=assessments_by_id,
            contexts_by_id=contexts_by_id,
        )
