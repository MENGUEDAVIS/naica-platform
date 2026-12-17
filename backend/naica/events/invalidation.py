"""
NAICA — Event-Driven Selective Cache Invalidation (v1).

Implements Section 11:
Replaces broad cache invalidation with targeted, domain-scoped invalidation driven by AssuranceEvents.
In particular:
- `TopologyChanged` invalidates site topology, site assurance, and topology-dependent renewal caches
  for that site, while preserving the static lifecycle catalog (`store._LIFECYCLE_ENTRIES_CACHE`)
  and other sites' caches.
"""

from typing import Any, Dict, List, Optional

from naica.events.envelope import AssuranceEvent


def _evict_site_assurance_entries(site: Optional[str]) -> int:
    from naica.assurance import workspace

    evicted = 0
    if site:
        for k in list(workspace._ASSURANCE_CACHE.keys()):
            if (isinstance(k, tuple) and len(k) >= 3 and k[2] == site) or k == site:
                workspace._ASSURANCE_CACHE.pop(k, None)
                evicted += 1
    else:
        evicted = len(workspace._ASSURANCE_CACHE)
        workspace._ASSURANCE_CACHE.clear()
    return evicted


def invalidate_caches_for_event(event: AssuranceEvent) -> Dict[str, Any]:
    """Selectively invalidates only the caches affected by `event`.

    Returns a structured diagnostic report of invalidated vs preserved cache scopes.
    """
    from naica.assurance import service as assurance_service
    from naica.assurance import store as assurance_store
    from naica.assurance import workspace
    from naica.edit.guardrails import clear_guardrails_cache
    from naica.multisite import clear_multisite_caches
    from naica.operational.service import clear_operational_caches
    from naica.site_intel import clear_topology_cache

    site = event.site
    etype = event.event_type
    invalidated_scopes: List[str] = []
    preserved_scopes: List[str] = []

    if etype in ("TopologyChanged", "InterfaceStateChanged", "NeighborChanged"):
        # Invalidate site topology, site assurance, and topology-dependent renewal
        if site:
            workspace._TOPOLOGY_CACHE.pop(site, None)
            workspace._RENEWAL_CACHE.pop(site, None)
            assurance_service._SITE_CACHE.pop(site, None)
        else:
            workspace._TOPOLOGY_CACHE.clear()
            workspace._RENEWAL_CACHE.clear()
            assurance_service._SITE_CACHE.clear()

        clear_topology_cache(site=site)
        _evict_site_assurance_entries(site)
        clear_operational_caches(site=site)
        clear_multisite_caches()
        clear_guardrails_cache()

        invalidated_scopes.extend([
            "site_topology",
            "site_assurance",
            "topology_dependent_renewal",
            "site_operations",
            "multisite_cartography",
            "guardrails_protected_ports",
        ])
        preserved_scopes.extend([
            "static_lifecycle_catalog",
            "site_compliance_cache",
        ])

    elif etype in ("DeviceIdentityChanged", "EvidenceObserved", "EvidenceBecameStale", "DeviceObserved"):
        if site:
            workspace._TOPOLOGY_CACHE.pop(site, None)
            workspace._COMPLIANCE_CACHE.pop(site, None)
            workspace._RENEWAL_CACHE.pop(site, None)
            assurance_service._SITE_CACHE.pop(site, None)
        else:
            workspace._TOPOLOGY_CACHE.clear()
            workspace._COMPLIANCE_CACHE.clear()
            workspace._RENEWAL_CACHE.clear()
            assurance_service._SITE_CACHE.clear()
        clear_topology_cache(site=site)
        _evict_site_assurance_entries(site)
        clear_operational_caches(site=site)
        invalidated_scopes.extend(["site_topology", "site_assurance", "site_compliance_cache", "topology_dependent_renewal", "site_operations"])
        preserved_scopes.append("static_lifecycle_catalog")

    elif etype in (
        "ComplianceEvaluationChanged",
        "TreatmentPlanned",
        "TreatmentApproved",
        "TreatmentRejected",
        "TreatmentExecuted",
    ):
        if site:
            workspace._COMPLIANCE_CACHE.pop(site, None)
            workspace._RENEWAL_CACHE.pop(site, None)
            assurance_service._SITE_CACHE.pop(site, None)
        else:
            workspace._COMPLIANCE_CACHE.clear()
            workspace._RENEWAL_CACHE.clear()
            assurance_service._SITE_CACHE.clear()
        _evict_site_assurance_entries(site)
        clear_operational_caches(site=site)
        invalidated_scopes.extend(["site_compliance_cache", "topology_dependent_renewal", "site_assurance", "site_operations"])
        preserved_scopes.extend(["site_topology", "static_lifecycle_catalog"])

    elif etype in ("VulnerabilityApplicabilityChanged", "RenewalPriorityChanged"):
        if site:
            workspace._RENEWAL_CACHE.pop(site, None)
            assurance_service._SITE_CACHE.pop(site, None)
        else:
            workspace._RENEWAL_CACHE.clear()
            assurance_service._SITE_CACHE.clear()
        _evict_site_assurance_entries(site)
        clear_operational_caches(site=site)
        invalidated_scopes.extend(["topology_dependent_renewal", "site_assurance", "site_operations"])
        preserved_scopes.extend(["site_topology", "static_lifecycle_catalog"])

    elif etype == "LifecycleStateChanged":
        if event.payload.get("catalog_updated"):
            assurance_store.clear_lifecycle_cache()
            invalidated_scopes.append("static_lifecycle_catalog")
        else:
            preserved_scopes.append("static_lifecycle_catalog")
        if site:
            workspace._RENEWAL_CACHE.pop(site, None)
            assurance_service._SITE_CACHE.pop(site, None)
        else:
            workspace._RENEWAL_CACHE.clear()
            assurance_service._SITE_CACHE.clear()
        _evict_site_assurance_entries(site)
        invalidated_scopes.extend(["topology_dependent_renewal", "site_assurance"])
        preserved_scopes.append("site_topology")

    else:
        # Operational alerts, incidents, reachability, verification
        if site:
            workspace._OPERATIONS_CACHE.pop(site, None)
        else:
            workspace._OPERATIONS_CACHE.clear()
        clear_operational_caches(site=site)
        _evict_site_assurance_entries(site)
        invalidated_scopes.extend(["site_operations", "site_assurance"])
        preserved_scopes.extend(["site_topology", "static_lifecycle_catalog", "site_compliance_cache"])

    return {
        "event_id": event.event_id,
        "event_type": etype,
        "site": site,
        "invalidated_scopes": invalidated_scopes,
        "preserved_scopes": preserved_scopes,
        "static_lifecycle_catalog_invalidated": "static_lifecycle_catalog" in invalidated_scopes,
    }
