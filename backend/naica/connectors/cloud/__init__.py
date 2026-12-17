"""Connecteurs Cloud & Hybride NAICA (AWS, Azure, GCP) en lecture seule."""

from __future__ import annotations

from typing import Any, Dict, Optional

from naica.connectors.cloud import aws, azure, base, gcp
from naica.connectors.cloud.aws import (
    is_configured as is_aws_configured,
    load_aws_config,
    sync_aws,
    test_connection as test_aws,
)
from naica.connectors.cloud.azure import (
    is_configured as is_azure_configured,
    load_azure_config,
    sync_azure,
    test_connection as test_azure,
)
from naica.connectors.cloud.base import (
    CLOUD_ASSET_KINDS,
    CLOUD_PROVIDERS,
    CLOUD_SEVERITIES,
    CloudAsset,
    CloudFinding,
    build_hybrid_cloud_summary,
    check_test_network_guard,
    cloud_source_name,
    evaluate_cloud_posture,
    get_cloud_connector_config,
    is_public_ip,
    persist_cloud_sync,
)
from naica.connectors.cloud.gcp import (
    is_configured as is_gcp_configured,
    load_gcp_config,
    sync_gcp,
    test_connection as test_gcp,
)


def is_provider_configured(provider: str, settings: Optional[Dict[str, Any]] = None) -> bool:
    """Indique si le fournisseur cloud demandé (`aws`, `azure`, `gcp`) est configuré."""
    prov = provider.strip().lower()
    if prov == "aws":
        return is_aws_configured(settings)
    if prov == "azure":
        return is_azure_configured(settings)
    if prov == "gcp":
        return is_gcp_configured(settings)
    raise ValueError(f"Fournisseur cloud non pris en charge : {provider!r}")


def test_connection(
    provider: str,
    settings: Optional[Dict[str, Any]] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Point d'entrée unifié de test de connectivité pour `aws`, `azure` ou `gcp`."""
    prov = provider.strip().lower()
    if prov == "aws":
        return test_aws(settings=settings, client=kwargs.get("client"))
    if prov == "azure":
        return test_azure(settings=settings, http=kwargs.get("http"))
    if prov == "gcp":
        return test_gcp(settings=settings, http=kwargs.get("http"))
    raise ValueError(f"Fournisseur cloud non pris en charge : {provider!r}")


def sync_provider(
    provider: str,
    settings: Optional[Dict[str, Any]] = None,
    actor: str = "system",
    **kwargs: Any,
) -> Dict[str, Any]:
    """Point d'entrée unifié de synchronisation lecture seule pour `aws`, `azure` ou `gcp`."""
    prov = provider.strip().lower()
    if prov == "aws":
        return sync_aws(settings=settings, actor=actor, client=kwargs.get("client"))
    if prov == "azure":
        return sync_azure(settings=settings, actor=actor, http=kwargs.get("http"))
    if prov == "gcp":
        return sync_gcp(settings=settings, actor=actor, http=kwargs.get("http"))
    raise ValueError(f"Fournisseur cloud non pris en charge : {provider!r}")


__all__ = [
    "CLOUD_ASSET_KINDS",
    "CLOUD_PROVIDERS",
    "CLOUD_SEVERITIES",
    "CloudAsset",
    "CloudFinding",
    "aws",
    "azure",
    "base",
    "build_hybrid_cloud_summary",
    "check_test_network_guard",
    "cloud_source_name",
    "evaluate_cloud_posture",
    "gcp",
    "get_cloud_connector_config",
    "is_aws_configured",
    "is_azure_configured",
    "is_gcp_configured",
    "is_provider_configured",
    "is_public_ip",
    "load_aws_config",
    "load_azure_config",
    "load_gcp_config",
    "persist_cloud_sync",
    "sync_aws",
    "sync_azure",
    "sync_gcp",
    "sync_provider",
    "test_aws",
    "test_azure",
    "test_connection",
    "test_gcp",
]
