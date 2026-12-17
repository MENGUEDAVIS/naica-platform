"""Connecteur Microsoft Azure (ARM REST API) en LECTURE SEULE pour NAICA.

Authentification par jeton Bearer ou OAuth2 Client Credentials (`tenant_id`, `client_id`,
`client_secret` résolus depuis le Vault / variables `NAICA_AZURE_*`).
Collecte les Virtual Networks (VNets + Subnets), passerelles/connexions VPN,
Network Security Groups (NSG + règles) et Virtual Machines, puis évalue la posture
et persiste dans `external_inventory_items` / `external_alerts` (`source='cloud_azure'`).
"""

from __future__ import annotations

import os
import time
from typing import Any, Callable, Dict, List, Optional

import requests

from naica.connectors.base import (
    now_ts,
    record_sync_run,
    resolve_secret,
    sanitize_text,
)
from naica.connectors.cloud.base import (
    CloudAsset,
    check_test_network_guard,
    cloud_source_name,
    evaluate_cloud_posture,
    get_cloud_connector_config,
    persist_cloud_sync,
)
from naica.database import db

ARM_BASE_URL = "https://management.azure.com"
AZURE_LOGIN_BASE_URL = "https://login.microsoftonline.com"
NETWORK_API_VERSION = "2023-09-01"
COMPUTE_API_VERSION = "2023-09-01"
SUBSCRIPTION_API_VERSION = "2022-12-01"
MAX_ITEMS_PER_KIND = 500
_SOURCE = cloud_source_name("azure")


def load_azure_config(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Charge la configuration Azure depuis `NAICA_AZURE_*`, `settings` et le Vault."""
    cfg = get_cloud_connector_config("azure", settings)

    subscription_id = (
        os.environ.get("NAICA_AZURE_SUBSCRIPTION_ID") or cfg.get("subscription_id") or ""
    ).strip()
    tenant_id = (os.environ.get("NAICA_AZURE_TENANT_ID") or cfg.get("tenant_id") or "").strip()
    client_id = (os.environ.get("NAICA_AZURE_CLIENT_ID") or cfg.get("client_id") or "").strip()

    secret_ref = os.environ.get("NAICA_AZURE_CLIENT_SECRET") or cfg.get("client_secret") or ""
    token_ref = os.environ.get("NAICA_AZURE_TOKEN") or cfg.get("token") or ""
    client_secret = resolve_secret(secret_ref, fallback_vault_key="azure_client_secret")
    token = resolve_secret(token_ref, fallback_vault_key="azure_token")

    resource_group = (
        os.environ.get("NAICA_AZURE_RESOURCE_GROUP") or cfg.get("resource_group") or ""
    ).strip()
    arm_url = (
        os.environ.get("NAICA_AZURE_ARM_URL") or cfg.get("arm_url") or ARM_BASE_URL
    ).strip().rstrip("/")
    verify_tls = True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls"))
    timeout = int(cfg.get("timeout_seconds", 15))

    return {
        "enabled": bool(cfg.get("enabled", False)),
        "subscription_id": subscription_id,
        "tenant_id": tenant_id,
        "client_id": client_id,
        "client_secret": client_secret,
        "token": token,
        "resource_group": resource_group,
        "arm_url": arm_url,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def is_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    """Vrai si `subscription_id` et (Bearer `token` ou OAuth2 `tenant_id`+`client_id`+`client_secret`) sont renseignés."""
    cfg = load_azure_config(settings)
    has_oauth = bool(cfg["tenant_id"] and cfg["client_id"] and cfg["client_secret"])
    return bool(cfg["subscription_id"] and (cfg["token"] or has_oauth))


def _azure_secrets(cfg: Dict[str, Any]) -> List[str]:
    return [cfg["token"], cfg["client_secret"]]


def _http_get(
    url: str,
    *,
    headers: Dict[str, str],
    timeout: int,
    verify_tls: Any,
    http: Optional[Callable[..., Any]] = None,
) -> Any:
    if http is not None:
        if hasattr(http, "get"):
            return http.get(url, headers=headers, timeout=timeout, verify=verify_tls)
        return http(url, headers=headers, timeout=timeout, verify=verify_tls)
    return requests.get(url, headers=headers, timeout=timeout, verify=verify_tls)


def _http_post(
    url: str,
    *,
    data: Dict[str, Any],
    headers: Dict[str, str],
    timeout: int,
    verify_tls: Any,
    http: Optional[Callable[..., Any]] = None,
) -> Any:
    if http is not None:
        if hasattr(http, "post"):
            return http.post(url, data=data, headers=headers, timeout=timeout, verify=verify_tls)
        return http(url, data=data, headers=headers, timeout=timeout, verify=verify_tls)
    return requests.post(url, data=data, headers=headers, timeout=timeout, verify=verify_tls)


def _obtain_bearer_token(
    cfg: Dict[str, Any],
    secrets: List[str],
    http: Optional[Callable[..., Any]] = None,
) -> str:
    if cfg["token"]:
        return cfg["token"]

    token_url = f"{AZURE_LOGIN_BASE_URL}/{cfg['tenant_id']}/oauth2/v2.0/token"
    form = {
        "grant_type": "client_credentials",
        "client_id": cfg["client_id"],
        "client_secret": cfg["client_secret"],
        "scope": "https://management.azure.com/.default",
    }
    resp = _http_post(
        token_url,
        data=form,
        headers={"Accept": "application/json"},
        timeout=cfg["timeout"],
        verify_tls=cfg["verify_tls"],
        http=http,
    )
    if resp.status_code != 200:
        body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
        raise RuntimeError(f"Azure OAuth2 HTTP {resp.status_code} : {body}")
    payload = resp.json() if hasattr(resp, "json") else {}
    access_token = str(payload.get("access_token") or "").strip() if isinstance(payload, dict) else ""
    if not access_token:
        raise RuntimeError("Azure OAuth2 n'a renvoyé aucun access_token.")
    secrets.append(access_token)
    return access_token


def _arm_scope_prefix(cfg: Dict[str, Any]) -> str:
    base = f"{cfg['arm_url']}/subscriptions/{cfg['subscription_id']}"
    if cfg["resource_group"]:
        return f"{base}/resourceGroups/{cfg['resource_group']}"
    return base


def _fetch_arm_list(
    start_url: str,
    headers: Dict[str, str],
    cfg: Dict[str, Any],
    secrets: List[str],
    http: Optional[Callable[..., Any]] = None,
    *,
    allow_404: bool = False,
    cap: int = MAX_ITEMS_PER_KIND,
) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    next_url: Optional[str] = start_url
    pages = 0
    while next_url and len(items) < cap and pages < 20:
        pages += 1
        resp = _http_get(
            next_url,
            headers=headers,
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        if resp.status_code == 404 and allow_404:
            return items
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            raise RuntimeError(f"Azure ARM HTTP {resp.status_code} : {body}")
        payload = resp.json() if hasattr(resp, "json") else {}
        values = payload.get("value") if isinstance(payload, dict) else None
        if not isinstance(values, list):
            break
        for row in values:
            if isinstance(row, dict):
                items.append(row)
                if len(items) >= cap:
                    break
        nxt = payload.get("nextLink") if isinstance(payload, dict) else None
        next_url = str(nxt) if isinstance(nxt, str) and nxt.strip() else None
    return items


def test_connection(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité Azure ARM via `GET /subscriptions/{subscription_id}`."""
    cfg = load_azure_config(settings)
    secrets = _azure_secrets(cfg)

    if not is_configured(settings):
        return {
            "ok": False,
            "provider": "azure",
            "subscription_id": cfg["subscription_id"] or None,
            "message": "Azure non configuré (subscription_id ou identifiants/jeton manquants).",
            "latency_ms": None,
        }

    if check_test_network_guard(http=http):
        return {
            "ok": False,
            "provider": "azure",
            "subscription_id": cfg["subscription_id"],
            "message": "Appel réseau Azure interdit en environnement de test.",
            "latency_ms": None,
        }

    t0 = time.monotonic()
    try:
        token = _obtain_bearer_token(cfg, secrets, http=http)
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        url = f"{cfg['arm_url']}/subscriptions/{cfg['subscription_id']}?api-version={SUBSCRIPTION_API_VERSION}"
        resp = _http_get(
            url,
            headers=headers,
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            return {
                "ok": False,
                "provider": "azure",
                "subscription_id": cfg["subscription_id"],
                "message": f"Échec connexion Azure (HTTP {resp.status_code}) : {body}",
                "latency_ms": latency_ms,
            }
        data = resp.json() if hasattr(resp, "json") else {}
        display_name = (data.get("displayName") if isinstance(data, dict) else None) or cfg["subscription_id"]
        return {
            "ok": True,
            "provider": "azure",
            "subscription_id": cfg["subscription_id"],
            "display_name": str(display_name),
            "message": f"Connexion Azure réussie (souscription {display_name}).",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "provider": "azure",
            "subscription_id": cfg["subscription_id"],
            "message": f"Erreur connexion Azure : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def _azure_tags(obj: Dict[str, Any]) -> Dict[str, str]:
    raw_tags = obj.get("tags")
    if isinstance(raw_tags, dict):
        return {str(k): str(v) for k, v in raw_tags.items()}
    return {}


def _parse_azure_resources(
    subscription_id: str,
    vnets: List[Dict[str, Any]],
    vpn_connections: List[Dict[str, Any]],
    vpn_gateways: List[Dict[str, Any]],
    nsgs: List[Dict[str, Any]],
    vms: List[Dict[str, Any]],
) -> List[CloudAsset]:
    assets: List[CloudAsset] = []

    # 1. Virtual Networks & Subnets
    for vnet in vnets:
        vnet_id = str(vnet.get("id") or vnet.get("name") or "")
        if not vnet_id:
            continue
        vnet_name = str(vnet.get("name") or vnet_id)
        location = str(vnet.get("location") or "global")
        props = vnet.get("properties") if isinstance(vnet.get("properties"), dict) else {}
        addr_space = props.get("addressSpace") if isinstance(props.get("addressSpace"), dict) else {}
        prefixes = [str(p) for p in (addr_space.get("addressPrefixes") or []) if p]
        tags = _azure_tags(vnet)

        assets.append(
            CloudAsset(
                provider="azure",
                account_id=subscription_id,
                region=location,
                kind="vpc",
                external_id=vnet_id,
                name=vnet_name,
                ip=None,
                cidr=prefixes[0] if prefixes else None,
                status=str(props.get("provisioningState") or "Succeeded"),
                tags=tags,
                raw={"address_prefixes": prefixes},
            )
        )

        for sub in props.get("subnets") or []:
            if not isinstance(sub, dict):
                continue
            sub_id = str(sub.get("id") or f"{vnet_id}/subnets/{sub.get('name', '')}")
            sub_name = str(sub.get("name") or sub_id)
            sprops = sub.get("properties") if isinstance(sub.get("properties"), dict) else {}
            sub_cidr = sprops.get("addressPrefix")
            if not sub_cidr and isinstance(sprops.get("addressPrefixes"), list) and sprops["addressPrefixes"]:
                sub_cidr = sprops["addressPrefixes"][0]
            assets.append(
                CloudAsset(
                    provider="azure",
                    account_id=subscription_id,
                    region=location,
                    kind="subnet",
                    external_id=sub_id,
                    name=f"{vnet_name}/{sub_name}",
                    ip=None,
                    cidr=str(sub_cidr) if sub_cidr else None,
                    status=str(sprops.get("provisioningState") or "Succeeded"),
                    tags=tags,
                    raw={"vnet_id": vnet_id, "subnet_name": sub_name},
                )
            )

    # 2. VPN Connections
    for conn in vpn_connections:
        conn_id = str(conn.get("id") or conn.get("name") or "")
        if not conn_id:
            continue
        conn_name = str(conn.get("name") or conn_id)
        location = str(conn.get("location") or "global")
        props = conn.get("properties") if isinstance(conn.get("properties"), dict) else {}
        conn_status = str(
            props.get("connectionStatus") or props.get("provisioningState") or "Unknown"
        ).strip()

        lgw = props.get("localNetworkGateway2")
        lgw_props = lgw.get("properties") if isinstance(lgw, dict) and isinstance(lgw.get("properties"), dict) else {}
        peer_ip = (
            lgw_props.get("gatewayIpAddress")
            or props.get("peerIp")
            or props.get("gatewayIpAddress")
        )
        addr_space = lgw_props.get("localNetworkAddressSpace") if isinstance(lgw_props.get("localNetworkAddressSpace"), dict) else {}
        remote_cidrs = [str(c) for c in (addr_space.get("addressPrefixes") or []) if c]

        assets.append(
            CloudAsset(
                provider="azure",
                account_id=subscription_id,
                region=location,
                kind="vpn_gateway",
                external_id=conn_id,
                name=conn_name,
                ip=str(peer_ip) if peer_ip else None,
                cidr=remote_cidrs[0] if remote_cidrs else None,
                status=conn_status.upper(),
                tags=_azure_tags(conn),
                raw={
                    "connection_type": props.get("connectionType"),
                    "peer_ip": peer_ip,
                    "remote_cidrs": remote_cidrs,
                    "provisioning_state": props.get("provisioningState"),
                },
            )
        )

    # 2b. Virtual Network Gateways (si retournés en complément)
    for gw in vpn_gateways:
        gw_id = str(gw.get("id") or gw.get("name") or "")
        if not gw_id:
            continue
        gw_name = str(gw.get("name") or gw_id)
        location = str(gw.get("location") or "global")
        props = gw.get("properties") if isinstance(gw.get("properties"), dict) else {}
        gw_status = str(props.get("provisioningState") or "Succeeded").strip().upper()
        assets.append(
            CloudAsset(
                provider="azure",
                account_id=subscription_id,
                region=location,
                kind="vpn_gateway",
                external_id=gw_id,
                name=gw_name,
                ip=props.get("publicIpAddress") or None,
                cidr=None,
                status=gw_status,
                tags=_azure_tags(gw),
                raw={
                    "gateway_type": props.get("gatewayType"),
                    "vpn_type": props.get("vpnType"),
                    "sku": (props.get("sku") or {}).get("name") if isinstance(props.get("sku"), dict) else None,
                },
            )
        )

    # 3. Network Security Groups (règles)
    for nsg in nsgs:
        nsg_id = str(nsg.get("id") or nsg.get("name") or "")
        if not nsg_id:
            continue
        nsg_name = str(nsg.get("name") or nsg_id)
        location = str(nsg.get("location") or "global")
        props = nsg.get("properties") if isinstance(nsg.get("properties"), dict) else {}
        tags = _azure_tags(nsg)

        for idx, rule in enumerate(props.get("securityRules") or []):
            if not isinstance(rule, dict):
                continue
            rprops = rule.get("properties") if isinstance(rule.get("properties"), dict) else rule
            rule_name = str(rule.get("name") or f"rule-{idx}")
            rule_id = str(rule.get("id") or f"{nsg_id}/securityRules/{rule_name}")

            sources: List[str] = []
            if rprops.get("sourceAddressPrefix"):
                sources.append(str(rprops["sourceAddressPrefix"]).strip())
            for sp in rprops.get("sourceAddressPrefixes") or []:
                if sp:
                    sources.append(str(sp).strip())

            ports: List[str] = []
            if rprops.get("destinationPortRange"):
                ports.append(str(rprops["destinationPortRange"]).strip())
            for dp in rprops.get("destinationPortRanges") or []:
                if dp:
                    ports.append(str(dp).strip())

            direction = str(rprops.get("direction") or "Inbound").strip().lower()
            access = str(rprops.get("access") or "Allow").strip().lower()
            protocol = str(rprops.get("protocol") or "*").strip().lower()

            assets.append(
                CloudAsset(
                    provider="azure",
                    account_id=subscription_id,
                    region=location,
                    kind="firewall_rule",
                    external_id=rule_id,
                    name=f"{nsg_name}/{rule_name}",
                    ip=None,
                    cidr=",".join(sources) if sources else None,
                    status=str(rprops.get("provisioningState") or "ACTIVE"),
                    tags=tags,
                    raw={
                        "nsg_id": nsg_id,
                        "nsg_name": nsg_name,
                        "priority": rprops.get("priority"),
                        "direction": direction,
                        "action": access,
                        "protocol": protocol,
                        "sources": sources,
                        "ports": ports,
                    },
                )
            )

    # 4. Virtual Machines
    for vm in vms:
        vm_id = str(vm.get("id") or vm.get("name") or "")
        if not vm_id:
            continue
        vm_name = str(vm.get("name") or vm_id)
        location = str(vm.get("location") or "global")
        props = vm.get("properties") if isinstance(vm.get("properties"), dict) else {}
        prov_state = str(props.get("provisioningState") or "Succeeded").strip()

        power_state = None
        inst_view = props.get("instanceView") if isinstance(props.get("instanceView"), dict) else {}
        for st in inst_view.get("statuses") or []:
            if isinstance(st, dict):
                code = str(st.get("code") or "")
                if code.startswith("PowerState/"):
                    power_state = code.split("/", 1)[1].upper()
                elif code.startswith("ProvisioningState/failed"):
                    prov_state = "FAILED"

        eff_status = (
            "FAILED"
            if prov_state.lower() in ("failed", "error")
            else (power_state or prov_state.upper())
        )
        public_ip = props.get("publicIpAddress") or vm.get("publicIpAddress")
        private_ip = props.get("privateIpAddress") or vm.get("privateIpAddress")
        health = props.get("healthStatus") or vm.get("healthStatus")

        assets.append(
            CloudAsset(
                provider="azure",
                account_id=subscription_id,
                region=location,
                kind="compute_instance",
                external_id=vm_id,
                name=vm_name,
                ip=str(public_ip or private_ip) if (public_ip or private_ip) else None,
                cidr=None,
                status=eff_status,
                tags=_azure_tags(vm),
                raw={
                    "vm_size": (props.get("hardwareProfile") or {}).get("vmSize")
                    if isinstance(props.get("hardwareProfile"), dict)
                    else None,
                    "provisioning_state": prov_state,
                    "power_state": power_state,
                    "public_ip": public_ip,
                    "private_ip": private_ip,
                    "health": health,
                },
            )
        )

    return assets


def sync_azure(
    settings: Optional[Dict[str, Any]] = None,
    actor: str = "system",
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Synchronise les actifs Azure ARM en lecture seule, évalue la posture et persiste en base."""
    started = now_ts()
    cfg = load_azure_config(settings)
    secrets = _azure_secrets(cfg)

    if not is_configured(settings):
        msg = "Azure non configuré (subscription_id ou identifiants/jeton manquants)."
        with db.get_conn() as conn:
            record_sync_run(conn, _SOURCE, "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "provider": "azure", "message": msg, "assets": 0, "findings": 0, "resolved": 0}

    if check_test_network_guard(http=http):
        msg = "Appel réseau Azure interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, _SOURCE, "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "provider": "azure", "message": msg, "assets": 0, "findings": 0, "resolved": 0}

    scope = _arm_scope_prefix(cfg)
    try:
        token = _obtain_bearer_token(cfg, secrets, http=http)
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

        vnets = _fetch_arm_list(
            f"{scope}/providers/Microsoft.Network/virtualNetworks?api-version={NETWORK_API_VERSION}",
            headers,
            cfg,
            secrets,
            http=http,
        )
        vpn_connections = _fetch_arm_list(
            f"{scope}/providers/Microsoft.Network/connections?api-version={NETWORK_API_VERSION}",
            headers,
            cfg,
            secrets,
            http=http,
            allow_404=True,
        )
        vpn_gateways = _fetch_arm_list(
            f"{scope}/providers/Microsoft.Network/virtualNetworkGateways?api-version={NETWORK_API_VERSION}",
            headers,
            cfg,
            secrets,
            http=http,
            allow_404=True,
        )
        nsgs = _fetch_arm_list(
            f"{scope}/providers/Microsoft.Network/networkSecurityGroups?api-version={NETWORK_API_VERSION}",
            headers,
            cfg,
            secrets,
            http=http,
        )
        vms = _fetch_arm_list(
            f"{scope}/providers/Microsoft.Compute/virtualMachines?api-version={COMPUTE_API_VERSION}",
            headers,
            cfg,
            secrets,
            http=http,
        )
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, _SOURCE, "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {
            "ok": False,
            "provider": "azure",
            "message": f"Échec de la synchronisation Azure : {clean_err}",
            "assets": 0,
            "findings": 0,
            "resolved": 0,
        }

    assets = _parse_azure_resources(
        cfg["subscription_id"],
        vnets,
        vpn_connections,
        vpn_gateways,
        nsgs,
        vms,
    )
    findings = evaluate_cloud_posture(assets)
    persisted = persist_cloud_sync(
        "azure",
        assets,
        findings,
        actor=actor,
        started_at=started,
        details={"subscription_id": cfg["subscription_id"], "resource_group": cfg["resource_group"] or None},
    )

    return {
        "ok": True,
        "provider": "azure",
        "subscription_id": cfg["subscription_id"],
        "message": (
            f"Synchronisation Azure terminée : {persisted['assets_saved']} actif(s), "
            f"{persisted['findings_open']} alerte(s) ouverte(s), "
            f"{persisted['findings_resolved']} résolue(s)."
        ),
        "assets": persisted["assets_saved"],
        "by_kind": persisted["by_kind"],
        "findings": persisted["findings_open"],
        "resolved": persisted["findings_resolved"],
        "matched": persisted["matched"],
    }
