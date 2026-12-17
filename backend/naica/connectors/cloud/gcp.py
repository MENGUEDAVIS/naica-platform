"""Connecteur Google Cloud Platform (Compute Engine REST API) en LECTURE SEULE pour NAICA.

Authentification par jeton OAuth2 / Bearer (`NAICA_GCP_TOKEN` ou `VAULT:gcp_token`).
Collecte les réseaux VPC (`global/networks`), sous-réseaux (`aggregated/subnetworks`),
tunnels VPN (`aggregated/vpnTunnels`), règles pare-feu (`global/firewalls`) et instances
Compute Engine (`aggregated/instances`), puis évalue la posture et persiste dans
`external_inventory_items` / `external_alerts` (`source='cloud_gcp'`).
"""

from __future__ import annotations

import os
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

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

GCP_COMPUTE_BASE_URL = "https://compute.googleapis.com/compute/v1"
MAX_ITEMS_PER_KIND = 500
_SOURCE = cloud_source_name("gcp")


def load_gcp_config(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Charge la configuration GCP depuis `NAICA_GCP_*`, `settings` et le Vault."""
    cfg = get_cloud_connector_config("gcp", settings)

    project_id = (
        os.environ.get("NAICA_GCP_PROJECT_ID") or cfg.get("project_id") or ""
    ).strip()
    token_ref = os.environ.get("NAICA_GCP_TOKEN") or cfg.get("token") or ""
    token = resolve_secret(token_ref, fallback_vault_key="gcp_token")
    api_url = (
        os.environ.get("NAICA_GCP_API_URL") or cfg.get("api_url") or GCP_COMPUTE_BASE_URL
    ).strip().rstrip("/")
    region = (os.environ.get("NAICA_GCP_REGION") or cfg.get("region") or "").strip()
    verify_tls = True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls"))
    timeout = int(cfg.get("timeout_seconds", 15))

    return {
        "enabled": bool(cfg.get("enabled", False)),
        "project_id": project_id,
        "token": token,
        "api_url": api_url,
        "region": region,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def is_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    """Vrai si `project_id` et un jeton OAuth2/Bearer sont configurés."""
    cfg = load_gcp_config(settings)
    return bool(cfg["project_id"] and cfg["token"])


def _http_get(
    url: str,
    *,
    headers: Dict[str, str],
    params: Optional[Dict[str, Any]],
    timeout: int,
    verify_tls: Any,
    http: Optional[Callable[..., Any]] = None,
) -> Any:
    if http is not None:
        if hasattr(http, "get"):
            return http.get(url, headers=headers, params=params, timeout=timeout, verify=verify_tls)
        return http(url, headers=headers, params=params, timeout=timeout, verify=verify_tls)
    return requests.get(url, headers=headers, params=params, timeout=timeout, verify=verify_tls)


def _fetch_gcp_list(
    url: str,
    headers: Dict[str, str],
    cfg: Dict[str, Any],
    secrets: List[str],
    http: Optional[Callable[..., Any]] = None,
    *,
    aggregated_field: Optional[str] = None,
    cap: int = MAX_ITEMS_PER_KIND,
) -> List[Tuple[str, Dict[str, Any]]]:
    """Collecte une liste GCP paginée (globale `items[]` ou agrégée `items{scope: {field: []}}`)."""
    results: List[Tuple[str, Dict[str, Any]]] = []
    page_token: Optional[str] = None
    pages = 0

    while len(results) < cap and pages < 20:
        pages += 1
        params: Optional[Dict[str, Any]] = {"pageToken": page_token} if page_token else None
        resp = _http_get(
            url,
            headers=headers,
            params=params,
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            raise RuntimeError(f"GCP Compute HTTP {resp.status_code} : {body}")
        payload = resp.json() if hasattr(resp, "json") else {}
        if not isinstance(payload, dict):
            break

        if aggregated_field:
            scoped = payload.get("items") or {}
            if isinstance(scoped, dict):
                for scope_key, scope_val in scoped.items():
                    if not isinstance(scope_val, dict):
                        continue
                    entries = scope_val.get(aggregated_field) or []
                    if not isinstance(entries, list):
                        continue
                    for entry in entries:
                        if isinstance(entry, dict):
                            results.append((str(scope_key), entry))
                            if len(results) >= cap:
                                break
                    if len(results) >= cap:
                        break
        else:
            entries = payload.get("items") or []
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict):
                        results.append(("global", entry))
                        if len(results) >= cap:
                            break

        nxt = payload.get("nextPageToken")
        page_token = str(nxt).strip() if isinstance(nxt, str) and nxt.strip() else None
        if not page_token:
            break

    return results


def _region_from_scope_or_url(scope_key: str, url_or_name: Optional[str]) -> str:
    candidate = str(url_or_name or scope_key or "global").strip()
    if "/" in candidate:
        candidate = candidate.rstrip("/").rsplit("/", 1)[-1]
    if candidate.startswith("regions/"):
        candidate = candidate.split("/", 1)[1]
    elif candidate.startswith("zones/"):
        candidate = candidate.split("/", 1)[1]
    # Convertit une zone GCP (ex: `europe-west1-b`) en région (`europe-west1`)
    parts = candidate.split("-")
    if len(parts) >= 3 and len(parts[-1]) == 1 and parts[-1].isalpha():
        return "-".join(parts[:-1])
    return candidate or "global"


def test_connection(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité GCP Compute Engine via `GET /projects/{project_id}`."""
    cfg = load_gcp_config(settings)
    secrets = [cfg["token"]]

    if not is_configured(settings):
        return {
            "ok": False,
            "provider": "gcp",
            "project_id": cfg["project_id"] or None,
            "message": "GCP non configuré (project_id ou jeton Bearer manquant).",
            "latency_ms": None,
        }

    if check_test_network_guard(http=http):
        return {
            "ok": False,
            "provider": "gcp",
            "project_id": cfg["project_id"],
            "message": "Appel réseau GCP interdit en environnement de test.",
            "latency_ms": None,
        }

    url = f"{cfg['api_url']}/projects/{cfg['project_id']}"
    headers = {"Authorization": f"Bearer {cfg['token']}", "Accept": "application/json"}
    t0 = time.monotonic()
    try:
        resp = _http_get(
            url,
            headers=headers,
            params=None,
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            return {
                "ok": False,
                "provider": "gcp",
                "project_id": cfg["project_id"],
                "message": f"Échec connexion GCP (HTTP {resp.status_code}) : {body}",
                "latency_ms": latency_ms,
            }
        data = resp.json() if hasattr(resp, "json") else {}
        proj_name = (data.get("name") if isinstance(data, dict) else None) or cfg["project_id"]
        return {
            "ok": True,
            "provider": "gcp",
            "project_id": cfg["project_id"],
            "message": f"Connexion GCP réussie (projet {proj_name}).",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "provider": "gcp",
            "project_id": cfg["project_id"],
            "message": f"Erreur connexion GCP : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def _parse_gcp_resources(
    project_id: str,
    networks: List[Tuple[str, Dict[str, Any]]],
    subnetworks: List[Tuple[str, Dict[str, Any]]],
    vpn_tunnels: List[Tuple[str, Dict[str, Any]]],
    firewalls: List[Tuple[str, Dict[str, Any]]],
    instances: List[Tuple[str, Dict[str, Any]]],
) -> List[CloudAsset]:
    assets: List[CloudAsset] = []

    # 1. VPC Networks
    for _scope, net in networks:
        net_id = str(net.get("id") or net.get("name") or "")
        if not net_id:
            continue
        net_name = str(net.get("name") or net_id)
        assets.append(
            CloudAsset(
                provider="gcp",
                account_id=project_id,
                region="global",
                kind="vpc",
                external_id=net_id,
                name=net_name,
                ip=None,
                cidr=net.get("IPv4Range") or None,
                status="ACTIVE",
                tags={},
                raw={
                    "auto_create_subnetworks": bool(net.get("autoCreateSubnetworks", False)),
                    "routing_mode": (net.get("routingConfig") or {}).get("routingMode")
                    if isinstance(net.get("routingConfig"), dict)
                    else None,
                },
            )
        )

    # 2. Subnetworks
    for scope, sub in subnetworks:
        sub_id = str(sub.get("id") or sub.get("name") or "")
        if not sub_id:
            continue
        sub_name = str(sub.get("name") or sub_id)
        region = _region_from_scope_or_url(scope, sub.get("region"))
        cidr = sub.get("ipCidrRange")
        assets.append(
            CloudAsset(
                provider="gcp",
                account_id=project_id,
                region=region,
                kind="subnet",
                external_id=sub_id,
                name=sub_name,
                ip=sub.get("gatewayAddress") or None,
                cidr=str(cidr) if cidr else None,
                status=str(sub.get("state") or "READY"),
                tags={},
                raw={
                    "network": sub.get("network"),
                    "gateway_address": sub.get("gatewayAddress"),
                    "private_ip_google_access": bool(sub.get("privateIpGoogleAccess", False)),
                },
            )
        )

    # 3. VPN Tunnels
    for scope, tun in vpn_tunnels:
        tun_id = str(tun.get("id") or tun.get("name") or "")
        if not tun_id:
            continue
        tun_name = str(tun.get("name") or tun_id)
        region = _region_from_scope_or_url(scope, tun.get("region"))
        peer_ip = tun.get("peerIp")
        raw_status = str(tun.get("status") or "UNKNOWN").strip().upper()
        remote_selectors = [
            str(c).strip() for c in (tun.get("remoteTrafficSelector") or []) if c
        ]

        assets.append(
            CloudAsset(
                provider="gcp",
                account_id=project_id,
                region=region,
                kind="vpn_gateway",
                external_id=tun_id,
                name=tun_name,
                ip=str(peer_ip) if peer_ip else None,
                cidr=remote_selectors[0] if remote_selectors else None,
                status=raw_status,
                tags={},
                raw={
                    "peer_ip": peer_ip,
                    "ike_version": tun.get("ikeVersion"),
                    "detailed_status": tun.get("detailedStatus"),
                    "remote_cidrs": remote_selectors,
                    "local_traffic_selector": tun.get("localTrafficSelector") or [],
                },
            )
        )

    # 4. Firewall Rules
    for _scope, fw in firewalls:
        fw_id = str(fw.get("id") or fw.get("name") or "")
        if not fw_id:
            continue
        fw_name = str(fw.get("name") or fw_id)
        direction = str(fw.get("direction") or "INGRESS").strip().lower()
        disabled = bool(fw.get("disabled", False))
        sources = [str(s).strip() for s in (fw.get("sourceRanges") or []) if s]

        allowed_list = fw.get("allowed") or []
        denied_list = fw.get("denied") or []

        if allowed_list:
            for idx, entry in enumerate(allowed_list):
                if not isinstance(entry, dict):
                    continue
                proto = str(entry.get("IPProtocol") or "all").strip().lower()
                ports = [str(p).strip() for p in (entry.get("ports") or []) if p]
                ext_id = f"{fw_id}:allow:{idx}" if len(allowed_list) > 1 else fw_id
                assets.append(
                    CloudAsset(
                        provider="gcp",
                        account_id=project_id,
                        region="global",
                        kind="firewall_rule",
                        external_id=ext_id,
                        name=fw_name,
                        ip=None,
                        cidr=",".join(sources) if sources else None,
                        status="DISABLED" if disabled else "ACTIVE",
                        tags={},
                        raw={
                            "network": fw.get("network"),
                            "priority": fw.get("priority"),
                            "direction": direction,
                            "action": "allow",
                            "disabled": disabled,
                            "protocol": proto,
                            "ports": ports,
                            "sources": sources,
                        },
                    )
                )
        elif denied_list:
            for idx, entry in enumerate(denied_list):
                if not isinstance(entry, dict):
                    continue
                proto = str(entry.get("IPProtocol") or "all").strip().lower()
                ports = [str(p).strip() for p in (entry.get("ports") or []) if p]
                ext_id = f"{fw_id}:deny:{idx}" if len(denied_list) > 1 else fw_id
                assets.append(
                    CloudAsset(
                        provider="gcp",
                        account_id=project_id,
                        region="global",
                        kind="firewall_rule",
                        external_id=ext_id,
                        name=fw_name,
                        ip=None,
                        cidr=",".join(sources) if sources else None,
                        status="DISABLED" if disabled else "ACTIVE",
                        tags={},
                        raw={
                            "network": fw.get("network"),
                            "priority": fw.get("priority"),
                            "direction": direction,
                            "action": "deny",
                            "disabled": disabled,
                            "protocol": proto,
                            "ports": ports,
                            "sources": sources,
                        },
                    )
                )

    # 5. Compute Instances
    for scope, inst in instances:
        inst_id = str(inst.get("id") or inst.get("name") or "")
        if not inst_id:
            continue
        inst_name = str(inst.get("name") or inst_id)
        region = _region_from_scope_or_url(scope, inst.get("zone"))
        status_val = str(inst.get("status") or "UNKNOWN").strip().upper()

        private_ip = None
        public_ip = None
        for nic in inst.get("networkInterfaces") or []:
            if not isinstance(nic, dict):
                continue
            if not private_ip and nic.get("networkIP"):
                private_ip = str(nic["networkIP"]).strip()
            for ac in nic.get("accessConfigs") or []:
                if isinstance(ac, dict) and ac.get("natIP") and not public_ip:
                    public_ip = str(ac["natIP"]).strip()

        labels = inst.get("labels") if isinstance(inst.get("labels"), dict) else {}
        tags = {str(k): str(v) for k, v in labels.items()}

        assets.append(
            CloudAsset(
                provider="gcp",
                account_id=project_id,
                region=region,
                kind="compute_instance",
                external_id=inst_id,
                name=inst_name,
                ip=public_ip or private_ip,
                cidr=None,
                status=status_val,
                tags=tags,
                raw={
                    "zone": inst.get("zone"),
                    "machine_type": inst.get("machineType"),
                    "public_ip": public_ip,
                    "private_ip": private_ip,
                    "health": inst.get("healthStatus"),
                },
            )
        )

    return assets


def sync_gcp(
    settings: Optional[Dict[str, Any]] = None,
    actor: str = "system",
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Synchronise les actifs GCP Compute Engine en lecture seule, évalue la posture et persiste en base."""
    started = now_ts()
    cfg = load_gcp_config(settings)
    secrets = [cfg["token"]]

    if not is_configured(settings):
        msg = "GCP non configuré (project_id ou jeton Bearer manquant)."
        with db.get_conn() as conn:
            record_sync_run(conn, _SOURCE, "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "provider": "gcp", "message": msg, "assets": 0, "findings": 0, "resolved": 0}

    if check_test_network_guard(http=http):
        msg = "Appel réseau GCP interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, _SOURCE, "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "provider": "gcp", "message": msg, "assets": 0, "findings": 0, "resolved": 0}

    base = f"{cfg['api_url']}/projects/{cfg['project_id']}"
    headers = {"Authorization": f"Bearer {cfg['token']}", "Accept": "application/json"}

    try:
        networks = _fetch_gcp_list(f"{base}/global/networks", headers, cfg, secrets, http=http)
        subnetworks = _fetch_gcp_list(
            f"{base}/aggregated/subnetworks",
            headers,
            cfg,
            secrets,
            http=http,
            aggregated_field="subnetworks",
        )
        vpn_tunnels = _fetch_gcp_list(
            f"{base}/aggregated/vpnTunnels",
            headers,
            cfg,
            secrets,
            http=http,
            aggregated_field="vpnTunnels",
        )
        firewalls = _fetch_gcp_list(f"{base}/global/firewalls", headers, cfg, secrets, http=http)
        instances = _fetch_gcp_list(
            f"{base}/aggregated/instances",
            headers,
            cfg,
            secrets,
            http=http,
            aggregated_field="instances",
        )
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, _SOURCE, "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {
            "ok": False,
            "provider": "gcp",
            "message": f"Échec de la synchronisation GCP : {clean_err}",
            "assets": 0,
            "findings": 0,
            "resolved": 0,
        }

    assets = _parse_gcp_resources(
        cfg["project_id"],
        networks,
        subnetworks,
        vpn_tunnels,
        firewalls,
        instances,
    )
    findings = evaluate_cloud_posture(assets)
    persisted = persist_cloud_sync(
        "gcp",
        assets,
        findings,
        actor=actor,
        started_at=started,
        details={"project_id": cfg["project_id"]},
    )

    return {
        "ok": True,
        "provider": "gcp",
        "project_id": cfg["project_id"],
        "message": (
            f"Synchronisation GCP terminée : {persisted['assets_saved']} actif(s), "
            f"{persisted['findings_open']} alerte(s) ouverte(s), "
            f"{persisted['findings_resolved']} résolue(s)."
        ),
        "assets": persisted["assets_saved"],
        "by_kind": persisted["by_kind"],
        "findings": persisted["findings_open"],
        "resolved": persisted["findings_resolved"],
        "matched": persisted["matched"],
    }
