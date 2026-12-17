"""Connecteur AWS (Amazon Web Services) en LECTURE SEULE pour NAICA.

Collecte les VPC, sous-réseaux, connexions/passerelles VPN, Security Groups et instances EC2
sur une ou plusieurs régions configurées, évalue la posture de sécurité de façon déterministe
et persiste dans `external_inventory_items` / `external_alerts` (`source='cloud_aws'`).

Dépendance `boto3` strictement optionnelle (import paresseux) : l'import de ce module ne lève
jamais `ImportError` si `boto3` est absent ; un client mock peut être injecté pour les tests.
"""

from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional, Tuple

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

DEFAULT_AWS_REGION = "eu-west-1"
_SOURCE = cloud_source_name("aws")


def _parse_regions(raw_regions: Any, raw_region: Any) -> List[str]:
    regions: List[str] = []
    if isinstance(raw_regions, list):
        regions = [str(r).strip() for r in raw_regions if str(r).strip()]
    elif isinstance(raw_regions, str) and raw_regions.strip():
        regions = [r.strip() for r in raw_regions.split(",") if r.strip()]

    if not regions and isinstance(raw_region, str) and raw_region.strip():
        regions = [raw_region.strip()]

    return regions or [DEFAULT_AWS_REGION]


def load_aws_config(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Charge la configuration AWS depuis les variables `NAICA_AWS_*`, `settings` et le Vault."""
    cfg = get_cloud_connector_config("aws", settings)

    access_ref = os.environ.get("NAICA_AWS_ACCESS_KEY_ID") or cfg.get("access_key_id") or ""
    secret_ref = os.environ.get("NAICA_AWS_SECRET_ACCESS_KEY") or cfg.get("secret_access_key") or ""
    token_ref = os.environ.get("NAICA_AWS_SESSION_TOKEN") or cfg.get("session_token") or ""

    access_key_id = resolve_secret(access_ref, fallback_vault_key="aws_access_key_id")
    secret_access_key = resolve_secret(secret_ref, fallback_vault_key="aws_secret_access_key")
    session_token = resolve_secret(token_ref, fallback_vault_key="aws_session_token")

    role_arn = (os.environ.get("NAICA_AWS_ROLE_ARN") or cfg.get("role_arn") or "").strip()
    account_id = (os.environ.get("NAICA_AWS_ACCOUNT_ID") or cfg.get("account_id") or "").strip()
    regions = _parse_regions(
        os.environ.get("NAICA_AWS_REGIONS") or cfg.get("regions"),
        os.environ.get("NAICA_AWS_REGION") or cfg.get("region"),
    )
    timeout = int(cfg.get("timeout_seconds", 15))
    verify_tls = True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls"))

    return {
        "enabled": bool(cfg.get("enabled", False)),
        "access_key_id": access_key_id,
        "secret_access_key": secret_access_key,
        "session_token": session_token,
        "role_arn": role_arn,
        "account_id": account_id,
        "regions": regions,
        "timeout": timeout,
        "verify_tls": verify_tls,
    }


def is_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    """Vrai si des identifiants AWS (clés d'accès ou `role_arn`) sont configurés."""
    cfg = load_aws_config(settings)
    has_keys = bool(cfg["access_key_id"] and cfg["secret_access_key"])
    return bool(has_keys or cfg["role_arn"])


def _aws_secrets(cfg: Dict[str, Any]) -> List[str]:
    return [cfg["access_key_id"], cfg["secret_access_key"], cfg["session_token"]]


def _import_boto3() -> Any:
    try:
        import boto3  # type: ignore
        return boto3
    except ImportError as exc:
        raise RuntimeError(
            "boto3 requis pour le connecteur AWS (installez `boto3` ou injectez un client mock)."
        ) from exc


def _resolve_boto_session(cfg: Dict[str, Any], region: str) -> Any:
    boto3 = _import_boto3()
    session_kwargs: Dict[str, Any] = {"region_name": region}
    if cfg["access_key_id"] and cfg["secret_access_key"]:
        session_kwargs["aws_access_key_id"] = cfg["access_key_id"]
        session_kwargs["aws_secret_access_key"] = cfg["secret_access_key"]
        if cfg["session_token"]:
            session_kwargs["aws_session_token"] = cfg["session_token"]

    session = boto3.Session(**session_kwargs)
    if cfg["role_arn"]:
        sts = session.client("sts", region_name=region, verify=cfg["verify_tls"])
        creds = sts.assume_role(
            RoleArn=cfg["role_arn"],
            RoleSessionName="naica-readonly-sync",
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region,
        )
    return session


def _get_service_client(
    cfg: Dict[str, Any],
    service: str,
    region: str,
    client: Any = None,
) -> Any:
    """Résout le client AWS pour un service (`ec2`, `sts`) et une région donnés.

    Supporte :
      - un objet client injecté directement (ex: mock EC2) ;
      - un dict `{region: client}` ou `{service: client}` ;
      - une factory callable `(service, region)` ou `(region,)` ;
      - sinon `boto3` en import paresseux.
    """
    if client is not None:
        if isinstance(client, dict):
            if region in client:
                return client[region]
            if service in client:
                return client[service]
        if callable(client):
            try:
                return client(service, region)
            except TypeError:
                return client(region)
        return client

    session = _resolve_boto_session(cfg, region)
    return session.client(service, region_name=region, verify=cfg["verify_tls"])


def _tags_dict(tags_list: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if isinstance(tags_list, list):
        for t in tags_list:
            if isinstance(t, dict) and t.get("Key"):
                out[str(t["Key"])] = str(t.get("Value") or "")
    return out


def _tag_name(tags: Dict[str, str], fallback: str) -> str:
    return (tags.get("Name") or "").strip() or fallback


def test_connection(
    settings: Optional[Dict[str, Any]] = None,
    client: Any = None,
) -> Dict[str, Any]:
    """Teste la connectivité AWS en lecture seule (`STS get_caller_identity` ou `EC2 describe_vpcs`)."""
    cfg = load_aws_config(settings)
    secrets = _aws_secrets(cfg)

    if not is_configured(settings) and client is None:
        return {
            "ok": False,
            "provider": "aws",
            "account_id": None,
            "regions": cfg["regions"],
            "message": "AWS non configuré (clés d'accès ou role_arn manquant).",
            "latency_ms": None,
        }

    if check_test_network_guard(client=client):
        return {
            "ok": False,
            "provider": "aws",
            "account_id": None,
            "regions": cfg["regions"],
            "message": "Appel réseau AWS interdit en environnement de test.",
            "latency_ms": None,
        }

    region = cfg["regions"][0]
    t0 = time.monotonic()
    try:
        ec2 = _get_service_client(cfg, "ec2", region, client=client)
        account_id = cfg["account_id"] or None

        if hasattr(ec2, "get_caller_identity"):
            ident = ec2.get_caller_identity() or {}
            account_id = str(ident.get("Account") or account_id or "") or None
        elif client is None:
            sts = _get_service_client(cfg, "sts", region, client=None)
            ident = sts.get_caller_identity() or {}
            account_id = str(ident.get("Account") or account_id or "") or None
        else:
            ec2.describe_vpcs()

        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": True,
            "provider": "aws",
            "account_id": account_id,
            "regions": cfg["regions"],
            "message": f"Connexion AWS réussie (région {region}{f', compte {account_id}' if account_id else ''}).",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "provider": "aws",
            "account_id": None,
            "regions": cfg["regions"],
            "message": f"Erreur connexion AWS : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def _collect_region_assets(ec2: Any, region: str, account_id: str) -> List[CloudAsset]:
    assets: List[CloudAsset] = []

    # 1. VPCs
    if hasattr(ec2, "describe_vpcs"):
        resp = ec2.describe_vpcs() or {}
        for vpc in resp.get("Vpcs") or []:
            if not isinstance(vpc, dict):
                continue
            vpc_id = str(vpc.get("VpcId") or "")
            if not vpc_id:
                continue
            tags = _tags_dict(vpc.get("Tags"))
            cidr = vpc.get("CidrBlock")
            assets.append(
                CloudAsset(
                    provider="aws",
                    account_id=account_id,
                    region=region,
                    kind="vpc",
                    external_id=vpc_id,
                    name=_tag_name(tags, vpc_id),
                    ip=None,
                    cidr=str(cidr) if cidr else None,
                    status=str(vpc.get("State") or "available"),
                    tags=tags,
                    raw={"is_default": bool(vpc.get("IsDefault", False)), "cidr": cidr},
                )
            )

    # 2. Subnets
    if hasattr(ec2, "describe_subnets"):
        resp = ec2.describe_subnets() or {}
        for sub in resp.get("Subnets") or []:
            if not isinstance(sub, dict):
                continue
            sub_id = str(sub.get("SubnetId") or "")
            if not sub_id:
                continue
            tags = _tags_dict(sub.get("Tags"))
            cidr = sub.get("CidrBlock")
            assets.append(
                CloudAsset(
                    provider="aws",
                    account_id=account_id,
                    region=region,
                    kind="subnet",
                    external_id=sub_id,
                    name=_tag_name(tags, sub_id),
                    ip=None,
                    cidr=str(cidr) if cidr else None,
                    status=str(sub.get("State") or "available"),
                    tags=tags,
                    raw={
                        "vpc_id": sub.get("VpcId"),
                        "availability_zone": sub.get("AvailabilityZone"),
                        "map_public_ip_on_launch": bool(sub.get("MapPublicIpOnLaunch", False)),
                    },
                )
            )

    # Index optionnel des Customer Gateways pour résoudre les IP pairs on-prem
    cgw_ips: Dict[str, str] = {}
    if hasattr(ec2, "describe_customer_gateways"):
        try:
            cgw_resp = ec2.describe_customer_gateways() or {}
            for cgw in cgw_resp.get("CustomerGateways") or []:
                if isinstance(cgw, dict) and cgw.get("CustomerGatewayId") and cgw.get("IpAddress"):
                    cgw_ips[str(cgw["CustomerGatewayId"])] = str(cgw["IpAddress"]).strip()
        except Exception:
            pass

    # 3. VPN Connections
    if hasattr(ec2, "describe_vpn_connections"):
        resp = ec2.describe_vpn_connections() or {}
        for vpn in resp.get("VpnConnections") or []:
            if not isinstance(vpn, dict):
                continue
            vpn_id = str(vpn.get("VpnConnectionId") or "")
            if not vpn_id:
                continue
            tags = _tags_dict(vpn.get("Tags"))
            raw_state = str(vpn.get("State") or "unknown").strip().lower()
            tunnels: List[Dict[str, Any]] = []
            for t in vpn.get("VgwTelemetry") or []:
                if isinstance(t, dict):
                    tunnels.append(
                        {
                            "outside_ip": t.get("OutsideIpAddress"),
                            "status": str(t.get("Status") or "UNKNOWN").upper(),
                            "status_message": t.get("StatusMessage"),
                            "accepted_route_count": t.get("AcceptedRouteCount"),
                        }
                    )

            if raw_state not in ("available", "active"):
                eff_status = raw_state.upper()
            elif tunnels:
                statuses = [t["status"] for t in tunnels]
                if all(s == "UP" for s in statuses):
                    eff_status = "UP"
                elif any(s == "UP" for s in statuses):
                    eff_status = "DEGRADED"
                else:
                    eff_status = "DOWN"
            else:
                eff_status = "UP"

            cgw_id = str(vpn.get("CustomerGatewayId") or "")
            peer_ip = vpn.get("CustomerGatewayIp") or cgw_ips.get(cgw_id) or None
            primary_ip = peer_ip or (tunnels[0].get("outside_ip") if tunnels else None)
            static_routes = [
                str(r["DestinationCidrBlock"]).strip()
                for r in (vpn.get("Routes") or [])
                if isinstance(r, dict) and r.get("DestinationCidrBlock")
            ]

            assets.append(
                CloudAsset(
                    provider="aws",
                    account_id=account_id,
                    region=region,
                    kind="vpn_gateway",
                    external_id=vpn_id,
                    name=_tag_name(tags, vpn_id),
                    ip=str(primary_ip) if primary_ip else None,
                    cidr=static_routes[0] if static_routes else None,
                    status=eff_status,
                    tags=tags,
                    raw={
                        "vpn_gateway_id": vpn.get("VpnGatewayId"),
                        "transit_gateway_id": vpn.get("TransitGatewayId"),
                        "customer_gateway_id": cgw_id or None,
                        "peer_ip": peer_ip,
                        "state": raw_state,
                        "tunnels": tunnels,
                        "static_routes": static_routes,
                    },
                )
            )

    # 4. Security Groups (règles entrantes)
    if hasattr(ec2, "describe_security_groups"):
        resp = ec2.describe_security_groups() or {}
        for sg in resp.get("SecurityGroups") or []:
            if not isinstance(sg, dict):
                continue
            sg_id = str(sg.get("GroupId") or "")
            if not sg_id:
                continue
            sg_name = str(sg.get("GroupName") or sg_id)
            tags = _tags_dict(sg.get("Tags"))
            perms = sg.get("IpPermissions") or []

            for idx, perm in enumerate(perms):
                if not isinstance(perm, dict):
                    continue
                sources: List[str] = []
                for r4 in perm.get("IpRanges") or []:
                    if isinstance(r4, dict) and r4.get("CidrIp"):
                        sources.append(str(r4["CidrIp"]).strip())
                for r6 in perm.get("Ipv6Ranges") or []:
                    if isinstance(r6, dict) and r6.get("CidrIpv6"):
                        sources.append(str(r6["CidrIpv6"]).strip())

                proto = str(perm.get("IpProtocol") or "-1")
                from_port = perm.get("FromPort")
                to_port = perm.get("ToPort")
                port_desc = "ALL" if proto == "-1" else (
                    f"{from_port}" if from_port == to_port and from_port is not None else f"{from_port}-{to_port}"
                )

                assets.append(
                    CloudAsset(
                        provider="aws",
                        account_id=account_id,
                        region=region,
                        kind="firewall_rule",
                        external_id=f"{sg_id}:in:{idx}",
                        name=f"{sg_name} ({port_desc})",
                        ip=None,
                        cidr=",".join(sources) if sources else None,
                        status="ACTIVE",
                        tags=tags,
                        raw={
                            "group_id": sg_id,
                            "group_name": sg_name,
                            "vpc_id": sg.get("VpcId"),
                            "direction": "ingress",
                            "action": "allow",
                            "protocol": proto,
                            "from_port": from_port,
                            "to_port": to_port,
                            "sources": sources,
                        },
                    )
                )

    # 5. EC2 Instances
    if hasattr(ec2, "describe_instances"):
        resp = ec2.describe_instances() or {}
        for reservation in resp.get("Reservations") or []:
            if not isinstance(reservation, dict):
                continue
            for inst in reservation.get("Instances") or []:
                if not isinstance(inst, dict):
                    continue
                inst_id = str(inst.get("InstanceId") or "")
                if not inst_id:
                    continue
                tags = _tags_dict(inst.get("Tags"))
                state_obj = inst.get("State") or {}
                state_name = str(state_obj.get("Name") if isinstance(state_obj, dict) else state_obj or "unknown")
                public_ip = inst.get("PublicIpAddress")
                private_ip = inst.get("PrivateIpAddress")
                health = inst.get("HealthStatus") or inst.get("SystemStatus")

                assets.append(
                    CloudAsset(
                        provider="aws",
                        account_id=account_id,
                        region=region,
                        kind="compute_instance",
                        external_id=inst_id,
                        name=_tag_name(tags, inst_id),
                        ip=str(public_ip or private_ip) if (public_ip or private_ip) else None,
                        cidr=None,
                        status=state_name.upper(),
                        tags=tags,
                        raw={
                            "instance_type": inst.get("InstanceType"),
                            "vpc_id": inst.get("VpcId"),
                            "subnet_id": inst.get("SubnetId"),
                            "public_ip": public_ip,
                            "private_ip": private_ip,
                            "health": health,
                        },
                    )
                )

    return assets


def sync_aws(
    settings: Optional[Dict[str, Any]] = None,
    actor: str = "system",
    client: Any = None,
) -> Dict[str, Any]:
    """Synchronise les actifs AWS en lecture seule, évalue la posture et persiste en base."""
    started = now_ts()
    cfg = load_aws_config(settings)
    secrets = _aws_secrets(cfg)

    if not is_configured(settings) and client is None:
        msg = "AWS non configuré (clés d'accès ou role_arn manquant)."
        with db.get_conn() as conn:
            record_sync_run(conn, _SOURCE, "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "provider": "aws", "message": msg, "assets": 0, "findings": 0, "resolved": 0}

    if check_test_network_guard(client=client):
        msg = "Appel réseau AWS interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, _SOURCE, "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "provider": "aws", "message": msg, "assets": 0, "findings": 0, "resolved": 0}

    all_assets: List[CloudAsset] = []
    account_id = cfg["account_id"] or "aws-account"

    try:
        for region in cfg["regions"]:
            ec2 = _get_service_client(cfg, "ec2", region, client=client)
            if not cfg["account_id"] and hasattr(ec2, "get_caller_identity"):
                try:
                    ident = ec2.get_caller_identity() or {}
                    if ident.get("Account"):
                        account_id = str(ident["Account"])
                except Exception:
                    pass
            all_assets.extend(_collect_region_assets(ec2, region, account_id))
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, _SOURCE, "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {
            "ok": False,
            "provider": "aws",
            "message": f"Échec de la synchronisation AWS : {clean_err}",
            "assets": 0,
            "findings": 0,
            "resolved": 0,
        }

    findings = evaluate_cloud_posture(all_assets)
    persisted = persist_cloud_sync(
        "aws",
        all_assets,
        findings,
        actor=actor,
        started_at=started,
        details={"regions": cfg["regions"], "account_id": account_id},
    )

    return {
        "ok": True,
        "provider": "aws",
        "account_id": account_id,
        "regions": cfg["regions"],
        "message": (
            f"Synchronisation AWS terminée : {persisted['assets_saved']} actif(s), "
            f"{persisted['findings_open']} alerte(s) ouverte(s), "
            f"{persisted['findings_resolved']} résolue(s)."
        ),
        "assets": persisted["assets_saved"],
        "by_kind": persisted["by_kind"],
        "findings": persisted["findings_open"],
        "resolved": persisted["findings_resolved"],
        "matched": persisted["matched"],
    }
