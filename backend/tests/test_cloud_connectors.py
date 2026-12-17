"""Tests complets des connecteurs Cloud & Hybride NAICA (AWS, Azure, GCP) :
connectivité, garde-fou réseau pytest, redaction des secrets, collecte multi-ressources,
évaluation déterministe de la posture, résolution automatique des alertes disparues,
préservation absolue de la table `devices` et corrélation hybride on-prem ↔ cloud."""

from __future__ import annotations

import builtins
import json
from typing import Any, Dict, List, Optional

import pytest

from naica.connectors import cloud
from naica.connectors.cloud import aws, azure, gcp
from naica.connectors.cloud.base import (
    CLOUD_PROVIDERS,
    CloudAsset,
    build_hybrid_cloud_summary,
    evaluate_cloud_posture,
    persist_cloud_sync,
)
from naica.database import db


class FakeResponse:
    def __init__(self, status_code: int = 200, json_data: Any = None, text: str = ""):
        self.status_code = status_code
        self._json = json_data
        if json_data is not None and not text:
            self.text = json.dumps(json_data)
        else:
            self.text = text

    def json(self) -> Any:
        if self._json is not None:
            return self._json
        return json.loads(self.text)


@pytest.fixture
def isolated_cloud_db(tmp_path, monkeypatch):
    """Base SQLite isolée peuplée d'équipements on-prem et de liens WAN de référence."""
    db_file = tmp_path / "cloud_connectors_test.db"
    monkeypatch.setattr(db, "DB_PATH", db_file)
    db.init_db()
    # Nettoyer les variables d'environnement cloud éventuelles pour éviter toute fuite
    for var in (
        "NAICA_AWS_ACCESS_KEY_ID",
        "NAICA_AWS_SECRET_ACCESS_KEY",
        "NAICA_AWS_SESSION_TOKEN",
        "NAICA_AWS_ROLE_ARN",
        "NAICA_AWS_REGION",
        "NAICA_AWS_REGIONS",
        "NAICA_AWS_ACCOUNT_ID",
        "NAICA_AZURE_SUBSCRIPTION_ID",
        "NAICA_AZURE_TENANT_ID",
        "NAICA_AZURE_CLIENT_ID",
        "NAICA_AZURE_CLIENT_SECRET",
        "NAICA_AZURE_TOKEN",
        "NAICA_AZURE_RESOURCE_GROUP",
        "NAICA_GCP_PROJECT_ID",
        "NAICA_GCP_TOKEN",
        "NAICA_GCP_REGION",
        "NAICA_ALLOW_TEST_NETWORK",
    ):
        monkeypatch.delenv(var, raising=False)

    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model) VALUES (?, ?, ?, ?, ?)",
            ("FW-HQ-EDGE-01", "198.51.100.10", "Douala-HQ", "firewall", "FortiGate-200F"),
        )
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model) VALUES (?, ?, ?, ?, ?)",
            ("SW-DC-CORE-01", "10.50.1.10", "Douala-HQ", "core", "Cisco-C9500"),
        )
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model) VALUES (?, ?, ?, ?, ?)",
            ("RTR-BRANCH-01", "10.60.2.1", "Yaounde", "wan", "ISR4331"),
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS wan_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site TEXT NOT NULL,
                operator TEXT NOT NULL,
                target TEXT NOT NULL,
                source_ip TEXT,
                enabled INTEGER DEFAULT 1,
                updated_at TEXT
            )"""
        )
        conn.execute(
            "INSERT INTO wan_links (site, operator, target, source_ip, enabled) VALUES (?, ?, ?, ?, 1)",
            ("Douala-HQ", "Orange-Fibre", "8.8.8.8", "203.0.113.10"),
        )
        conn.commit()
    return db_file


def _snapshot_devices() -> List[tuple]:
    with db.get_conn() as conn:
        return [
            tuple(r)
            for r in conn.execute(
                "SELECT id, hostname, ip, site, role, model FROM devices ORDER BY id"
            ).fetchall()
        ]


# ---------------------------------------------------------------------------
# 1. Évaluateur déterministe de posture (`evaluate_cloud_posture`)
# ---------------------------------------------------------------------------

def test_evaluate_cloud_posture_firewall_vpn_and_compute_rules():
    assets = [
        # 1. Tous les ports ouverts sur 0.0.0.0/0 -> CRITIQUE
        CloudAsset(
            provider="aws",
            account_id="123456789012",
            region="eu-west-1",
            kind="firewall_rule",
            external_id="sg-open-all",
            name="sg-prod-wide-open",
            cidr="0.0.0.0/0",
            status="ACTIVE",
            raw={"direction": "ingress", "action": "allow", "protocol": "-1", "sources": ["0.0.0.0/0"]},
        ),
        # 2. SSH 22 exposé via plage 20-25 sur ::/0 -> CRITIQUE
        CloudAsset(
            provider="azure",
            account_id="sub-1",
            region="westeurope",
            kind="firewall_rule",
            external_id="nsg-ssh-v6",
            name="nsg/allow-ssh-v6",
            cidr="::/0",
            status="ACTIVE",
            raw={"direction": "inbound", "action": "allow", "protocol": "tcp", "ports": ["20-25"], "sources": ["::/0"]},
        ),
        # 3. RDP 3389 + PostgreSQL 5432 + Redis 6379 sur 0.0.0.0/0 -> CRITIQUE (3389) + HAUTE (5432, 6379)
        CloudAsset(
            provider="gcp",
            account_id="proj-1",
            region="global",
            kind="firewall_rule",
            external_id="fw-admin-db",
            name="allow-rdp-db",
            cidr="0.0.0.0/0",
            status="ACTIVE",
            raw={
                "direction": "ingress",
                "action": "allow",
                "protocol": "tcp",
                "ports": ["3389", "5432", "6379"],
                "sources": ["0.0.0.0/0"],
            },
        ),
        # 4. Règles sûres (CIDR privé, Deny, Egress, Disabled) -> AUCUNE alerte
        CloudAsset(
            provider="aws",
            account_id="123456789012",
            region="eu-west-1",
            kind="firewall_rule",
            external_id="sg-private-ssh",
            name="sg-bastion-private",
            cidr="10.0.0.0/8",
            status="ACTIVE",
            raw={"direction": "ingress", "action": "allow", "protocol": "tcp", "from_port": 22, "to_port": 22, "sources": ["10.0.0.0/8"]},
        ),
        CloudAsset(
            provider="azure",
            account_id="sub-1",
            region="westeurope",
            kind="firewall_rule",
            external_id="nsg-deny-all",
            name="nsg/deny-internet",
            cidr="0.0.0.0/0",
            status="ACTIVE",
            raw={"direction": "inbound", "action": "deny", "protocol": "*", "ports": ["*"], "sources": ["0.0.0.0/0"]},
        ),
        CloudAsset(
            provider="gcp",
            account_id="proj-1",
            region="global",
            kind="firewall_rule",
            external_id="fw-disabled",
            name="old-ssh-disabled",
            cidr="0.0.0.0/0",
            status="DISABLED",
            raw={"direction": "ingress", "action": "allow", "disabled": True, "protocol": "tcp", "ports": ["22"], "sources": ["0.0.0.0/0"]},
        ),
        # 5. VPN DOWN vs UP
        CloudAsset(
            provider="aws",
            account_id="123456789012",
            region="eu-west-1",
            kind="vpn_gateway",
            external_id="vpn-down-1",
            name="vpn-hq-primary",
            ip="203.0.113.10",
            status="DOWN",
            raw={"tunnels": [{"outside_ip": "52.1.2.3", "status": "DOWN"}]},
        ),
        CloudAsset(
            provider="gcp",
            account_id="proj-1",
            region="europe-west1",
            kind="vpn_gateway",
            external_id="vpn-up-1",
            name="vpn-hq-backup",
            ip="203.0.113.11",
            status="ESTABLISHED",
            raw={},
        ),
        # 6. Instance publique dégradée -> HAUTE ; privée dégradée ou publique saine -> aucune alerte
        CloudAsset(
            provider="aws",
            account_id="123456789012",
            region="eu-west-1",
            kind="compute_instance",
            external_id="i-pub-bad",
            name="web-front-01",
            ip="54.210.10.5",
            status="DEGRADED",
            raw={"public_ip": "54.210.10.5", "private_ip": "10.100.1.5"},
        ),
        CloudAsset(
            provider="aws",
            account_id="123456789012",
            region="eu-west-1",
            kind="compute_instance",
            external_id="i-priv-bad",
            name="worker-priv-01",
            ip="10.100.1.6",
            status="DEGRADED",
            raw={"public_ip": None, "private_ip": "10.100.1.6"},
        ),
        CloudAsset(
            provider="aws",
            account_id="123456789012",
            region="eu-west-1",
            kind="compute_instance",
            external_id="i-pub-ok",
            name="web-front-02",
            ip="54.210.10.6",
            status="RUNNING",
            raw={"public_ip": "54.210.10.6", "private_ip": "10.100.1.7"},
        ),
    ]

    findings = evaluate_cloud_posture(assets)
    by_id = {f.external_id: f for f in findings}

    assert "sg-open-all:open_all" in by_id
    assert by_id["sg-open-all:open_all"].severity == "CRITIQUE"

    assert "nsg-ssh-v6:open_port_22" in by_id
    assert by_id["nsg-ssh-v6:open_port_22"].severity == "CRITIQUE"

    assert "fw-admin-db:open_port_3389" in by_id
    assert by_id["fw-admin-db:open_port_3389"].severity == "CRITIQUE"
    assert "fw-admin-db:open_port_5432" in by_id
    assert by_id["fw-admin-db:open_port_5432"].severity == "HAUTE"
    assert "fw-admin-db:open_port_6379" in by_id
    assert by_id["fw-admin-db:open_port_6379"].severity == "HAUTE"

    assert "vpn-down-1:vpn_unhealthy" in by_id
    assert by_id["vpn-down-1:vpn_unhealthy"].severity == "CRITIQUE"

    assert "i-pub-bad:public_degraded" in by_id
    assert by_id["i-pub-bad:public_degraded"].severity == "HAUTE"

    # Vérifier qu'aucun faux positif n'a été généré
    assert len(findings) == 7


# ---------------------------------------------------------------------------
# 2. Connecteur AWS (mock injecté, réseau bloqué, boto3 absent, redaction, sync + résolution)
# ---------------------------------------------------------------------------

class FakeAwsEc2Client:
    def __init__(self, *, remediated: bool = False, fail_with: Optional[str] = None):
        self.remediated = remediated
        self.fail_with = fail_with

    def get_caller_identity(self) -> Dict[str, Any]:
        if self.fail_with:
            raise RuntimeError(self.fail_with)
        return {"Account": "111222333444"}

    def describe_vpcs(self) -> Dict[str, Any]:
        if self.fail_with:
            raise RuntimeError(self.fail_with)
        return {
            "Vpcs": [
                {
                    "VpcId": "vpc-0abc111",
                    "CidrBlock": "10.50.0.0/16",
                    "State": "available",
                    "Tags": [{"Key": "Name", "Value": "vpc-prod-eu"}],
                }
            ]
        }

    def describe_subnets(self) -> Dict[str, Any]:
        return {
            "Subnets": [
                {
                    "SubnetId": "subnet-01",
                    "VpcId": "vpc-0abc111",
                    "CidrBlock": "10.50.10.0/24",
                    "AvailabilityZone": "eu-west-1a",
                    "State": "available",
                    "Tags": [{"Key": "Name", "Value": "sub-app-a"}],
                }
            ]
        }

    def describe_customer_gateways(self) -> Dict[str, Any]:
        return {
            "CustomerGateways": [
                {"CustomerGatewayId": "cgw-hq-01", "IpAddress": "203.0.113.10"}
            ]
        }

    def describe_vpn_connections(self) -> Dict[str, Any]:
        tunnel_status = "UP" if self.remediated else "DOWN"
        return {
            "VpnConnections": [
                {
                    "VpnConnectionId": "vpn-0999",
                    "State": "available",
                    "CustomerGatewayId": "cgw-hq-01",
                    "VpnGatewayId": "vgw-01",
                    "Tags": [{"Key": "Name", "Value": "vpn-douala-hq"}],
                    "VgwTelemetry": [
                        {"OutsideIpAddress": "52.18.10.1", "Status": tunnel_status},
                        {"OutsideIpAddress": "52.18.10.2", "Status": tunnel_status},
                    ],
                    "Routes": [{"DestinationCidrBlock": "10.50.1.0/24"}],
                }
            ]
        }

    def describe_security_groups(self) -> Dict[str, Any]:
        perms = (
            [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "10.50.0.0/16"}],
                }
            ]
            if self.remediated
            else [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                },
            ]
        )
        return {
            "SecurityGroups": [
                {
                    "GroupId": "sg-0123",
                    "GroupName": "sg-edge-app",
                    "VpcId": "vpc-0abc111",
                    "IpPermissions": perms,
                }
            ]
        }

    def describe_instances(self) -> Dict[str, Any]:
        state = "running" if self.remediated else "degraded"
        return {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-0aaabbb",
                            "InstanceType": "t3.medium",
                            "State": {"Name": state},
                            "PublicIpAddress": "52.200.1.20",
                            "PrivateIpAddress": "10.50.10.20",
                            "VpcId": "vpc-0abc111",
                            "SubnetId": "subnet-01",
                            "Tags": [{"Key": "Name", "Value": "aws-bastion-01"}],
                        }
                    ]
                }
            ]
        }


def test_aws_network_guard_missing_boto3_and_secret_redaction(isolated_cloud_db, monkeypatch):
    ak = "AKIA_FAKE_KEY_998877"
    sk = "super_secret_aws_key_123456789"
    settings = {
        "connectors": {
            "cloud_aws": {
                "enabled": True,
                "access_key_id": ak,
                "secret_access_key": sk,
                "regions": ["eu-west-1"],
            }
        }
    }

    assert aws.is_configured(settings) is True
    assert aws.is_configured({"connectors": {}}) is False

    # 1. Blocage réseau sous pytest sans client mock injecté
    blocked = aws.test_connection(settings=settings)
    assert blocked["ok"] is False
    assert "interdit en environnement de test" in blocked["message"]

    # 2. Message explicite "boto3 requis" si boto3 absent et réseau autorisé
    monkeypatch.setenv("NAICA_ALLOW_TEST_NETWORK", "1")
    real_import = builtins.__import__

    def _no_boto3(name, *args, **kwargs):
        if name == "boto3":
            raise ImportError("No module named 'boto3'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_boto3)
    no_boto = aws.test_connection(settings=settings)
    assert no_boto["ok"] is False
    assert "boto3 requis" in no_boto["message"]
    monkeypatch.setattr(builtins, "__import__", real_import)
    monkeypatch.delenv("NAICA_ALLOW_TEST_NETWORK", raising=False)

    # 3. Redaction des secrets dans les erreurs
    bad_client = FakeAwsEc2Client(fail_with=f"InvalidSignature access={ak} secret={sk}")
    err_res = aws.test_connection(settings=settings, client=bad_client)
    assert err_res["ok"] is False
    assert ak not in err_res["message"]
    assert sk not in err_res["message"]
    assert "[REDACTED]" in err_res["message"]

    # 4. Connectivité OK via dispatcher unifié
    ok_res = cloud.test_connection("aws", settings=settings, client=FakeAwsEc2Client())
    assert ok_res["ok"] is True
    assert ok_res["account_id"] == "111222333444"


def test_aws_sync_posture_auto_resolution_and_readonly_devices(isolated_cloud_db):
    before_devices = _snapshot_devices()
    settings = {
        "connectors": {
            "cloud_aws": {
                "enabled": True,
                "access_key_id": "AKIA_TEST_1234",
                "secret_access_key": "secret_test_5678",
                "regions": ["eu-west-1"],
            }
        }
    }

    # Sync 1 : anomalies actives (SSH 0.0.0.0/0, PostgreSQL ::/0, VPN DOWN, EC2 publique dégradée)
    r1 = aws.sync_aws(settings=settings, actor="tester", client=FakeAwsEc2Client(remediated=False))
    assert r1["ok"] is True
    assert r1["assets"] == 6  # 1 vpc, 1 subnet, 1 vpn, 2 sg rules, 1 ec2
    assert r1["findings"] == 4
    assert r1["resolved"] == 0

    with db.get_conn() as conn:
        inv_cnt = conn.execute(
            "SELECT COUNT(*) FROM external_inventory_items WHERE source = 'cloud_aws'"
        ).fetchone()[0]
        open_rows = conn.execute(
            "SELECT external_id, severity, status FROM external_alerts WHERE source = 'cloud_aws' ORDER BY external_id"
        ).fetchall()
        run_row = conn.execute(
            "SELECT connector, status, items_fetched, actor FROM connector_sync_runs WHERE connector = 'cloud_aws' ORDER BY id DESC LIMIT 1"
        ).fetchone()

    assert inv_cnt == 6
    assert len(open_rows) == 4
    assert all(r[2] == "OPEN" for r in open_rows)
    assert tuple(run_row) == ("cloud_aws", "OK", 6, "tester")

    # Sync 2 : remédiation complète -> les 4 alertes passent automatiquement à RESOLVED
    r2 = aws.sync_aws(settings=settings, actor="tester", client=FakeAwsEc2Client(remediated=True))
    assert r2["ok"] is True
    assert r2["findings"] == 0
    assert r2["resolved"] == 4

    with db.get_conn() as conn:
        statuses = [
            tuple(r)
            for r in conn.execute(
                "SELECT DISTINCT status FROM external_alerts WHERE source = 'cloud_aws'"
            ).fetchall()
        ]
    assert statuses == [("RESOLVED",)]

    # Aucun écrasement de la table NAICA `devices`
    assert _snapshot_devices() == before_devices


# ---------------------------------------------------------------------------
# 3. Connecteur Azure (OAuth2 + Bearer, réseau bloqué, redaction, sync + résolution)
# ---------------------------------------------------------------------------

def _make_azure_mock(secret_token: str, *, remediated: bool = False, fail_arm: bool = False):
    def mock_http(url, headers=None, data=None, timeout=15, verify=True):
        if "login.microsoftonline.com" in url:
            assert data["grant_type"] == "client_credentials"
            return FakeResponse(200, {"access_token": secret_token})

        assert headers["Authorization"] == f"Bearer {secret_token}"
        if fail_arm:
            return FakeResponse(401, text=f"Unauthorized token={secret_token}")

        if "/providers/Microsoft.Network/virtualNetworks" in url:
            return FakeResponse(
                200,
                {
                    "value": [
                        {
                            "id": "/subs/sub-1/rg/vnet-prod",
                            "name": "vnet-prod",
                            "location": "francecentral",
                            "properties": {
                                "provisioningState": "Succeeded",
                                "addressSpace": {"addressPrefixes": ["10.70.0.0/16"]},
                                "subnets": [
                                    {
                                        "id": "/subs/sub-1/rg/vnet-prod/subnets/sub-web",
                                        "name": "sub-web",
                                        "properties": {"addressPrefix": "10.70.1.0/24", "provisioningState": "Succeeded"},
                                    }
                                ],
                            },
                        }
                    ]
                },
            )
        if "/providers/Microsoft.Network/connections" in url:
            return FakeResponse(
                200,
                {
                    "value": [
                        {
                            "id": "/subs/sub-1/rg/conn-hq",
                            "name": "vpn-azure-douala",
                            "location": "francecentral",
                            "properties": {
                                "connectionStatus": "Connected" if remediated else "NotConnected",
                                "connectionType": "IPsec",
                                "localNetworkGateway2": {
                                    "properties": {
                                        "gatewayIpAddress": "198.51.100.10",
                                        "localNetworkAddressSpace": {"addressPrefixes": ["10.50.1.0/24"]},
                                    }
                                },
                            },
                        }
                    ]
                },
            )
        if "/providers/Microsoft.Network/virtualNetworkGateways" in url:
            return FakeResponse(404, text="Not found")
        if "/providers/Microsoft.Network/networkSecurityGroups" in url:
            rules = (
                [
                    {
                        "id": "/subs/sub-1/rg/nsg-edge/rules/deny-all",
                        "name": "deny-all-in",
                        "properties": {
                            "direction": "Inbound",
                            "access": "Deny",
                            "protocol": "*",
                            "sourceAddressPrefix": "*",
                            "destinationPortRange": "*",
                        },
                    }
                ]
                if remediated
                else [
                    {
                        "id": "/subs/sub-1/rg/nsg-edge/rules/allow-rdp",
                        "name": "allow-rdp-internet",
                        "properties": {
                            "direction": "Inbound",
                            "access": "Allow",
                            "protocol": "Tcp",
                            "sourceAddressPrefix": "Internet",
                            "destinationPortRange": "3389",
                        },
                    },
                    {
                        "id": "/subs/sub-1/rg/nsg-edge/rules/deny-all",
                        "name": "deny-all-in",
                        "properties": {
                            "direction": "Inbound",
                            "access": "Deny",
                            "protocol": "*",
                            "sourceAddressPrefix": "*",
                            "destinationPortRange": "*",
                        },
                    },
                ]
            )
            return FakeResponse(
                200,
                {
                    "value": [
                        {
                            "id": "/subs/sub-1/rg/nsg-edge",
                            "name": "nsg-edge",
                            "location": "francecentral",
                            "properties": {"securityRules": rules},
                        }
                    ]
                },
            )
        if "/providers/Microsoft.Compute/virtualMachines" in url:
            return FakeResponse(
                200,
                {
                    "value": [
                        {
                            "id": "/subs/sub-1/rg/vm-api-01",
                            "name": "vm-api-01",
                            "location": "francecentral",
                            "properties": {
                                "provisioningState": "Succeeded" if remediated else "Failed",
                                "publicIpAddress": "20.19.10.5",
                                "privateIpAddress": "10.70.1.5",
                                "hardwareProfile": {"vmSize": "Standard_D2s_v3"},
                            },
                        }
                    ]
                },
            )
        # Subscription check
        return FakeResponse(200, {"subscriptionId": "sub-1", "displayName": "NAICA-Prod-Azure"})

    return mock_http


def test_azure_oauth2_test_sync_redaction_and_resolution(isolated_cloud_db):
    before_devices = _snapshot_devices()
    oauth_secret = "az_client_secret_top_999"
    access_token = "eyJ_azure_bearer_token_888"
    settings = {
        "connectors": {
            "cloud_azure": {
                "enabled": True,
                "subscription_id": "sub-1",
                "tenant_id": "tenant-1",
                "client_id": "client-1",
                "client_secret": oauth_secret,
            }
        }
    }

    assert azure.is_configured(settings) is True
    # Garde-fou réseau
    assert azure.test_connection(settings=settings)["ok"] is False

    # Redaction des secrets sur 401
    err = azure.test_connection(
        settings=settings,
        http=_make_azure_mock(access_token, fail_arm=True),
    )
    assert err["ok"] is False
    assert access_token not in err["message"]
    assert "[REDACTED]" in err["message"]

    # Test connexion OK via OAuth2
    ok = azure.test_connection(settings=settings, http=_make_azure_mock(access_token))
    assert ok["ok"] is True
    assert ok["display_name"] == "NAICA-Prod-Azure"

    # Sync 1 : 1 vnet, 1 subnet, 1 vpn (NotConnected -> CRITIQUE), 2 nsg rules (RDP Internet -> CRITIQUE, Deny ignoré), 1 VM (public Failed -> HAUTE)
    r1 = azure.sync_azure(settings=settings, actor="ops", http=_make_azure_mock(access_token, remediated=False))
    assert r1["ok"] is True
    assert r1["assets"] == 6
    assert r1["findings"] == 3
    assert r1["resolved"] == 0

    # Sync 2 : remédiation -> 3 alertes RESOLVED
    r2 = azure.sync_azure(settings=settings, actor="ops", http=_make_azure_mock(access_token, remediated=True))
    assert r2["ok"] is True
    assert r2["findings"] == 0
    assert r2["resolved"] == 3

    assert _snapshot_devices() == before_devices


# ---------------------------------------------------------------------------
# 4. Connecteur GCP (pagination, réseau bloqué, redaction, sync + résolution)
# ---------------------------------------------------------------------------

def _make_gcp_mock(token: str, *, remediated: bool = False, fail_status: Optional[int] = None):
    def mock_http(url, headers=None, params=None, timeout=15, verify=True):
        assert headers["Authorization"] == f"Bearer {token}"
        if fail_status:
            return FakeResponse(fail_status, text=f"Forbidden Bearer={token}")

        if url.endswith("/global/networks"):
            return FakeResponse(
                200,
                {
                    "items": [
                        {
                            "id": "gcp-net-1",
                            "name": "vpc-gcp-core",
                            "autoCreateSubnetworks": False,
                            "routingConfig": {"routingMode": "GLOBAL"},
                        }
                    ]
                },
            )
        if url.endswith("/aggregated/subnetworks"):
            return FakeResponse(
                200,
                {
                    "items": {
                        "regions/europe-west1": {
                            "subnetworks": [
                                {
                                    "id": "gcp-sub-1",
                                    "name": "sub-eu-app",
                                    "region": "https://compute.googleapis.com/compute/v1/projects/p/regions/europe-west1",
                                    "ipCidrRange": "10.80.1.0/24",
                                    "gatewayAddress": "10.80.1.1",
                                    "state": "READY",
                                }
                            ]
                        }
                    }
                },
            )
        if url.endswith("/aggregated/vpnTunnels"):
            return FakeResponse(
                200,
                {
                    "items": {
                        "regions/europe-west1": {
                            "vpnTunnels": [
                                {
                                    "id": "gcp-vpn-1",
                                    "name": "tun-yaounde-branch",
                                    "region": "europe-west1",
                                    "peerIp": "198.51.100.25",
                                    "status": "ESTABLISHED" if remediated else "NO_INCOMING_PACKETS",
                                    "remoteTrafficSelector": ["10.60.2.0/24"],
                                }
                            ]
                        }
                    }
                },
            )
        if url.endswith("/global/firewalls"):
            # Teste aussi la pagination `nextPageToken`
            if params and params.get("pageToken") == "page2":
                return FakeResponse(
                    200,
                    {
                        "items": [
                            {
                                "id": "gcp-fw-2",
                                "name": "allow-mysql-disabled",
                                "direction": "INGRESS",
                                "disabled": True,
                                "sourceRanges": ["0.0.0.0/0"],
                                "allowed": [{"IPProtocol": "tcp", "ports": ["3306"]}],
                            }
                        ]
                    },
                )
            fw_items = (
                [
                    {
                        "id": "gcp-fw-1",
                        "name": "allow-internal-https",
                        "direction": "INGRESS",
                        "disabled": False,
                        "sourceRanges": ["10.80.0.0/16"],
                        "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}],
                    }
                ]
                if remediated
                else [
                    {
                        "id": "gcp-fw-1",
                        "name": "allow-all-internet",
                        "direction": "INGRESS",
                        "disabled": False,
                        "sourceRanges": ["0.0.0.0/0"],
                        "allowed": [{"IPProtocol": "all"}],
                    },
                    {
                        "id": "gcp-fw-3",
                        "name": "allow-ssh-mysql",
                        "direction": "INGRESS",
                        "disabled": False,
                        "sourceRanges": ["0.0.0.0/0"],
                        "allowed": [{"IPProtocol": "tcp", "ports": ["22", "3306"]}],
                    },
                ]
            )
            return FakeResponse(200, {"items": fw_items, "nextPageToken": "page2"})

        if url.endswith("/aggregated/instances"):
            return FakeResponse(
                200,
                {
                    "items": {
                        "zones/europe-west1-b": {
                            "instances": [
                                {
                                    "id": "gcp-vm-1",
                                    "name": "gce-edge-01",
                                    "zone": "https://compute.googleapis.com/compute/v1/projects/p/zones/europe-west1-b",
                                    "status": "RUNNING" if remediated else "REPAIRING",
                                    "networkInterfaces": [
                                        {
                                            "networkIP": "10.80.1.15",
                                            "accessConfigs": [{"natIP": "34.76.10.15"}],
                                        }
                                    ],
                                }
                            ]
                        }
                    }
                },
            )
        return FakeResponse(200, {"name": "naica-gcp-prod"})

    return mock_http


def test_gcp_test_sync_pagination_redaction_and_resolution(isolated_cloud_db):
    before_devices = _snapshot_devices()
    token = "ya29.gcp_secret_oauth_token_777"
    settings = {
        "connectors": {
            "cloud": {
                "gcp": {
                    "enabled": True,
                    "project_id": "naica-gcp-prod",
                    "token": token,
                }
            }
        }
    }

    assert gcp.is_configured(settings) is True
    assert gcp.test_connection(settings=settings)["ok"] is False

    err = gcp.test_connection(settings=settings, http=_make_gcp_mock(token, fail_status=403))
    assert err["ok"] is False
    assert token not in err["message"]
    assert "[REDACTED]" in err["message"]

    ok = cloud.test_connection("gcp", settings=settings, http=_make_gcp_mock(token))
    assert ok["ok"] is True
    assert ok["project_id"] == "naica-gcp-prod"

    # Sync 1 : 1 vpc, 1 subnet, 1 vpn (NO_INCOMING_PACKETS -> CRITIQUE), 3 fw rules (all -> CRITIQUE, 22 -> CRITIQUE, 3306 -> HAUTE, disabled ignoré), 1 instance (REPAIRING + natIP -> HAUTE)
    r1 = gcp.sync_gcp(settings=settings, actor="secops", http=_make_gcp_mock(token, remediated=False))
    assert r1["ok"] is True
    assert r1["assets"] == 7
    assert r1["findings"] == 5
    assert r1["resolved"] == 0

    # Sync 2 : remédiation -> 5 alertes RESOLVED
    r2 = gcp.sync_gcp(settings=settings, actor="secops", http=_make_gcp_mock(token, remediated=True))
    assert r2["ok"] is True
    assert r2["findings"] == 0
    assert r2["resolved"] == 5

    assert _snapshot_devices() == before_devices


# ---------------------------------------------------------------------------
# 5. Synthèse Multi-Cloud & Corrélation Hybride (`build_hybrid_cloud_summary`)
# ---------------------------------------------------------------------------

def test_hybrid_cloud_summary_multi_provider_and_evidence_based_correlation(isolated_cloud_db):
    aws_cfg = {"connectors": {"cloud_aws": {"access_key_id": "AKIA1", "secret_access_key": "SEC1", "regions": ["eu-west-1"]}}}
    az_cfg = {"connectors": {"cloud_azure": {"subscription_id": "sub-1", "token": "az-tok-12345"}}}
    gcp_cfg = {"connectors": {"cloud_gcp": {"project_id": "naica-gcp-prod", "token": "gcp-tok-12345"}}}

    assert aws.sync_aws(settings=aws_cfg, client=FakeAwsEc2Client(remediated=False))["ok"] is True
    assert azure.sync_azure(settings=az_cfg, http=_make_azure_mock("az-tok-12345", remediated=False))["ok"] is True
    assert gcp.sync_gcp(settings=gcp_cfg, http=_make_gcp_mock("gcp-tok-12345", remediated=False))["ok"] is True

    summary = build_hybrid_cloud_summary()
    assert CLOUD_PROVIDERS == ("aws", "azure", "gcp")
    assert set(summary["totals"]["active_providers"]) == {"aws", "azure", "gcp"}
    assert summary["totals"]["assets_total"] == 6 + 6 + 7
    assert summary["totals"]["open_alerts"] == 4 + 3 + 5
    assert summary["totals"]["alerts_by_severity"]["CRITIQUE"] >= 6
    assert summary["totals"]["alerts_by_severity"]["HAUTE"] >= 4
    assert summary["totals"]["by_kind"]["vpc"] == 3
    assert summary["totals"]["by_kind"]["vpn_gateway"] == 3

    # Vérifier la corrélation hybride prouvée :
    links = summary["hybrid_links"]
    ev_types = {(lk["provider"], lk["evidence_type"], lk["onprem_name"]) for lk in links}

    # 1) AWS VPN peer_ip=203.0.113.10 == wan_links.source_ip (Douala-HQ — Orange-Fibre)
    assert ("aws", "vpn_peer_wan_match", "Douala-HQ — Orange-Fibre") in ev_types
    # 2) AWS VPC CIDR 10.50.0.0/16 contient SW-DC-CORE-01 (10.50.1.10)
    assert ("aws", "cidr_overlap", "SW-DC-CORE-01") in ev_types
    # 3) Azure VPN peer_ip=198.51.100.10 == FW-HQ-EDGE-01 (devices.ip)
    assert ("azure", "vpn_peer_device_match", "FW-HQ-EDGE-01") in ev_types
    # 4) GCP VPN remote_cidrs=['10.60.2.0/24'] contient RTR-BRANCH-01 (10.60.2.1)
    assert ("gcp", "vpn_route_cidr_match", "RTR-BRANCH-01") in ev_types

    # Chaque lien porte une preuve explicite non vide
    for lk in links:
        assert lk["evidence"]


def test_hybrid_cloud_correlation_never_invents_unproved_links(isolated_cloud_db):
    """Même si le nom d'une ressource cloud ressemble à un site/équipement on-prem,
    aucun lien hybride ne doit être créé sans correspondance IP ou CIDR prouvée."""
    isolated_assets = [
        CloudAsset(
            provider="aws",
            account_id="999",
            region="eu-west-1",
            kind="vpc",
            external_id="vpc-isolated",
            name="Douala-HQ",  # Même nom que le site on-prem, mais CIDR disjoint
            cidr="172.31.0.0/16",
            status="available",
        ),
        CloudAsset(
            provider="aws",
            account_id="999",
            region="eu-west-1",
            kind="vpn_gateway",
            external_id="vpn-isolated",
            name="FW-HQ-EDGE-01-vpn",  # Nom similaire, mais peer_ip totalement différent
            ip="192.0.2.99",
            status="UP",
            raw={"peer_ip": "192.0.2.99", "static_routes": ["172.30.0.0/16"]},
        ),
    ]
    persist_cloud_sync("aws", isolated_assets, [])

    summary = build_hybrid_cloud_summary()
    assert summary["totals"]["assets_total"] == 2
    assert summary["totals"]["hybrid_links_count"] == 0
    assert summary["hybrid_links"] == []


def test_env_config_and_unified_dispatcher(isolated_cloud_db, monkeypatch):
    monkeypatch.setenv("NAICA_AWS_ACCESS_KEY_ID", "AKIA_ENV_001")
    monkeypatch.setenv("NAICA_AWS_SECRET_ACCESS_KEY", "SECRET_ENV_001")
    monkeypatch.setenv("NAICA_AWS_REGIONS", "eu-west-1,eu-west-3")
    monkeypatch.setenv("NAICA_AZURE_SUBSCRIPTION_ID", "sub-env-1")
    monkeypatch.setenv("NAICA_AZURE_TOKEN", "az-env-tok")
    monkeypatch.setenv("NAICA_GCP_PROJECT_ID", "gcp-env-proj")
    monkeypatch.setenv("NAICA_GCP_TOKEN", "gcp-env-tok")

    aws_cfg = aws.load_aws_config({})
    assert aws_cfg["access_key_id"] == "AKIA_ENV_001"
    assert aws_cfg["regions"] == ["eu-west-1", "eu-west-3"]
    assert cloud.is_provider_configured("aws", {}) is True
    assert cloud.is_provider_configured("azure", {}) is True
    assert cloud.is_provider_configured("gcp", {}) is True

    # Dispatch sync_provider sur AWS avec mock multi-région
    res = cloud.sync_provider("aws", settings={}, actor="dispatcher", client=FakeAwsEc2Client(remediated=True))
    assert res["ok"] is True
    assert res["regions"] == ["eu-west-1", "eu-west-3"]

    with pytest.raises(ValueError):
        cloud.test_connection("oracle")

