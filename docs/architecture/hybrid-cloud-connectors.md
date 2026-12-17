# NAICA — Socle Connecteurs Cloud & Hybride (AWS, Azure, GCP)

Code : `backend/naica/connectors/cloud/{__init__,base,aws,azure,gcp}.py`  
Tests : `backend/tests/test_cloud_connectors.py`

## 1. Principes d'architecture et périmètre lecture seule

Le socle Cloud & Hybride étend l'observabilité réseau NAICA aux infrastructures **AWS**, **Microsoft Azure** et **Google Cloud Platform (GCP)** tout en respectant strictement les invariants du socle connecteurs NAICA (`backend/naica/connectors/base.py`) :

1. **Lecture seule absolue côté Cloud** : seules des requêtes `Describe*` (AWS) et `GET` (Azure ARM, GCP Compute) sont effectuées (plus l'échange OAuth2 `POST /oauth2/v2.0/token` pour Azure Client Credentials). Aucune ressource cloud n'est créée, modifiée ou supprimée.
2. **Zéro écrasement de la vérité mesurée NAICA** : la table `devices` et les liens `wan_links` ne sont jamais modifiés par une synchronisation cloud. Les ressources et constats vivent exclusivement dans :
   - `external_inventory_items` (`source = 'cloud_aws' | 'cloud_azure' | 'cloud_gcp'`)
   - `external_alerts` (`source = 'cloud_aws' | 'cloud_azure' | 'cloud_gcp'`)
   - `connector_sync_runs` (`connector = 'cloud_aws' | 'cloud_azure' | 'cloud_gcp'`)
3. **Protection des secrets & garde-fou réseau** :
   - Tous les secrets sont résolus en lecture seule via `Vault(read_only=True)` (`resolve_secret(...)`) et masqués dans chaque message d'erreur (`sanitize_text(...)`).
   - Sous `pytest` (`PYTEST_CURRENT_TEST`), tout appel réseau réel est bloqué par `check_test_network_guard(...)` sauf injection d'un client/HTTP mock ou `NAICA_ALLOW_TEST_NETWORK=1`.
4. **Dépendance `boto3` optionnelle** : `cloud/aws.py` utilise un import paresseux de `boto3`. L'absence de `boto3` ne casse jamais le démarrage de NAICA ni les autres connecteurs et retourne un diagnostic explicite (`"boto3 requis"`).

---

## 2. Modèle canonique (`cloud/base.py`)

### 2.1 `CloudAsset`
Représentation normalisée d'une ressource réseau/compute multi-cloud :

| Champ | Type | Description |
|---|---|---|
| `provider` | `"aws" \| "azure" \| "gcp"` | Fournisseur cloud |
| `account_id` | `str` | Compte AWS, `subscription_id` Azure ou `project_id` GCP |
| `region` | `str` | Région cloud (ou `"global"` pour les objets globaux) |
| `kind` | `str` | `vpc`, `subnet`, `vpn_gateway`, `firewall_rule`, `compute_instance`, `load_balancer` |
| `external_id` | `str` | Identifiant stable côté fournisseur |
| `name` | `str` | Nom lisible (tag `Name` AWS ou nom ARM/GCP) |
| `ip` | `str \| None` | IP primaire (publique, privée ou IP pair VPN) |
| `cidr` | `str \| None` | Préfixe CIDR (VPC, sous-réseau, route VPN ou sources pare-feu) |
| `status` | `str \| None` | État opérationnel remonté par le fournisseur |
| `tags` | `dict[str, str]` | Étiquettes / labels normalisés |
| `raw` | `dict[str, Any]` | Métadonnées normalisées (règles pare-feu, tunnels VPN, IPs, routes) |

En base (`external_inventory_items`), chaque actif est stocké avec `source = f"cloud_{provider}"` et `site = f"{PROVIDER}:{region}"`.

### 2.2 `CloudFinding`
Constat déterministe issu de `evaluate_cloud_posture(assets)` :

- `provider`, `external_id`, `severity` (`CRITIQUE` | `HAUTE` | `MOYENNE` | `INFO`), `title`, `resource_id`, `resource_name`, `region`, `ip`, `detail`.
- Lors de `persist_cloud_sync(...)`, les constats actifs sont upsertés en statut `OPEN` dans `external_alerts`, et toute alerte précédemment `OPEN` qui n'est plus détectée passe automatiquement en `RESOLVED`.

---

## 3. Matrice des connecteurs AWS / Azure / GCP

| Dimension | AWS (`cloud/aws.py`) | Azure (`cloud/azure.py`) | GCP (`cloud/gcp.py`) |
|---|---|---|---|
| **API / Transport** | `boto3` EC2/STS (import paresseux) ou client injecté | Azure Resource Manager REST (`management.azure.com`) | Compute Engine REST (`compute.googleapis.com/compute/v1`) |
| **Authentification** | `access_key_id` + `secret_access_key` (+ `session_token`) ou `role_arn` (STS AssumeRole) | Bearer token ou OAuth2 Client Credentials (`tenant_id`, `client_id`, `client_secret`) | OAuth2 / Bearer token |
| **VPC / Réseaux** | `describe_vpcs` | `Microsoft.Network/virtualNetworks` | `global/networks` |
| **Sous-réseaux** | `describe_subnets` | `virtualNetworks[].properties.subnets` | `aggregated/subnetworks` |
| **VPN Hybride** | `describe_vpn_connections` (+ `describe_customer_gateways` pour `peer_ip`) | `Microsoft.Network/connections` (+ `virtualNetworkGateways` optionnel) | `aggregated/vpnTunnels` (`peerIp`, `remoteTrafficSelector`) |
| **Pare-feu** | `describe_security_groups` (`IpPermissions`) | `Microsoft.Network/networkSecurityGroups` (`securityRules`) | `global/firewalls` (`allowed` / `denied`) |
| **Compute** | `describe_instances` | `Microsoft.Compute/virtualMachines` | `aggregated/instances` |
| **Pagination** | Régions multiples configurables | Suivi `nextLink` (plafonné) | Suivi `nextPageToken` (plafonné) |

---

## 4. Règles déterministes de posture (`evaluate_cloud_posture`)

L'évaluation est 100 % déterministe, reproductible et sans appel IA :

| Catégorie | Condition détectée | Sévérité | ID constat |
|---|---|---|---|
| **Pare-feu (tout trafic)** | Règle entrante (`ingress`/`inbound`), active, `allow`, source dans `{0.0.0.0/0, ::/0, *, Internet, Any}` sur tous les ports (`-1`, `all`, `*`, `0-65535`) | `CRITIQUE` | `<external_id>:open_all` |
| **Pare-feu (admin)** | Même exposition Internet couvrant **SSH (22)** ou **RDP (3389)** (port unitaire ou plage incluant le port) | `CRITIQUE` | `<external_id>:open_port_<port>` |
| **Pare-feu (bases de données)** | Même exposition Internet couvrant **MySQL (3306)**, **PostgreSQL (5432)**, **MSSQL (1433)**, **Redis (6379)** ou **MongoDB (27017)** | `HAUTE` | `<external_id>:open_port_<port>` |
| **VPN hybride** | `vpn_gateway` dont l'état global ou au moins un tunnel est `DOWN`, `DEGRADED`, `FAILED`, `NOTCONNECTED`, `NO_INCOMING_PACKETS`, `NETWORK_ERROR`, etc. | `CRITIQUE` | `<external_id>:vpn_unhealthy` |
| **Compute exposé dégradé** | `compute_instance` dotée d'une **IP publique routable** (vérifiée via `ipaddress`) et d'un état ou santé dégradé (`DEGRADED`, `FAILED`, `ERROR`, `REPAIRING`, `IMPAIRED`) | `HAUTE` | `<external_id>:public_degraded` |

Les règles `deny`, sortantes (`egress`/`outbound`), désactivées (`disabled=True`), ou restreintes à des CIDR privés (RFC 1918) ne génèrent jamais d'alerte.

---

## 5. Synthèse multi-cloud & corrélation hybride (`build_hybrid_cloud_summary`)

`build_hybrid_cloud_summary()` agrège les tables `external_inventory_items`, `external_alerts` et `connector_sync_runs` pour `cloud_aws`, `cloud_azure` et `cloud_gcp` (compteurs par fournisseur, par `kind`, alertes ouvertes triées par sévérité, dernier run) et établit les liens hybrides on-prem ↔ cloud **uniquement sur preuve réseau explicite** :

| `evidence_type` | Preuve exigée |
|---|---|
| `vpn_peer_wan_match` | L'IP pair ou passerelle d'un `vpn_gateway` cloud est **strictement égale** à `wan_links.source_ip` ou `wan_links.target` |
| `vpn_peer_device_match` | L'IP pair ou passerelle d'un `vpn_gateway` cloud est **strictement égale** à `devices.ip` |
| `vpn_route_cidr_match` | Une route statique / `remote_cidrs` (hors `/0`) d'un `vpn_gateway` cloud contient l'adresse `devices.ip` |
| `device_ip_match` | Une IP de `compute_instance` ou `load_balancer` cloud est **strictement égale** à `devices.ip` |
| `cidr_overlap` | Un CIDR de `vpc` ou `subnet` cloud (hors `/0`) contient une adresse `devices.ip` on-prem |

**Garantie anti-hallucination** : aucune corrélation n'est jamais déduite d'un nom de site, d'un tag ou d'un hostname similaire sans preuve IP ou CIDR. En l'absence de preuve, `hybrid_links` est vide (`[]`).

---

## 6. Guide de configuration (`settings.yaml`, Vault & variables d'environnement)

### 6.1 Clés Vault recommandées (`VAULT:...`)
Les secrets doivent être stockés dans le coffre NAICA et référencés par `VAULT:<clé>` (ou résolus automatiquement via leurs clés de repli) :

- AWS : `VAULT:aws_access_key_id`, `VAULT:aws_secret_access_key`, `VAULT:aws_session_token`
- Azure : `VAULT:azure_client_secret`, `VAULT:azure_token`
- GCP : `VAULT:gcp_token`

### 6.2 Exemple `settings.yaml`

```yaml
connectors:
  cloud_aws:
    enabled: true
    regions: ["eu-west-1", "eu-west-3"]
    access_key_id: "VAULT:aws_access_key_id"
    secret_access_key: "VAULT:aws_secret_access_key"
    role_arn: "" # optionnel : rôle IAM lecture seule (ReadOnlyAccess / EC2ReadOnly)
    timeout_seconds: 15

  cloud_azure:
    enabled: true
    subscription_id: "00000000-0000-0000-0000-000000000000"
    tenant_id: "11111111-1111-1111-1111-111111111111"
    client_id: "22222222-2222-2222-2222-222222222222"
    client_secret: "VAULT:azure_client_secret"
    # ou token: "VAULT:azure_token"
    timeout_seconds: 15

  cloud_gcp:
    enabled: true
    project_id: "mon-projet-gcp-prod"
    token: "VAULT:gcp_token"
    timeout_seconds: 15
```

### 6.3 Variables d'environnement (prioritaires sur `settings.yaml`)

- **AWS** : `NAICA_AWS_ACCESS_KEY_ID`, `NAICA_AWS_SECRET_ACCESS_KEY`, `NAICA_AWS_SESSION_TOKEN`, `NAICA_AWS_ROLE_ARN`, `NAICA_AWS_ACCOUNT_ID`, `NAICA_AWS_REGION`, `NAICA_AWS_REGIONS` (liste séparée par des virgules).
- **Azure** : `NAICA_AZURE_SUBSCRIPTION_ID`, `NAICA_AZURE_TENANT_ID`, `NAICA_AZURE_CLIENT_ID`, `NAICA_AZURE_CLIENT_SECRET`, `NAICA_AZURE_TOKEN`, `NAICA_AZURE_RESOURCE_GROUP`.
- **GCP** : `NAICA_GCP_PROJECT_ID`, `NAICA_GCP_TOKEN`, `NAICA_GCP_REGION`, `NAICA_GCP_API_URL`.
