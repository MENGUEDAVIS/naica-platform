"""Socle canonique des connecteurs Cloud & Hybride NAICA (AWS, Azure, GCP).

Principes structurants :
  - Lecture seule stricte sur les API cloud (aucune mutation côté AWS/Azure/GCP).
  - Zéro écrasement des faits mesurés NAICA (`devices`, `wan_links`, `configs`, `alerts`).
  - Persistance isolée dans `external_inventory_items` (`source='cloud_<provider>'`),
    `external_alerts` (`source='cloud_<provider>'`) et `connector_sync_runs`.
  - Évaluation déterministe de la posture réseau/cloud (pare-feu exposés, tunnels VPN
    hybrides en panne, instances publiques dégradées).
  - Corrélation hybride on-prem ↔ cloud exclusivement fondée sur des preuves IP / CIDR
    (jamais de lien inventé par similarité de nom ou de rôle).
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from naica.connectors.base import (
    ensure_connector_tables,
    get_connector_config,
    is_network_blocked,
    list_naica_devices,
    match_device_id,
    now_ts,
    record_sync_run,
    strip_cidr,
)
from naica.database import db

CLOUD_PROVIDERS: Tuple[str, ...] = ("aws", "azure", "gcp")

CLOUD_ASSET_KINDS: Tuple[str, ...] = (
    "vpc",
    "subnet",
    "vpn_gateway",
    "firewall_rule",
    "compute_instance",
    "load_balancer",
)

CLOUD_SEVERITIES: Tuple[str, ...] = ("CRITIQUE", "HAUTE", "MOYENNE", "INFO")

_SEVERITY_RANK: Dict[str, int] = {
    "CRITIQUE": 4,
    "HAUTE": 3,
    "MOYENNE": 2,
    "INFO": 1,
}

_ANY_INTERNET_SOURCES: Set[str] = {
    "0.0.0.0/0",
    "::/0",
    "*",
    "any",
    "internet",
}

_ADMIN_PORTS: Dict[int, str] = {
    22: "SSH",
    3389: "RDP",
}

_DB_PORTS: Dict[int, str] = {
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    6379: "Redis",
    27017: "MongoDB",
}

_VPN_BAD_STATUSES: Set[str] = {
    "DOWN",
    "DEGRADED",
    "FAILED",
    "ERROR",
    "DISCONNECTED",
    "NOTCONNECTED",
    "NOT_CONNECTED",
    "REJECTED",
    "DELETED",
    "DELETING",
    "PARTIAL",
    "NO_INCOMING_PACKETS",
    "NETWORK_ERROR",
    "PROVISIONING_FAILED",
    "UNHEALTHY",
    "IMPAIRED",
}

_COMPUTE_DEGRADED_STATUSES: Set[str] = {
    "DEGRADED",
    "ERROR",
    "FAILED",
    "IMPAIRED",
    "UNHEALTHY",
    "REPAIRING",
    "WARNING",
    "PROVISIONING_FAILED",
    "CRASHED",
    "STOPPING_ERROR",
}


@dataclass
class CloudAsset:
    """Actif cloud normalisé issu d'AWS, Azure ou GCP."""

    provider: str  # "aws" | "azure" | "gcp"
    account_id: str
    region: str
    kind: str  # "vpc" | "subnet" | "vpn_gateway" | "firewall_rule" | "compute_instance" | "load_balancer"
    external_id: str
    name: str
    ip: Optional[str] = None
    cidr: Optional[str] = None
    status: Optional[str] = None
    tags: Dict[str, str] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CloudFinding:
    """Constat de posture réseau/cloud produit de manière déterministe."""

    provider: str
    external_id: str
    severity: str  # "CRITIQUE" | "HAUTE" | "MOYENNE" | "INFO"
    title: str
    resource_id: str
    resource_name: str
    region: str
    ip: Optional[str] = None
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def cloud_source_name(provider: str) -> str:
    """Nom canonique de source SQLite pour un fournisseur cloud (`cloud_aws`, ...)."""
    return f"cloud_{provider.strip().lower()}"


def check_test_network_guard(
    *,
    client: Any = None,
    http: Any = None,
    session: Any = None,
) -> bool:
    """Retourne True si l'environnement pytest bloque tout appel réseau réel non mocké."""
    return is_network_blocked(http=http if http is not None else client, session=session)


def get_cloud_connector_config(
    provider: str,
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Charge la configuration d'un fournisseur cloud depuis `settings`.

    Supporte les emplacements suivants (du plus spécifique au plus générique) :
      - `connectors.cloud_<provider>`
      - `connectors.cloud.<provider>`
      - `connectors.<provider>`
    """
    prov = provider.strip().lower()
    merged: Dict[str, Any] = {}

    direct = get_connector_config(prov, settings)
    if isinstance(direct, dict):
        merged.update(direct)

    cloud_block = get_connector_config("cloud", settings)
    if isinstance(cloud_block, dict):
        nested = cloud_block.get(prov)
        if isinstance(nested, dict):
            merged.update(nested)

    prefixed = get_connector_config(f"cloud_{prov}", settings)
    if isinstance(prefixed, dict):
        merged.update(prefixed)

    return merged


def is_public_ip(ip: Optional[str]) -> bool:
    """Vrai si `ip` est une adresse IP routable publique (ni RFC1918, ni loopback, ni link-local)."""
    clean = strip_cidr(ip)
    if not clean:
        return False
    try:
        addr = ipaddress.ip_address(clean)
        return bool(
            addr.is_global
            and not addr.is_private
            and not addr.is_loopback
            and not addr.is_link_local
            and not addr.is_multicast
            and not addr.is_reserved
            and not addr.is_unspecified
        )
    except ValueError:
        return False


def _parse_port_ranges(raw: Dict[str, Any]) -> Tuple[bool, List[Tuple[int, int]]]:
    """Extrait `(all_ports, [(start, end), ...])` depuis les métadonnées normalisées d'une règle pare-feu."""
    protocol = str(raw.get("protocol") or raw.get("ip_protocol") or "").strip().lower()
    if protocol in ("-1", "all", "*"):
        return True, [(0, 65535)]

    # Ports explicitement déclarés comme all / *
    port_tokens: List[Any] = []
    for key in ("ports", "port_ranges", "destination_port_ranges"):
        val = raw.get(key)
        if isinstance(val, list):
            port_tokens.extend(val)
        elif isinstance(val, (str, int)):
            port_tokens.append(val)

    for key in ("port_range", "destination_port_range"):
        val = raw.get(key)
        if val is not None and val != "":
            port_tokens.append(val)

    from_port = raw.get("from_port")
    to_port = raw.get("to_port")
    if from_port is not None or to_port is not None:
        try:
            fp = int(from_port) if from_port is not None else 0
            tp = int(to_port) if to_port is not None else 65535
            if fp <= 0 and tp >= 65535:
                return True, [(0, 65535)]
            if fp == -1 or tp == -1:
                return True, [(0, 65535)]
            port_tokens.append(f"{min(fp, tp)}-{max(fp, tp)}")
        except (TypeError, ValueError):
            pass

    if not port_tokens:
        # Sur GCP, une règle allowed `{"IPProtocol": "tcp"}` sans `ports` autorise tous les ports TCP.
        if protocol in ("tcp", "udp"):
            return True, [(0, 65535)]
        return False, []

    ranges: List[Tuple[int, int]] = []
    for tok in port_tokens:
        s = str(tok).strip().lower()
        if not s:
            continue
        if s in ("*", "all", "any", "0-65535", "1-65535"):
            return True, [(0, 65535)]
        if "-" in s:
            parts = s.split("-", 1)
            try:
                lo, hi = int(parts[0].strip()), int(parts[1].strip())
                if lo <= 1 and hi >= 65535:
                    return True, [(0, 65535)]
                ranges.append((min(lo, hi), max(lo, hi)))
            except ValueError:
                continue
        else:
            try:
                p = int(s)
                ranges.append((p, p))
            except ValueError:
                continue

    return False, ranges


def _extract_firewall_sources(asset: CloudAsset) -> List[str]:
    """Collecte toutes les sources réseau (CIDR / préfixes) d'une règle pare-feu."""
    raw = asset.raw if isinstance(asset.raw, dict) else {}
    sources: List[str] = []
    for key in ("sources", "source_cidrs", "source_ranges", "sourceRanges", "source_address_prefixes"):
        val = raw.get(key)
        if isinstance(val, list):
            for item in val:
                if item:
                    sources.append(str(item).strip())
        elif isinstance(val, str) and val.strip():
            sources.extend(s.strip() for s in val.split(",") if s.strip())

    for key in ("source", "source_address_prefix", "cidr"):
        val = raw.get(key)
        if isinstance(val, str) and val.strip():
            sources.extend(s.strip() for s in val.split(",") if s.strip())

    if asset.cidr:
        sources.extend(s.strip() for s in str(asset.cidr).split(",") if s.strip())

    # Déduplication préservant l'ordre
    seen: Set[str] = set()
    out: List[str] = []
    for s in sources:
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _port_in_ranges(port: int, ranges: Sequence[Tuple[int, int]]) -> bool:
    return any(lo <= port <= hi for lo, hi in ranges)


def evaluate_cloud_posture(assets: Sequence[CloudAsset]) -> List[CloudFinding]:
    """Évalue de manière déterministe les risques critiques multi-cloud sur une liste de `CloudAsset`.

    Règles vérifiées :
      1. Règle pare-feu / SG / NSG / GCP Firewall entrante (`allow`, active) exposant `0.0.0.0/0`
         ou `::/0` (ou `*`/`Internet`) sur tous les ports -> `CRITIQUE`.
      2. Même exposition Internet sur SSH (22) ou RDP (3389) -> `CRITIQUE`.
      3. Même exposition Internet sur bases de données (3306, 5432, 1433, 6379, 27017) -> `HAUTE`.
      4. Passerelle / tunnel VPN hybride (`vpn_gateway`) dans un état `DOWN` / `DEGRADED` / `FAILED`
         (ou au moins un tunnel en panne) -> `CRITIQUE`.
      5. Instance compute (`compute_instance`) disposant d'une IP publique ET dans un état dégradé
         ou en erreur -> `HAUTE`.
    """
    findings: List[CloudFinding] = []
    seen_ids: Set[Tuple[str, str]] = set()

    def _add(finding: CloudFinding) -> None:
        key = (finding.provider, finding.external_id)
        if key not in seen_ids:
            seen_ids.add(key)
            findings.append(finding)

    for asset in assets:
        prov = asset.provider.strip().lower()
        prov_label = prov.upper()
        raw = asset.raw if isinstance(asset.raw, dict) else {}

        if asset.kind == "firewall_rule":
            if raw.get("disabled") is True:
                continue
            status_up = (asset.status or "").strip().upper()
            if status_up in ("DISABLED", "INACTIVE"):
                continue

            direction = str(raw.get("direction") or "ingress").strip().lower()
            if direction not in ("ingress", "inbound", "in"):
                continue

            action = str(raw.get("action") or raw.get("access") or "allow").strip().lower()
            if action not in ("allow", "permit", "accept"):
                continue

            sources = _extract_firewall_sources(asset)
            internet_sources = [s for s in sources if s.lower() in _ANY_INTERNET_SOURCES]
            if not internet_sources:
                continue
            src_label = ", ".join(internet_sources)

            all_ports, port_ranges = _parse_port_ranges(raw)
            if all_ports:
                _add(
                    CloudFinding(
                        provider=prov,
                        external_id=f"{asset.external_id}:open_all",
                        severity="CRITIQUE",
                        title=f"[{prov_label}] Pare-feu ouvert sur tous les ports ({src_label}) : {asset.name}",
                        resource_id=asset.external_id,
                        resource_name=asset.name,
                        region=asset.region,
                        ip=asset.ip,
                        detail=(
                            f"La règle entrante '{asset.name}' ({asset.external_id}) autorise "
                            f"tout trafic depuis {src_label} (protocole={raw.get('protocol', 'all')})."
                        ),
                    )
                )
                continue

            for port, svc in _ADMIN_PORTS.items():
                if _port_in_ranges(port, port_ranges):
                    _add(
                        CloudFinding(
                            provider=prov,
                            external_id=f"{asset.external_id}:open_port_{port}",
                            severity="CRITIQUE",
                            title=f"[{prov_label}] Administration {svc} ({port}) exposée sur Internet ({src_label}) : {asset.name}",
                            resource_id=asset.external_id,
                            resource_name=asset.name,
                            region=asset.region,
                            ip=asset.ip,
                            detail=(
                                f"La règle entrante '{asset.name}' ({asset.external_id}) expose "
                                f"le port d'administration {svc}/{port} à {src_label}."
                            ),
                        )
                    )

            for port, svc in _DB_PORTS.items():
                if _port_in_ranges(port, port_ranges):
                    _add(
                        CloudFinding(
                            provider=prov,
                            external_id=f"{asset.external_id}:open_port_{port}",
                            severity="HAUTE",
                            title=f"[{prov_label}] Base de données {svc} ({port}) exposée sur Internet ({src_label}) : {asset.name}",
                            resource_id=asset.external_id,
                            resource_name=asset.name,
                            region=asset.region,
                            ip=asset.ip,
                            detail=(
                                f"La règle entrante '{asset.name}' ({asset.external_id}) expose "
                                f"le service {svc}/{port} à {src_label}."
                            ),
                        )
                    )

        elif asset.kind == "vpn_gateway":
            status_norm = (asset.status or "").strip().upper()
            bad_tunnels: List[str] = []
            for t in raw.get("tunnels") or []:
                if isinstance(t, dict):
                    t_status = str(t.get("status") or "").strip().upper()
                    if t_status in _VPN_BAD_STATUSES:
                        t_ip = t.get("outside_ip") or t.get("ip") or "tunnel"
                        bad_tunnels.append(f"{t_ip}={t_status}")

            if status_norm in _VPN_BAD_STATUSES or bad_tunnels:
                eff_status = status_norm or "DEGRADED"
                tunnel_info = f" (tunnels : {', '.join(bad_tunnels)})" if bad_tunnels else ""
                _add(
                    CloudFinding(
                        provider=prov,
                        external_id=f"{asset.external_id}:vpn_unhealthy",
                        severity="CRITIQUE",
                        title=f"[{prov_label}] Tunnel VPN hybride {eff_status} : {asset.name}",
                        resource_id=asset.external_id,
                        resource_name=asset.name,
                        region=asset.region,
                        ip=asset.ip or raw.get("peer_ip"),
                        detail=(
                            f"La passerelle/tunnel VPN '{asset.name}' ({asset.external_id}) "
                            f"en région {asset.region} est en état {eff_status}{tunnel_info}."
                        ),
                    )
                )

        elif asset.kind == "compute_instance":
            public_ip = raw.get("public_ip")
            if not public_ip and is_public_ip(asset.ip):
                public_ip = strip_cidr(asset.ip)
            elif public_ip and not is_public_ip(public_ip):
                public_ip = None

            status_norm = (asset.status or "").strip().upper()
            health_norm = str(raw.get("health") or "").strip().upper()
            degraded = status_norm in _COMPUTE_DEGRADED_STATUSES or health_norm in _COMPUTE_DEGRADED_STATUSES
            if public_ip and degraded:
                eff_state = status_norm if status_norm in _COMPUTE_DEGRADED_STATUSES else health_norm
                _add(
                    CloudFinding(
                        provider=prov,
                        external_id=f"{asset.external_id}:public_degraded",
                        severity="HAUTE",
                        title=f"[{prov_label}] Instance publique en état dégradé ({eff_state}) : {asset.name}",
                        resource_id=asset.external_id,
                        resource_name=asset.name,
                        region=asset.region,
                        ip=public_ip,
                        detail=(
                            f"L'instance compute '{asset.name}' ({asset.external_id}) dispose "
                            f"d'une IP publique ({public_ip}) et remonte un état {eff_state}."
                        ),
                    )
                )

    return findings


def _asset_candidate_ips(asset: CloudAsset) -> List[str]:
    ips: List[str] = []
    raw = asset.raw if isinstance(asset.raw, dict) else {}
    for candidate in (
        asset.ip,
        raw.get("peer_ip"),
        raw.get("customer_gateway_ip"),
        raw.get("private_ip"),
        raw.get("public_ip"),
    ):
        clean = strip_cidr(str(candidate)) if candidate else None
        if clean and clean not in ips:
            ips.append(clean)
    return ips


def _match_asset_device(conn: sqlite3.Connection, asset: CloudAsset) -> Optional[int]:
    for ip in _asset_candidate_ips(asset):
        dev_id = match_device_id(conn, ip=ip, hostname=None)
        if dev_id is not None:
            return dev_id
    return match_device_id(conn, ip=None, hostname=asset.name)


def persist_cloud_sync(
    provider: str,
    assets: Sequence[CloudAsset],
    findings: Sequence[CloudFinding],
    actor: str = "system",
    *,
    started_at: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Persiste les actifs et constats cloud dans les tables connecteurs sans altérer `devices`.

    - Stocke chaque `CloudAsset` dans `external_inventory_items` (`source=f'cloud_{provider}'`).
    - Stocke chaque `CloudFinding` dans `external_alerts` (`source=f'cloud_{provider}'`).
    - Marque `RESOLVED` les alertes précédemment `OPEN` qui ne sont plus présentes.
    - Enregistre le run dans `connector_sync_runs` (`connector=f'cloud_{provider}'`).
    """
    prov = provider.strip().lower()
    source = cloud_source_name(prov)
    started = started_at or now_ts()
    synced_at = now_ts()

    matched_assets = 0
    matched_findings = 0
    active_finding_ids: List[str] = []
    by_kind: Dict[str, int] = {}

    with db.get_conn() as conn:
        ensure_connector_tables(conn)

        for asset in assets:
            site = f"{prov.upper()}:{asset.region}" if asset.region else prov.upper()
            dev_id = _match_asset_device(conn, asset)
            if dev_id is not None:
                matched_assets += 1
            by_kind[asset.kind] = by_kind.get(asset.kind, 0) + 1

            payload = {
                "provider": prov,
                "account_id": asset.account_id,
                "region": asset.region,
                "cidr": asset.cidr,
                "tags": asset.tags or {},
                "raw": asset.raw or {},
            }
            conn.execute(
                """INSERT INTO external_inventory_items
                   (source, external_id, kind, name, ip, site, role, status, raw_json, matched_device_id, synced_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(source, external_id, kind) DO UPDATE SET
                       name=excluded.name,
                       ip=excluded.ip,
                       site=excluded.site,
                       role=excluded.role,
                       status=excluded.status,
                       raw_json=excluded.raw_json,
                       matched_device_id=excluded.matched_device_id,
                       synced_at=excluded.synced_at""",
                (
                    source,
                    asset.external_id,
                    asset.kind,
                    asset.name,
                    asset.ip or asset.cidr,
                    site,
                    asset.account_id,
                    asset.status,
                    json.dumps(payload, ensure_ascii=False, default=str),
                    dev_id,
                    synced_at,
                ),
            )

        for finding in findings:
            active_finding_ids.append(finding.external_id)
            site = f"{prov.upper()}:{finding.region}" if finding.region else prov.upper()
            dev_id = match_device_id(conn, ip=finding.ip, hostname=finding.resource_name)
            if dev_id is not None:
                matched_findings += 1

            finding_raw = {
                "provider": prov,
                "resource_id": finding.resource_id,
                "resource_name": finding.resource_name,
                "region": finding.region,
                "detail": finding.detail,
            }
            conn.execute(
                """INSERT INTO external_alerts
                   (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
                   ON CONFLICT(source, external_id) DO UPDATE SET
                       severity=excluded.severity,
                       title=excluded.title,
                       host=COALESCE(excluded.host, external_alerts.host),
                       ip=COALESCE(excluded.ip, external_alerts.ip),
                       site=COALESCE(excluded.site, external_alerts.site),
                       status='OPEN',
                       matched_device_id=excluded.matched_device_id,
                       last_seen=excluded.last_seen,
                       raw_json=excluded.raw_json""",
                (
                    source,
                    finding.external_id,
                    finding.severity,
                    finding.title[:500],
                    finding.resource_name,
                    finding.ip,
                    site,
                    dev_id,
                    synced_at,
                    synced_at,
                    json.dumps(finding_raw, ensure_ascii=False, default=str),
                ),
            )

        if active_finding_ids:
            placeholders = ",".join("?" for _ in active_finding_ids)
            cur = conn.execute(
                f"""UPDATE external_alerts
                    SET status = 'RESOLVED', last_seen = ?
                    WHERE source = ? AND status = 'OPEN' AND external_id NOT IN ({placeholders})""",
                [synced_at, source, *active_finding_ids],
            )
            resolved_count = cur.rowcount
        else:
            cur = conn.execute(
                """UPDATE external_alerts
                   SET status = 'RESOLVED', last_seen = ?
                   WHERE source = ? AND status = 'OPEN'""",
                (synced_at, source),
            )
            resolved_count = cur.rowcount

        conn.commit()

        run_details = {
            "provider": prov,
            "by_kind": by_kind,
            "findings_open": len(active_finding_ids),
            "findings_resolved": resolved_count,
            "matched_assets": matched_assets,
            "matched_findings": matched_findings,
        }
        if details:
            run_details.update(details)

        run_id = record_sync_run(
            conn,
            source,
            "sync",
            "OK",
            started_at=started,
            finished_at=synced_at,
            items_fetched=len(assets),
            items_matched=matched_assets,
            details=run_details,
            actor=actor,
        )

    return {
        "run_id": run_id,
        "synced_at": synced_at,
        "assets_saved": len(assets),
        "by_kind": by_kind,
        "findings_open": len(active_finding_ids),
        "findings_resolved": resolved_count,
        "matched": matched_assets,
    }


def _list_wan_links(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    try:
        cur = conn.execute(
            "SELECT id, site, operator, target, source_ip, enabled FROM wan_links ORDER BY site, operator"
        )
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]
    except sqlite3.OperationalError:
        return []


def _parse_network(cidr: Optional[str]) -> Optional[ipaddress._BaseNetwork]:
    if not cidr or not isinstance(cidr, str):
        return None
    s = cidr.strip()
    if "/" not in s:
        return None
    try:
        net = ipaddress.ip_network(s, strict=False)
        # Exclut les préfixes globaux 0.0.0.0/0 ou ::/0 qui ne prouvent aucun lien réseau spécifique
        if net.prefixlen == 0:
            return None
        return net
    except ValueError:
        return None


def _parse_ip(ip: Optional[str]) -> Optional[ipaddress._BaseAddress]:
    clean = strip_cidr(ip)
    if not clean:
        return None
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        return None


def _extract_item_network_clues(item: Dict[str, Any]) -> Tuple[List[str], List[str], List[str]]:
    """Extrait `(peer_ips, resource_ips, cidrs)` vérifiables depuis une ligne `external_inventory_items`."""
    raw_wrapper: Dict[str, Any] = {}
    if item.get("raw_json"):
        try:
            parsed = json.loads(item["raw_json"])
            if isinstance(parsed, dict):
                raw_wrapper = parsed
        except Exception:
            raw_wrapper = {}

    raw = raw_wrapper.get("raw") if isinstance(raw_wrapper.get("raw"), dict) else {}

    peer_ips: List[str] = []
    for key in ("peer_ip", "customer_gateway_ip", "remote_peer_ip", "local_network_gateway_ip"):
        val = raw.get(key)
        clean = strip_cidr(str(val)) if val else None
        if clean and _parse_ip(clean) and clean not in peer_ips:
            peer_ips.append(clean)

    resource_ips: List[str] = []
    for val in (item.get("ip"), raw.get("public_ip"), raw.get("private_ip")):
        clean = strip_cidr(str(val)) if val else None
        if clean and _parse_ip(clean) and clean not in resource_ips:
            resource_ips.append(clean)
    for t in raw.get("tunnels") or []:
        if isinstance(t, dict):
            t_ip = strip_cidr(str(t.get("outside_ip") or t.get("ip") or ""))
            if t_ip and _parse_ip(t_ip) and t_ip not in resource_ips:
                resource_ips.append(t_ip)

    cidrs: List[str] = []
    for val in (raw_wrapper.get("cidr"), item.get("ip")):
        if isinstance(val, str) and "/" in val and _parse_network(val) and val not in cidrs:
            cidrs.append(val.strip())
    for key in ("remote_cidrs", "static_routes", "address_prefixes", "remote_traffic_selector"):
        vals = raw.get(key)
        if isinstance(vals, list):
            for c in vals:
                if isinstance(c, str) and _parse_network(c) and c.strip() not in cidrs:
                    cidrs.append(c.strip())

    return peer_ips, resource_ips, cidrs


def build_hybrid_cloud_summary() -> Dict[str, Any]:
    """Agrège l'inventaire multi-cloud, les alertes ouvertes et la corrélation hybride on-prem ↔ cloud.

    Garantie de vérité : aucun lien hybride n'est créé sans correspondance IP exacte ou appartenance
    à un CIDR explicitement déclaré entre un actif cloud et `devices` / `wan_links`.
    """
    sources = [cloud_source_name(p) for p in CLOUD_PROVIDERS]
    placeholders = ",".join("?" for _ in sources)

    with db.get_conn() as conn:
        ensure_connector_tables(conn)

        cur = conn.execute(
            f"""SELECT source, external_id, kind, name, ip, site, role, status, raw_json, matched_device_id, synced_at
                FROM external_inventory_items
                WHERE source IN ({placeholders})
                ORDER BY source, kind, name""",
            sources,
        )
        inv_cols = [c[0] for c in cur.description]
        inventory_rows = [dict(zip(inv_cols, r)) for r in cur.fetchall()]

        cur = conn.execute(
            f"""SELECT source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json
                FROM external_alerts
                WHERE source IN ({placeholders}) AND status = 'OPEN'
                ORDER BY last_seen DESC""",
            sources,
        )
        alert_cols = [c[0] for c in cur.description]
        open_alerts = [dict(zip(alert_cols, r)) for r in cur.fetchall()]

        cur = conn.execute(
            f"""SELECT r.connector, r.status, r.started_at, r.finished_at, r.items_fetched, r.items_matched, r.error
                FROM connector_sync_runs r
                INNER JOIN (
                    SELECT connector, MAX(id) AS max_id
                    FROM connector_sync_runs
                    WHERE connector IN ({placeholders})
                    GROUP BY connector
                ) latest ON r.id = latest.max_id""",
            sources,
        )
        run_cols = [c[0] for c in cur.description]
        last_runs = {r[0]: dict(zip(run_cols, r)) for r in cur.fetchall()}

        naica_devices = list_naica_devices(conn)
        wan_links = _list_wan_links(conn)

    # Indexation on-prem pour corrélation exacte
    devices_by_ip: Dict[str, List[Dict[str, Any]]] = {}
    device_ip_objects: List[Tuple[ipaddress._BaseAddress, Dict[str, Any]]] = []
    for dev in naica_devices:
        dev_ip_str = strip_cidr(dev.get("ip"))
        ip_obj = _parse_ip(dev_ip_str)
        if dev_ip_str and ip_obj is not None:
            devices_by_ip.setdefault(dev_ip_str, []).append(dev)
            device_ip_objects.append((ip_obj, dev))

    wan_by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for wl in wan_links:
        for field_name in ("source_ip", "target"):
            w_ip = strip_cidr(wl.get(field_name))
            if w_ip and _parse_ip(w_ip) is not None:
                wan_by_ip.setdefault(w_ip, []).append(wl)

    # Compteurs par provider
    providers_summary: Dict[str, Dict[str, Any]] = {}
    for prov in CLOUD_PROVIDERS:
        src = cloud_source_name(prov)
        providers_summary[prov] = {
            "source": src,
            "assets_total": 0,
            "by_kind": {k: 0 for k in CLOUD_ASSET_KINDS},
            "open_alerts": 0,
            "alerts_by_severity": {s: 0 for s in CLOUD_SEVERITIES},
            "last_sync": last_runs.get(src),
        }

    total_by_kind: Dict[str, int] = {k: 0 for k in CLOUD_ASSET_KINDS}
    total_alerts_by_sev: Dict[str, int] = {s: 0 for s in CLOUD_SEVERITIES}

    hybrid_links: List[Dict[str, Any]] = []
    seen_links: Set[Tuple[str, str, str, str, str]] = set()

    def _add_link(
        *,
        provider: str,
        item: Dict[str, Any],
        region: str,
        onprem_kind: str,
        onprem_id: Any,
        onprem_name: str,
        onprem_site: Optional[str],
        onprem_ip: Optional[str],
        evidence_type: str,
        evidence: str,
    ) -> None:
        key = (provider, str(item["external_id"]), onprem_kind, str(onprem_id), evidence_type)
        if key in seen_links:
            return
        seen_links.add(key)
        hybrid_links.append(
            {
                "provider": provider,
                "cloud_resource_id": item["external_id"],
                "cloud_resource_name": item["name"],
                "cloud_kind": item["kind"],
                "cloud_status": item["status"],
                "region": region,
                "onprem_kind": onprem_kind,
                "onprem_id": onprem_id,
                "onprem_name": onprem_name,
                "onprem_site": onprem_site,
                "onprem_ip": onprem_ip,
                "evidence_type": evidence_type,
                "evidence": evidence,
            }
        )

    for item in inventory_rows:
        src = str(item["source"])
        prov = src.removeprefix("cloud_")
        if prov not in providers_summary:
            continue

        ps = providers_summary[prov]
        ps["assets_total"] += 1
        kind = str(item["kind"])
        ps["by_kind"][kind] = ps["by_kind"].get(kind, 0) + 1
        total_by_kind[kind] = total_by_kind.get(kind, 0) + 1

        site_str = str(item.get("site") or "")
        region = site_str.split(":", 1)[1] if ":" in site_str else site_str
        peer_ips, resource_ips, cidrs = _extract_item_network_clues(item)

        # 1) Corrélation VPN Gateway ↔ WAN Links & Devices via peer_ip ou IP de passerelle
        if kind == "vpn_gateway":
            for ip_val in [*peer_ips, *resource_ips]:
                for wl in wan_by_ip.get(ip_val, []):
                    _add_link(
                        provider=prov,
                        item=item,
                        region=region,
                        onprem_kind="wan_link",
                        onprem_id=wl["id"],
                        onprem_name=f"{wl['site']} — {wl['operator']}",
                        onprem_site=wl["site"],
                        onprem_ip=ip_val,
                        evidence_type="vpn_peer_wan_match",
                        evidence=f"IP pair VPN cloud {ip_val} identique au lien WAN {wl['site']}/{wl['operator']}",
                    )
                for dev in devices_by_ip.get(ip_val, []):
                    _add_link(
                        provider=prov,
                        item=item,
                        region=region,
                        onprem_kind="device",
                        onprem_id=dev["id"],
                        onprem_name=dev["hostname"],
                        onprem_site=dev.get("site"),
                        onprem_ip=dev.get("ip"),
                        evidence_type="vpn_peer_device_match",
                        evidence=f"IP pair VPN cloud {ip_val} identique à l'équipement on-prem {dev['hostname']}",
                    )

            for cidr_str in cidrs:
                net = _parse_network(cidr_str)
                if net is None:
                    continue
                for ip_obj, dev in device_ip_objects:
                    if ip_obj.version == net.version and ip_obj in net:
                        _add_link(
                            provider=prov,
                            item=item,
                            region=region,
                            onprem_kind="device",
                            onprem_id=dev["id"],
                            onprem_name=dev["hostname"],
                            onprem_site=dev.get("site"),
                            onprem_ip=dev.get("ip"),
                            evidence_type="vpn_route_cidr_match",
                            evidence=f"Route VPN cloud {cidr_str} couvre l'équipement on-prem {dev['hostname']} ({dev['ip']})",
                        )

        # 2) Corrélation directe d'IP pour instances / load balancers
        elif kind in ("compute_instance", "load_balancer"):
            for ip_val in resource_ips:
                for dev in devices_by_ip.get(ip_val, []):
                    _add_link(
                        provider=prov,
                        item=item,
                        region=region,
                        onprem_kind="device",
                        onprem_id=dev["id"],
                        onprem_name=dev["hostname"],
                        onprem_site=dev.get("site"),
                        onprem_ip=dev.get("ip"),
                        evidence_type="device_ip_match",
                        evidence=f"IP cloud {ip_val} identique à l'équipement {dev['hostname']}",
                    )

        # 3) Corrélation CIDR VPC / Subnet ↔ IP d'équipement on-prem (chevauchement ou plan d'adressage partagé)
        elif kind in ("vpc", "subnet"):
            for cidr_str in cidrs:
                net = _parse_network(cidr_str)
                if net is None:
                    continue
                for ip_obj, dev in device_ip_objects:
                    if ip_obj.version == net.version and ip_obj in net:
                        _add_link(
                            provider=prov,
                            item=item,
                            region=region,
                            onprem_kind="device",
                            onprem_id=dev["id"],
                            onprem_name=dev["hostname"],
                            onprem_site=dev.get("site"),
                            onprem_ip=dev.get("ip"),
                            evidence_type="cidr_overlap",
                            evidence=f"CIDR cloud {cidr_str} ({item['name']}) contient l'IP on-prem {dev['ip']} ({dev['hostname']})",
                        )

    # Agrégation des alertes ouvertes
    formatted_findings: List[Dict[str, Any]] = []
    for al in open_alerts:
        src = str(al["source"])
        prov = src.removeprefix("cloud_")
        sev = str(al.get("severity") or "INFO").upper()
        if prov in providers_summary:
            providers_summary[prov]["open_alerts"] += 1
            providers_summary[prov]["alerts_by_severity"][sev] = (
                providers_summary[prov]["alerts_by_severity"].get(sev, 0) + 1
            )
        total_alerts_by_sev[sev] = total_alerts_by_sev.get(sev, 0) + 1

        detail = ""
        resource_id = al["external_id"]
        if al.get("raw_json"):
            try:
                rj = json.loads(al["raw_json"])
                if isinstance(rj, dict):
                    detail = str(rj.get("detail") or "")
                    resource_id = str(rj.get("resource_id") or resource_id)
            except Exception:
                pass

        formatted_findings.append(
            {
                "provider": prov,
                "external_id": al["external_id"],
                "resource_id": resource_id,
                "severity": sev,
                "title": al["title"],
                "host": al.get("host"),
                "ip": al.get("ip"),
                "site": al.get("site"),
                "first_seen": al.get("first_seen"),
                "last_seen": al.get("last_seen"),
                "detail": detail,
            }
        )

    formatted_findings.sort(
        key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f.get("last_seen") or ""),
    )

    active_providers = [
        p
        for p in CLOUD_PROVIDERS
        if providers_summary[p]["assets_total"] > 0 or providers_summary[p]["last_sync"] is not None
    ]

    return {
        "providers": providers_summary,
        "totals": {
            "active_providers": active_providers,
            "assets_total": sum(providers_summary[p]["assets_total"] for p in CLOUD_PROVIDERS),
            "by_kind": total_by_kind,
            "open_alerts": len(formatted_findings),
            "alerts_by_severity": total_alerts_by_sev,
            "hybrid_links_count": len(hybrid_links),
        },
        "open_findings": formatted_findings,
        "hybrid_links": hybrid_links,
    }
