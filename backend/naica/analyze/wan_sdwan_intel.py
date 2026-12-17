"""
NAICA — Module d'Intelligence Inter-Sites WAN, SD-WAN & Télémétrie IPsec (100% Cartographie Inter-sites).

Couvre les 3 piliers avancés :
1. Cartographie Underlay (liens physiques opérateurs Camtel/Orange/MTN + sondes) vs Overlay (maillage tunnels IPsec).
2. Audit Cryptographique & Télémétrie des Tunnels IPsec (Phase 1 / Phase 2 : chiffrement, hash, DH, IKE, état SA, octets).
3. Décisions de Routage Dynamique SD-WAN (SLA Steering) : chemin actif par zone, redondance failover, corrélation sondes SLA.

Principe de Vérité NAICA :
- Toute donnée directement collectée (API FortiGate, sondes WAN) est marquée AUTHORITATIVE.
- Toute déduction depuis la table de routage (RIB) ou les interfaces tunnels est marquée INFERRED.
- Toute absence de collecte (ex. pare-feu non collecté ou crypto Phase 1/2 non encore requêtée) est marquée UNKNOWN / UNCOLLECTED, jamais verte.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from naica.database import db


# ---------------------------------------------------------------------------
# Classification opérateur & critères cryptographiques
# ---------------------------------------------------------------------------

WEAK_CIPHERS = ("des", "3des", "null", "rc4")
STRONG_CIPHERS = ("aes256", "aes256gcm", "chacha20")
WEAK_HASHES = ("md5", "sha1")
STRONG_HASHES = ("sha256", "sha384", "sha512", "prfsha256", "prfsha384")
WEAK_DH_GROUPS = {"1", "2", "5"}
STRONG_DH_GROUPS = {"14", "15", "16", "19", "20", "21"}


def _evaluate_crypto_proposal(
    proposal: Optional[str],
    dhgrp: Optional[str],
    ike_version: Optional[Any],
) -> Dict[str, Any]:
    """Audite la robustesse cryptographique d'une configuration IPsec Phase 1/2."""
    if not proposal and not dhgrp:
        return {
            "grade": "UNCOLLECTED",
            "evidence_state": "UNKNOWN",
            "issues": ["Paramètres cryptographiques Phase 1/2 non encore collectés depuis l'API FortiGate."],
            "audit_cli": "show vpn ipsec phase1-interface && diagnose vpn ike gateway list",
        }

    prop_low = (proposal or "").lower()
    issues: List[str] = []
    severity = "OK"

    if any(w in prop_low for w in WEAK_CIPHERS):
        issues.append(f"Chiffrement obsolète détecté dans la proposition ({proposal}) — migrer vers AES-256-GCM.")
        severity = "CRITICAL"
    if any(h in prop_low for h in WEAK_HASHES):
        issues.append(f"Algorithme d'intégrité faible détecté ({proposal}) — migrer vers SHA-256 ou SHA-384.")
        if severity != "CRITICAL":
            severity = "HIGH"

    dh_tokens = [t.strip() for t in str(dhgrp or "").replace(",", " ").split() if t.strip()]
    weak_dh = [g for g in dh_tokens if g in WEAK_DH_GROUPS]
    if weak_dh:
        issues.append(f"Groupe Diffie-Hellman faible (DH {', '.join(weak_dh)}) — utiliser DH 14, 19 ou 20.")
        if severity != "CRITICAL":
            severity = "HIGH"

    if str(ike_version or "") == "1":
        issues.append("IKEv1 utilisé — recommander la migration vers IKEv2 (plus rapide et résilient).")
        if severity == "OK":
            severity = "WARNING"

    if severity in ("CRITICAL", "HIGH"):
        grade = "WEAK"
    elif any(s in prop_low for s in STRONG_CIPHERS) and (not issues):
        grade = "STRONG"
    else:
        grade = "ACCEPTABLE"

    return {
        "grade": grade,
        "severity": severity,
        "evidence_state": "AUTHORITATIVE",
        "issues": issues,
        "audit_cli": None,
    }


def _guess_operator_from_ip_or_name(iface: str, gateway: Optional[str], site_wan_links: List[Dict[str, Any]]) -> str:
    """Identifie l'opérateur télécom (MTN, Orange, Camtel) à partir du nom d'interface, gateway ou wan_links."""
    low = (iface or "").lower()
    if "orange" in low:
        return "Orange"
    if "mtn" in low:
        return "MTN"
    if "camtel" in low:
        return "Camtel"

    gw = gateway or ""
    # Correspondance de préfixe /24 avec les liens WAN déclarés du site ou network_seed.yaml
    if gw and "." in gw:
        gw_prefix = ".".join(gw.split(".")[:3]) + "."
        for wl in site_wan_links:
            target = wl.get("target") or ""
            if target.startswith(gw_prefix):
                return wl.get("operator") or "ISP"
        try:
            from naica.analyze.wan_monitor import _defaults_prefixes
            for op, op_prefixes in _defaults_prefixes().items():
                if any(gw.startswith(p) for p in op_prefixes):
                    return op
        except Exception:
            pass
    return "Opérateur WAN"


def _load_wan_links_and_probes() -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[Tuple[str, str], Dict[str, Any]]]:
    """Charge les liens WAN déclarés et la dernière sonde par (site, opérateur) depuis SQLite."""
    links_by_site: Dict[str, List[Dict[str, Any]]] = {}
    probes_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}

    with db.get_conn() as conn:
        try:
            for r in conn.execute("SELECT site, operator, target, enabled, source_ip FROM wan_links WHERE enabled = 1").fetchall():
                d = dict(r)
                links_by_site.setdefault((d.get("site") or "").lower(), []).append(d)
        except Exception:
            pass

        try:
            rows = conn.execute(
                """
                SELECT p.site, p.operator, p.target, p.latency_ms, p.loss_pct, p.status, p.probed_at, p.source
                FROM wan_probes p
                JOIN (
                    SELECT site, operator, MAX(id) AS mid
                    FROM wan_probes
                    GROUP BY site, operator
                ) x ON p.id = x.mid
                """
            ).fetchall()
            for r in rows:
                d = dict(r)
                key = ((d.get("site") or "").lower(), (d.get("operator") or "").lower())
                probes_by_key[key] = d
        except Exception:
            pass

    return links_by_site, probes_by_key


def _is_tunnel_interface(itf: Dict[str, Any]) -> bool:
    name = (itf.get("name") or "").lower()
    itype = (itf.get("type") or "").lower()
    return (
        itype == "tunnel"
        or any(k in name for k in ("ipsec", "vpn", "ntlc", "hq1_", "hq2_", "branch"))
    )


def _classify_tunnel_role(name: str) -> str:
    n = (name or "").upper()
    if "NTLC" in n:
        return "Backbone NTLC / MPLS Overlay"
    if "HQ1" in n:
        return "Tunnel Inter-Sites HQ1 (Primaire)"
    if "HQ2" in n:
        return "Tunnel Inter-Sites HQ2 (Secours)"
    if "BRANCH" in n:
        return "Tunnel Inter-Agences"
    return "Tunnel IPsec VPN"


def build_wan_sdwan_intel(site_filter: Optional[str] = None) -> Dict[str, Any]:
    """
    Construit la vue complète Underlay/Overlay, Audit IPsec et Décisions SD-WAN
    pour l'ensemble des sites CFAO (ou filtrée par site).
    """
    snaps = db.list_fortigate_snapshots()
    links_by_site, probes_by_key = _load_wan_links_and_probes()

    sites_intel: List[Dict[str, Any]] = []
    all_tunnels: List[Dict[str, Any]] = []
    all_underlays: List[Dict[str, Any]] = []
    all_steering_rules: List[Dict[str, Any]] = []

    for snap in snaps:
        hostname = snap.get("hostname") or "FGT-UNKNOWN"
        site = snap.get("site") or "Inconnu"
        if site_filter and site.lower() != site_filter.lower():
            continue

        data = snap.get("data") or {}
        collected_at = snap.get("collected_at") or data.get("collected_at")
        itfs = data.get("interfaces") or []
        routes = data.get("routes") or []
        sdwan = data.get("sdwan") or {}
        sdwan_members = sdwan.get("members") or []
        health_checks = sdwan.get("health_checks") or []

        # Données IPsec live si présentes dans le snapshot (collecte enrichie)
        ipsec_sa_list = data.get("ipsec_sa") or []
        ipsec_p1_list = data.get("ipsec_phase1") or []
        ipsec_p2_list = data.get("ipsec_phase2") or []
        sa_by_name = {(s.get("name") or "").lower(): s for s in ipsec_sa_list if isinstance(s, dict)}
        p1_by_name = {(p.get("name") or "").lower(): p for p in ipsec_p1_list if isinstance(p, dict)}
        p2_by_p1 = {(p.get("phase1name") or p.get("name") or "").lower(): p for p in ipsec_p2_list if isinstance(p, dict)}

        site_wan_links = links_by_site.get(site.lower(), [])
        is_uncollected = (len(itfs) == 0 and len(routes) == 0)

        # Comptage des routes par interface de sortie
        routes_by_iface: Dict[str, Dict[str, int]] = {}
        for r in routes:
            proto = (r.get("protocol") or "other").lower()
            for nh in (r.get("next_hops") or []):
                nh_itf = nh.get("interface")
                if not nh_itf:
                    continue
                bucket = routes_by_iface.setdefault(nh_itf, {"total": 0, "bgp": 0, "static": 0, "connected": 0})
                bucket["total"] += 1
                if proto in bucket:
                    bucket[proto] += 1

        # 1. Construction de la couche UNDERLAY (liens opérateurs physiques)
        site_underlays: List[Dict[str, Any]] = []
        seen_underlay_ifaces = set()

        for m in sdwan_members:
            itf_name = m.get("interface") or ""
            zone = m.get("zone") or "virtual-wan-link"
            if any(k in itf_name.lower() for k in ("ipsec", "vpn", "ntlc", "hq", "branch")):
                continue  # Overlay, traité dans la section tunnels
            seen_underlay_ifaces.add(itf_name)
            gw = m.get("gateway")
            operator = _guess_operator_from_ip_or_name(itf_name, gw, site_wan_links)
            probe = probes_by_key.get((site.lower(), operator.lower()))

            itf_meta = next((i for i in itfs if i.get("name") == itf_name), {})
            link_status = "UNKNOWN"
            if probe and probe.get("status"):
                link_status = str(probe["status"]).upper()
            elif m.get("status") == "enable" and (itf_meta.get("admin_status") == "up"):
                link_status = "CONFIGURED_UP"
            elif m.get("status") == "disable":
                link_status = "ADMIN_DOWN"

            underlay_entry = {
                "site": site,
                "firewall": hostname,
                "interface": itf_name,
                "operator": operator,
                "sdwan_zone": zone,
                "ip": itf_meta.get("ip") or "—",
                "gateway": gw or "—",
                "priority": m.get("priority", 1),
                "cost": m.get("cost", 0),
                "status": link_status,
                "latency_ms": probe.get("latency_ms") if probe else None,
                "loss_pct": probe.get("loss_pct") if probe else None,
                "probed_at": probe.get("probed_at") if probe else None,
                "routes_count": routes_by_iface.get(itf_name, {}).get("total", 0),
                "evidence_state": "AUTHORITATIVE" if probe else ("INFERRED" if itf_meta else "UNKNOWN"),
            }
            site_underlays.append(underlay_entry)
            all_underlays.append(underlay_entry)

        # Ajout des liens WAN déclarés dans `wan_links` même si le snapshot FortiGate est vide (ex: Bertoua, Ngaoundéré)
        for wl in site_wan_links:
            op = wl.get("operator") or "ISP"
            if not any(u["operator"].lower() == op.lower() for u in site_underlays):
                probe = probes_by_key.get((site.lower(), op.lower()))
                underlay_entry = {
                    "site": site,
                    "firewall": hostname,
                    "interface": "wan (déclaré)",
                    "operator": op,
                    "sdwan_zone": "ZONE_SDWAN_INET" if not is_uncollected else "UNKNOWN",
                    "ip": wl.get("target") or "—",
                    "gateway": "—",
                    "priority": 1,
                    "cost": 0,
                    "status": str(probe["status"]).upper() if (probe and probe.get("status")) else "UNKNOWN",
                    "latency_ms": probe.get("latency_ms") if probe else None,
                    "loss_pct": probe.get("loss_pct") if probe else None,
                    "probed_at": probe.get("probed_at") if probe else None,
                    "routes_count": 0,
                    "evidence_state": "AUTHORITATIVE" if probe else "UNKNOWN",
                }
                site_underlays.append(underlay_entry)
                all_underlays.append(underlay_entry)

        # 2. Construction de la couche OVERLAY (tunnels IPsec + Audit Crypto)
        site_tunnels: List[Dict[str, Any]] = []
        sdwan_by_iface = {m.get("interface"): m for m in sdwan_members}

        for itf in itfs:
            if not _is_tunnel_interface(itf):
                continue
            tname = itf.get("name") or "tunnel"
            tkey = tname.lower()
            sd_member = sdwan_by_iface.get(tname)
            r_stats = routes_by_iface.get(tname, {"total": 0, "bgp": 0, "static": 0, "connected": 0})

            sa = sa_by_name.get(tkey)
            p1 = p1_by_name.get(tkey)
            p2 = p2_by_p1.get(tkey)

            proposal = (p1.get("proposal") if p1 else None) or (p2.get("proposal") if p2 else None)
            dhgrp = (p1.get("dhgrp") if p1 else None) or (p2.get("dhgrp") if p2 else None)
            ike_ver = p1.get("ike-version") if p1 else None
            remote_gw = (p1.get("remote-gw") if p1 else None) or (sa.get("rgwy") if sa else None)
            underlay_iface = (p1.get("interface") if p1 else None) or (sa.get("interface") if sa else None)

            crypto_audit = _evaluate_crypto_proposal(proposal, dhgrp, ike_ver)

            # État opérationnel du tunnel
            if sa:
                proxies = sa.get("proxyid") or []
                sa_up = any((px.get("status") or "").lower() == "up" for px in proxies) if proxies else True
                tunnel_state = "UP" if sa_up else "DOWN"
                evidence = "AUTHORITATIVE"
                bytes_in = sum(int(px.get("incoming_bytes") or 0) for px in proxies)
                bytes_out = sum(int(px.get("outgoing_bytes") or 0) for px in proxies)
            elif r_stats["bgp"] > 0 or r_stats["total"] > 0:
                tunnel_state = "ACTIVE_IN_RIB"
                evidence = "INFERRED"
                bytes_in = None
                bytes_out = None
            elif itf.get("admin_status") == "up":
                tunnel_state = "ADMIN_UP_NO_ROUTES"
                evidence = "INFERRED"
                bytes_in = None
                bytes_out = None
            else:
                tunnel_state = "DOWN"
                evidence = "AUTHORITATIVE"
                bytes_in = None
                bytes_out = None

            tunnel_entry = {
                "id": f"{hostname}:{tname}",
                "site": site,
                "firewall": hostname,
                "name": tname,
                "role": _classify_tunnel_role(tname),
                "vdom": itf.get("vdom") or "root",
                "tunnel_ip": itf.get("ip") or "—",
                "remote_gw": remote_gw or "—",
                "underlay_interface": underlay_iface or "—",
                "sdwan_zone": sd_member.get("zone") if sd_member else "Hors SD-WAN",
                "admin_status": itf.get("admin_status") or "unknown",
                "operational_state": tunnel_state,
                "routes_total": r_stats["total"],
                "bgp_routes": r_stats["bgp"],
                "bytes_in": bytes_in,
                "bytes_out": bytes_out,
                "crypto": {
                    "proposal": proposal or "Non collecté",
                    "dh_group": str(dhgrp) if dhgrp else "Non collecté",
                    "ike_version": f"IKEv{ike_ver}" if ike_ver else "Non collecté",
                    "grade": crypto_audit["grade"],
                    "issues": crypto_audit["issues"],
                    "audit_cli": crypto_audit.get("audit_cli"),
                },
                "evidence_state": evidence,
                "observed_at": collected_at,
            }
            site_tunnels.append(tunnel_entry)
            all_tunnels.append(tunnel_entry)

        # 3. Décisions de Routage Dynamique SD-WAN (SLA Steering) par zone
        zones_map: Dict[str, List[Dict[str, Any]]] = {}
        for m in sdwan_members:
            z = m.get("zone") or "virtual-wan-link"
            zones_map.setdefault(z, []).append(m)

        site_steering: List[Dict[str, Any]] = []
        for zname, members in zones_map.items():
            # Classement des membres par priorité puis coût
            ranked = sorted(members, key=lambda x: (int(x.get("priority") or 1), int(x.get("cost") or 0), int(x.get("seq") or 0)))
            active_members = []
            for m in ranked:
                m_itf = m.get("interface") or ""
                # Croisement santé underlay ou overlay
                u_match = next((u for u in site_underlays if u["interface"] == m_itf), None)
                t_match = next((t for t in site_tunnels if t["name"] == m_itf), None)
                m_status = "UNKNOWN"
                m_latency = None
                m_loss = None
                m_routes = routes_by_iface.get(m_itf, {}).get("total", 0)
                if u_match:
                    m_status = u_match["status"]
                    m_latency = u_match["latency_ms"]
                    m_loss = u_match["loss_pct"]
                elif t_match:
                    m_status = t_match["operational_state"]

                is_healthy = m_status in ("UP", "OK", "ACTIVE_IN_RIB", "CONFIGURED_UP") and (m_loss is None or m_loss < 20)
                active_members.append({
                    "interface": m_itf,
                    "operator_or_role": u_match["operator"] if u_match else (t_match["role"] if t_match else "Membre SD-WAN"),
                    "priority": m.get("priority", 1),
                    "cost": m.get("cost", 0),
                    "status": m_status,
                    "latency_ms": m_latency,
                    "loss_pct": m_loss,
                    "routes_count": m_routes,
                    "is_healthy": is_healthy,
                })

            healthy_list = [m for m in active_members if m["is_healthy"]]
            preferred = healthy_list[0] if healthy_list else (active_members[0] if active_members else None)
            backup = healthy_list[1] if len(healthy_list) > 1 else None

            if len(healthy_list) >= 2:
                failover_status = "REDUNDANT_READY"
            elif len(healthy_list) == 1:
                failover_status = "SINGLE_PATH_RISK"
            else:
                failover_status = "UNKNOWN" if is_uncollected else "CRITICAL_NO_HEALTHY_PATH"

            steering_entry = {
                "site": site,
                "firewall": hostname,
                "zone": zname,
                "layer": "OVERLAY" if ("NTLC" in zname.upper() or any("IPSEC" in (m["interface"] or "").upper() for m in active_members)) else "UNDERLAY",
                "members_count": len(active_members),
                "healthy_members_count": len(healthy_list),
                "preferred_path": preferred["interface"] if preferred else "—",
                "preferred_operator": preferred["operator_or_role"] if preferred else "—",
                "backup_path": backup["interface"] if backup else "Aucun secours actif",
                "failover_status": failover_status,
                "health_checks": [hc.get("name") for hc in health_checks if hc.get("name")],
                "members": active_members,
            }
            site_steering.append(steering_entry)
            all_steering_rules.append(steering_entry)

        # Statut global du site
        if is_uncollected:
            site_posture = "UNKNOWN"
        elif any(s["failover_status"] == "CRITICAL_NO_HEALTHY_PATH" for s in site_steering):
            site_posture = "CRITICAL"
        elif any(s["failover_status"] == "SINGLE_PATH_RISK" for s in site_steering):
            site_posture = "DEGRADED_REDUNDANCY"
        else:
            site_posture = "REDUNDANT"

        sites_intel.append({
            "site": site,
            "firewall": hostname,
            "collected_at": collected_at,
            "evidence_state": "UNKNOWN" if is_uncollected else "AUTHORITATIVE",
            "sdwan_enabled": bool(sdwan.get("enabled")),
            "posture": site_posture,
            "underlay_count": len(site_underlays),
            "overlay_tunnels_count": len(site_tunnels),
            "active_tunnels_count": sum(1 for t in site_tunnels if t["operational_state"] in ("UP", "ACTIVE_IN_RIB")),
            "health_checks": health_checks,
            "underlays": site_underlays,
            "tunnels": site_tunnels,
            "steering": site_steering,
        })

    # Synthèse globale
    total_tunnels = len(all_tunnels)
    active_tunnels = sum(1 for t in all_tunnels if t["operational_state"] in ("UP", "ACTIVE_IN_RIB"))
    weak_crypto = sum(1 for t in all_tunnels if t["crypto"]["grade"] == "WEAK")
    uncollected_crypto = sum(1 for t in all_tunnels if t["crypto"]["grade"] == "UNCOLLECTED")
    redundant_zones = sum(1 for s in all_steering_rules if s["failover_status"] == "REDUNDANT_READY")
    uncollected_sites = sum(1 for s in sites_intel if s["evidence_state"] == "UNKNOWN")

    return {
        "summary": {
            "sites_total": len(sites_intel),
            "sites_collected": len(sites_intel) - uncollected_sites,
            "sites_uncollected": uncollected_sites,
            "underlay_links_total": len(all_underlays),
            "overlay_tunnels_total": total_tunnels,
            "overlay_tunnels_active": active_tunnels,
            "sdwan_zones_total": len(all_steering_rules),
            "sdwan_zones_redundant": redundant_zones,
            "crypto_weak_count": weak_crypto,
            "crypto_uncollected_count": uncollected_crypto,
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        },
        "sites": sites_intel,
        "underlays": all_underlays,
        "tunnels": all_tunnels,
        "steering": all_steering_rules,
    }
