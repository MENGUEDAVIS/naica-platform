"""
NAICA — Module 5 : Hygiène Pare-feu FortiGate & Audit Sécurité L2 (Port-Security / NAC).

Analyse déterministe en lecture seule combinant deux axes de durcissement réseau :
  - Partie A — Hygiène des politiques FortiGate (`analyze_fortigate_hygiene`) :
      Exploite le dernier scan `fortigate_scans` par site, calcule un score d'hygiène
      (0–100) pénalisant les règles `all_to_all`, `service_any`, `temporary`, `disabled`,
      `no_log`, `no_inspection`, et extrait un plan de nettoyage priorisé (P1 → P4).
  - Partie B — Audit de durcissement L2 Cisco (`audit_l2_port_security`) :
      Inspecte la `running_config` de tous les switches (hors pare-feux, routeurs,
      serveurs), évalue 5 contrôles L2 (Port-Security, BPDU Guard, DHCP Snooping,
      Storm Control, 802.1X NAC), compte les ports d'accès exposés et génère un
      extrait CLI Cisco IOS de remédiation ciblé.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from naica.database import db


# ---------------------------------------------------------------------------
# Utilitaires
# ---------------------------------------------------------------------------

_EXCLUDED_ROLES = ("firewall", "router", "server")

_PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, type(default)):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return default
        try:
            parsed = json.loads(text)
            return parsed if isinstance(parsed, type(default)) else default
        except Exception:
            return default
    return default


def _matches_site(value: Optional[str], site_filter: Optional[str]) -> bool:
    if not site_filter:
        return True
    return (value or "").strip().lower() == site_filter.strip().lower()


def _is_switch_device(device: Dict[str, Any]) -> bool:
    role = (device.get("role") or "").strip().lower()
    if any(ex in role for ex in _EXCLUDED_ROLES):
        return False
    return True


# ---------------------------------------------------------------------------
# Partie A — Hygiène Pare-feu FortiGate
# ---------------------------------------------------------------------------

def compute_fortigate_hygiene_score(counts: Dict[str, Any]) -> Tuple[int, Dict[str, int]]:
    """Calcule le score d'hygiène FortiGate (0–100) et le détail des pénalités.

    Pénalités plafonnées par catégorie pour éviter qu'une seule métrique ne masque
    toutes les autres tout en reflétant la gravité réelle du risque :
      - all_to_all    : -15 pts / règle (plafond 45)
      - service_any   :  -3 pts / règle (plafond 20)
      - temporary     :  -4 pts / règle (plafond 16)
      - no_inspection :  -2 pts / règle (plafond 15)
      - no_log        :  -2 pts / règle (plafond 10)
      - disabled      :  -1.5 pts / règle (plafond 10)
    """
    all_to_all = int(counts.get("all_to_all") or 0)
    service_any = int(counts.get("service_any") or 0)
    temporary = int(counts.get("temporary") or 0)
    disabled = int(counts.get("disabled") or 0)
    no_log = int(counts.get("no_log") or 0)
    no_inspection = int(counts.get("no_inspection") or 0)

    penalties = {
        "all_to_all": min(45, all_to_all * 15),
        "service_any": min(20, service_any * 3),
        "temporary": min(16, temporary * 4),
        "no_inspection": min(15, no_inspection * 2),
        "no_log": min(10, no_log * 2),
        "disabled": min(10, int(round(disabled * 1.5))),
    }
    total_penalty = sum(penalties.values())
    score = max(0, min(100, 100 - total_penalty))
    return score, penalties


def _fortigate_status(score: int) -> str:
    if score >= 80:
        return "HEALTHY"
    if score >= 50:
        return "NEEDS_CLEANUP"
    return "CRITICAL"


def _load_latest_fortigate_scans(site_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    """Charge le dernier scan `fortigate_scans` pour chaque site."""
    rows: List[Dict[str, Any]] = []
    with db.get_conn() as conn:
        try:
            sql = """
                SELECT s.id, s.scanned_at, s.site, s.source, s.policy_count, s.counts, s.findings
                FROM fortigate_scans s
                JOIN (
                    SELECT site, MAX(id) AS mid
                    FROM fortigate_scans
                    GROUP BY site
                ) latest ON s.id = latest.mid
                ORDER BY s.site ASC
            """
            rows = [dict(r) for r in conn.execute(sql).fetchall()]
        except Exception:
            rows = []

    if site_filter:
        rows = [r for r in rows if _matches_site(r.get("site"), site_filter)]
    return rows


def _extract_cleanup_tasks(
    site: str,
    counts: Dict[str, Any],
    findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Extrait les tâches actionnables de nettoyage priorisées P1 → P4 pour un site."""
    tasks: List[Dict[str, Any]] = []
    seq = 0

    def _next_id(prio: str) -> str:
        nonlocal seq
        seq += 1
        slug = re.sub(r"[^a-z0-9]+", "-", site.lower()).strip("-") or "site"
        return f"fg-{slug}-{prio.lower()}-{seq}"

    # Classement des findings existants par catégorie
    p1_policies: List[Dict[str, Any]] = []
    p2_policies: List[Dict[str, Any]] = []
    p4_policies: List[Dict[str, Any]] = []

    for f in findings:
        issue = str(f.get("issue") or "").lower()
        policy = str(f.get("policy") or "Sans nom")
        remediation = str(f.get("remediation") or "")
        if "all→all" in issue or "all->all" in issue or "all_to_all" in issue:
            p1_policies.append({"policy": policy, "issue": f.get("issue"), "remediation": remediation})
        elif "temporaire" in issue or "temp" in issue or "planning" in issue:
            p2_policies.append({"policy": policy, "issue": f.get("issue"), "remediation": remediation})
        elif "désactivée" in issue or "desactivee" in issue or "disable" in issue:
            p4_policies.append({"policy": policy, "issue": f.get("issue"), "remediation": remediation})

    # P1 — Éliminer les règles ANY→ANY
    all_to_all_count = int(counts.get("all_to_all") or 0)
    if p1_policies:
        for item in p1_policies:
            pol = item["policy"]
            tasks.append({
                "id": _next_id("P1"),
                "priority": "P1",
                "severity": "CRITIQUE",
                "category": "all_to_all",
                "site": site,
                "policy": pol,
                "affected_count": 1,
                "title": f"Éliminer la règle ANY→ANY « {pol} »",
                "description": item["issue"] or "Règle permissive autorisant tout trafic source/destination (all→all).",
                "remediation": item["remediation"] or (
                    "Restreindre srcaddr, dstaddr et service au strict besoin métier (principe du moindre privilège)."
                ),
                "cli_hint": f'config firewall policy\n  edit "{pol}"\n    set srcaddr <SUBNET_AUTORISE>\n    set dstaddr <CIBLE_AUTORISEE>\n  next\nend',
            })
    elif all_to_all_count > 0:
        tasks.append({
            "id": _next_id("P1"),
            "priority": "P1",
            "severity": "CRITIQUE",
            "category": "all_to_all",
            "site": site,
            "policy": f"{all_to_all_count} règle(s) all→all",
            "affected_count": all_to_all_count,
            "title": f"Éliminer {all_to_all_count} règle(s) ANY→ANY sur {site}",
            "description": "Politiques acceptant source=all et destination=all détectées dans le dernier scan.",
            "remediation": "Remplacer chaque règle all→all par des objets réseaux et services explicites.",
            "cli_hint": "show firewall policy | grep -B 4 -A 6 'set srcaddr \"all\"'",
        })

    # P2 — Expirer / revoir les règles temporaires
    temp_count = int(counts.get("temporary") or 0)
    if p2_policies:
        for item in p2_policies:
            pol = item["policy"]
            tasks.append({
                "id": _next_id("P2"),
                "priority": "P2",
                "severity": "HAUTE",
                "category": "temporary",
                "site": site,
                "policy": pol,
                "affected_count": 1,
                "title": f"Revoir / expirer la règle temporaire « {pol} »",
                "description": item["issue"] or "Règle temporaire (préfixe T_/Temp ou planning non permanent) encore active.",
                "remediation": item["remediation"] or (
                    "Confirmer avec le demandeur si le besoin est toujours actif ; supprimer ou planifier une date de fin."
                ),
                "cli_hint": f'config firewall policy\n  delete "{pol}"\nend',
            })
    elif temp_count > 0:
        tasks.append({
            "id": _next_id("P2"),
            "priority": "P2",
            "severity": "HAUTE",
            "category": "temporary",
            "site": site,
            "policy": f"{temp_count} règle(s) temporaire(s)",
            "affected_count": temp_count,
            "title": f"Expirer / auditer {temp_count} règle(s) temporaire(s) sur {site}",
            "description": "Des règles temporaires restent actives au-delà d'un cycle de revue standard.",
            "remediation": "Revoir chaque règle temporaire et supprimer celles dont le ticket est clos.",
            "cli_hint": "diagnose firewall iprope lookup && show firewall schedule onetime",
        })

    # P3 — Restreindre les règles service=ANY / ALL
    svc_any_count = int(counts.get("service_any") or 0)
    if svc_any_count > 0:
        tasks.append({
            "id": _next_id("P3"),
            "priority": "P3",
            "severity": "MOYENNE",
            "category": "service_any",
            "site": site,
            "policy": f"{svc_any_count} règle(s) service ALL",
            "affected_count": svc_any_count,
            "title": f"Restreindre {svc_any_count} règle(s) avec service ALL/ANY sur {site}",
            "description": (
                f"{svc_any_count} politique(s) autorisent tous les ports/protocoles (service ALL), "
                "élargissant inutilement la surface d'exposition latérale."
            ),
            "remediation": (
                "Remplacer `service ALL` par les services applicatifs observés (HTTPS, DNS, SMB, etc.) "
                "après vérification des compteurs de hits FortiGate."
            ),
            "cli_hint": "diagnose firewall iprope list 100004 | grep -E 'id=|service'",
        })

    # P4 — Purger les règles désactivées
    disabled_count = int(counts.get("disabled") or 0)
    if disabled_count > 0:
        pol_names = [p["policy"] for p in p4_policies[:5]]
        label = ", ".join(pol_names) if pol_names else f"{disabled_count} règle(s) désactivée(s)"
        if len(p4_policies) > 5:
            label += f" (+{len(p4_policies) - 5})"
        tasks.append({
            "id": _next_id("P4"),
            "priority": "P4",
            "severity": "BASSE",
            "category": "disabled",
            "site": site,
            "policy": label,
            "affected_count": disabled_count,
            "title": f"Purger {disabled_count} règle(s) désactivée(s) sur {site}",
            "description": (
                f"{disabled_count} règle(s) en statut `disable` encombrent la base de politiques "
                "et compliquent les audits de conformité."
            ),
            "remediation": "Exporter une sauvegarde de configuration puis supprimer les règles désactivées obsolètes.",
            "cli_hint": "show firewall policy | grep -B 6 'set status disable'",
        })

    return tasks


def analyze_fortigate_hygiene(site_filter: Optional[str] = None) -> Dict[str, Any]:
    """Analyse l'hygiène des politiques FortiGate par site à partir des derniers scans."""
    scans = _load_latest_fortigate_scans(site_filter=site_filter)

    site_cards: List[Dict[str, Any]] = []
    all_tasks: List[Dict[str, Any]] = []

    tot_policies = 0
    tot_all_to_all = 0
    tot_temp = 0
    tot_svc_any = 0
    tot_disabled = 0
    tot_no_log = 0
    tot_no_insp = 0

    for scan in scans:
        site = scan.get("site") or "Inconnu"
        counts = _safe_json_loads(scan.get("counts"), {})
        findings = _safe_json_loads(scan.get("findings"), [])
        policy_count = int(scan.get("policy_count") or counts.get("total") or 0)

        score, penalties = compute_fortigate_hygiene_score(counts)
        status = _fortigate_status(score)
        tasks = _extract_cleanup_tasks(site, counts, findings)
        all_tasks.extend(tasks)

        all_to_all = int(counts.get("all_to_all") or 0)
        temporary = int(counts.get("temporary") or 0)
        service_any = int(counts.get("service_any") or 0)
        disabled = int(counts.get("disabled") or 0)
        no_log = int(counts.get("no_log") or 0)
        no_inspection = int(counts.get("no_inspection") or 0)

        tot_policies += policy_count
        tot_all_to_all += all_to_all
        tot_temp += temporary
        tot_svc_any += service_any
        tot_disabled += disabled
        tot_no_log += no_log
        tot_no_insp += no_inspection

        site_cards.append({
            "site": site,
            "source": scan.get("source") or "scan",
            "scanned_at": scan.get("scanned_at"),
            "policy_count": policy_count,
            "hygiene_score": score,
            "status": status,
            "counts": {
                "total": policy_count,
                "accept": int(counts.get("accept") or 0),
                "deny": int(counts.get("deny") or 0),
                "all_to_all": all_to_all,
                "service_any": service_any,
                "temporary": temporary,
                "disabled": disabled,
                "no_log": no_log,
                "no_inspection": no_inspection,
            },
            "penalties": penalties,
            "tasks_count": len(tasks),
            "p1_count": sum(1 for t in tasks if t["priority"] == "P1"),
            "p2_count": sum(1 for t in tasks if t["priority"] == "P2"),
        })

    # Tri : sites les plus dégradés en premier
    site_cards.sort(key=lambda s: (s["hygiene_score"], s["site"].lower()))
    all_tasks.sort(key=lambda t: (_PRIORITY_ORDER.get(t["priority"], 9), t["site"].lower(), t["policy"].lower()))

    avg_score = (
        int(round(sum(s["hygiene_score"] for s in site_cards) / len(site_cards)))
        if site_cards
        else None
    )

    return {
        "summary": {
            "sites_audited": len(site_cards),
            "avg_hygiene_score": avg_score,
            "total_policies": tot_policies,
            "total_all_to_all": tot_all_to_all,
            "total_temporary": tot_temp,
            "total_service_any": tot_svc_any,
            "total_disabled": tot_disabled,
            "total_no_log": tot_no_log,
            "total_no_inspection": tot_no_insp,
            "p1_tasks": sum(1 for t in all_tasks if t["priority"] == "P1"),
            "p2_tasks": sum(1 for t in all_tasks if t["priority"] == "P2"),
            "p3_tasks": sum(1 for t in all_tasks if t["priority"] == "P3"),
            "p4_tasks": sum(1 for t in all_tasks if t["priority"] == "P4"),
            "total_tasks": len(all_tasks),
        },
        "sites": site_cards,
        "cleanup_tasks": all_tasks,
    }


# ---------------------------------------------------------------------------
# Partie B — Audit Sécurité L2 Cisco (Port-Security / NAC)
# ---------------------------------------------------------------------------

def _parse_cisco_interfaces(running_config: str) -> List[Dict[str, Any]]:
    """Découpe une `running_config` Cisco IOS en blocs d'interfaces."""
    blocks: List[Dict[str, Any]] = []
    cur_name: Optional[str] = None
    cur_lines: List[str] = []

    for raw_line in running_config.splitlines():
        m = re.match(r"^interface\s+(.+)$", raw_line, re.I)
        if m:
            if cur_name is not None:
                blocks.append({"name": cur_name, "lines": cur_lines})
            cur_name = m.group(1).strip()
            cur_lines = []
        elif cur_name is not None:
            if raw_line.startswith((" ", "\t")):
                cur_lines.append(raw_line.strip())
            elif raw_line.strip() == "!" or (raw_line and not raw_line.startswith((" ", "\t"))):
                blocks.append({"name": cur_name, "lines": cur_lines})
                cur_name = None
                cur_lines = []

    if cur_name is not None:
        blocks.append({"name": cur_name, "lines": cur_lines})
    return blocks


def _generate_l2_hardening_cli(
    hostname: str,
    controls: Dict[str, bool],
    exposed_ports: List[str],
    uplink_ports: List[str],
    access_vlans: List[str],
) -> str:
    """Génère un extrait CLI Cisco IOS ciblant uniquement les contrôles L2 manquants."""
    missing = [k for k, v in controls.items() if not v]
    if not missing and not exposed_ports:
        return f"! {hostname} — Conforme aux 5 contrôles de durcissement L2."

    lines: List[str] = [
        f"! Durcissement L2 recommandé pour {hostname}",
        "configure terminal",
    ]

    # 1. BPDU Guard global
    if not controls["bpdu_guard"]:
        lines.extend([
            "!",
            "! [Contrôle 2] Protection Spanning-Tree BPDU Guard sur les ports d'accès",
            "spanning-tree portfast default",
            "spanning-tree portfast bpduguard default",
        ])

    # 2. DHCP Snooping global + uplinks trust
    if not controls["dhcp_snooping"]:
        vlans_str = ",".join(access_vlans[:12]) if access_vlans else "<LISTE_VLANS_ACCES>"
        lines.extend([
            "!",
            "! [Contrôle 3] Protection contre les serveurs DHCP pirates (DHCP Snooping)",
            "ip dhcp snooping",
            f"ip dhcp snooping vlan {vlans_str}",
            "no ip dhcp snooping information option",
        ])
        if uplink_ports:
            uplink_sample = ", ".join(uplink_ports[:4])
            lines.extend([
                f"interface range {uplink_sample}",
                " ip dhcp snooping trust",
                " exit",
            ])

    # 3. 802.1X NAC global
    if not controls["dot1x_nac"]:
        lines.extend([
            "!",
            "! [Contrôle 5] Authentification réseau 802.1X (NAC) — mode monitor d'abord",
            "aaa new-model",
            "dot1x system-auth-control",
        ])

    # 4. Configuration par port d'accès (Port-Security, Storm Control, 802.1X)
    need_port_block = (not controls["port_security"]) or bool(exposed_ports) or (not controls["storm_control"]) or (not controls["dot1x_nac"])
    if need_port_block:
        if exposed_ports:
            port_target = ", ".join(exposed_ports[:6])
            if len(exposed_ports) > 6:
                lines.append(f"! ({len(exposed_ports)} ports d'accès exposés au total — exemple des 6 premiers)")
        else:
            port_target = "<PORTS_ACCES_UTILISATEURS>"

        lines.extend([
            "!",
            f"interface range {port_target}",
        ])
        if (not controls["port_security"]) or exposed_ports:
            lines.extend([
                " switchport mode access",
                " switchport port-security",
                " switchport port-security maximum 2",
                " switchport port-security violation restrict",
                " switchport port-security mac-address sticky",
            ])
        if not controls["bpdu_guard"]:
            lines.append(" spanning-tree bpduguard enable")
        if not controls["storm_control"]:
            lines.extend([
                " storm-control broadcast level 10.00",
                " storm-control action trap",
            ])
        if not controls["dot1x_nac"]:
            lines.extend([
                " authentication port-control auto",
                " authentication open",
                " dot1x pae authenticator",
            ])
        lines.append(" exit")

    lines.extend([
        "end",
        "write memory",
    ])
    return "\n".join(lines)


def evaluate_switch_l2_config(
    device: Dict[str, Any],
    running_config: Optional[str],
    collected_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Évalue les 5 contrôles de sécurité L2 sur une configuration Cisco IOS."""
    hostname = device.get("hostname") or "Inconnu"
    site = device.get("site") or "Inconnu"
    role = device.get("role") or "access"
    ip = device.get("ip") or ""
    model = device.get("model") or ""

    if not running_config or not running_config.strip():
        return {
            "device_id": device.get("id"),
            "hostname": hostname,
            "ip": ip,
            "site": site,
            "role": role,
            "model": model,
            "collected_at": collected_at,
            "status": "UNCOLLECTED",
            "hardening_score": None,
            "controls": {
                "port_security": False,
                "bpdu_guard": False,
                "dhcp_snooping": False,
                "storm_control": False,
                "dot1x_nac": False,
            },
            "controls_passed": 0,
            "controls_total": 5,
            "total_access_ports": 0,
            "protected_access_ports": 0,
            "exposed_access_ports": 0,
            "shutdown_access_ports": 0,
            "exposed_port_names": [],
            "uplink_ports": [],
            "hardening_cli": f"! Configuration non collectée pour {hostname} — lancer une collecte SSH.",
        }

    interfaces = _parse_cisco_interfaces(running_config)

    access_ports: List[str] = []
    protected_access_ports: List[str] = []
    exposed_access_ports: List[str] = []
    shutdown_access_ports: List[str] = []
    uplink_ports: List[str] = []
    access_vlans_set = set()

    for itf in interfaces:
        name = itf["name"]
        joined = "\n".join(itf["lines"])
        is_shutdown = bool(re.search(r"^shutdown\b", joined, re.M | re.I))
        is_trunk = bool(
            re.search(r"^switchport\s+mode\s+trunk\b", joined, re.M | re.I)
            or re.search(r"^channel-group\s+\d+", joined, re.M | re.I)
        )
        is_access = bool(re.search(r"^switchport\s+mode\s+access\b", joined, re.M | re.I))

        if is_trunk:
            uplink_ports.append(name)

        if is_access:
            access_ports.append(name)
            m_vlan = re.search(r"^switchport\s+access\s+vlan\s+(\d+)", joined, re.M | re.I)
            if m_vlan:
                access_vlans_set.add(m_vlan.group(1))
            has_ps_on_port = bool(re.search(r"^switchport\s+port-security\b", joined, re.M | re.I))
            if is_shutdown:
                shutdown_access_ports.append(name)
            elif has_ps_on_port:
                protected_access_ports.append(name)
            else:
                exposed_access_ports.append(name)

    # Évaluation des 5 contrôles L2
    has_port_sec_cmd = bool(re.search(r"^\s*switchport\s+port-security\b", running_config, re.M | re.I))
    active_access_count = len(protected_access_ports) + len(exposed_access_ports)
    if active_access_count > 0:
        ctrl_port_security = len(protected_access_ports) > 0 and len(exposed_access_ports) == 0
    else:
        ctrl_port_security = has_port_sec_cmd

    ctrl_bpdu_guard = bool(
        re.search(r"^\s*spanning-tree\s+portfast\s+bpduguard\s+default\b", running_config, re.M | re.I)
        or re.search(r"^\s*spanning-tree\s+bpduguard\s+enable\b", running_config, re.M | re.I)
    )
    ctrl_dhcp_snooping = bool(
        re.search(r"^\s*ip\s+dhcp\s+snooping\b", running_config, re.M | re.I)
    ) and not bool(re.search(r"^\s*no\s+ip\s+dhcp\s+snooping\s*$", running_config, re.M | re.I))
    ctrl_storm_control = bool(
        re.search(r"^\s*storm-control\s+broadcast\b", running_config, re.M | re.I)
    )
    ctrl_dot1x_nac = bool(
        re.search(r"^\s*dot1x\s+system-auth-control\b", running_config, re.M | re.I)
        or re.search(r"^\s*authentication\s+port-control\b", running_config, re.M | re.I)
    )

    controls = {
        "port_security": ctrl_port_security,
        "bpdu_guard": ctrl_bpdu_guard,
        "dhcp_snooping": ctrl_dhcp_snooping,
        "storm_control": ctrl_storm_control,
        "dot1x_nac": ctrl_dot1x_nac,
    }
    passed = sum(1 for v in controls.values() if v)
    score = int(round((passed / 5) * 100))

    if score == 100:
        status = "HARDENED"
    elif score >= 60:
        status = "PARTIAL"
    else:
        status = "EXPOSED"

    sorted_vlans = sorted(access_vlans_set, key=lambda v: int(v) if v.isdigit() else 9999)
    hardening_cli = _generate_l2_hardening_cli(
        hostname=hostname,
        controls=controls,
        exposed_ports=exposed_access_ports,
        uplink_ports=uplink_ports,
        access_vlans=sorted_vlans,
    )

    return {
        "device_id": device.get("id"),
        "hostname": hostname,
        "ip": ip,
        "site": site,
        "role": role,
        "model": model,
        "collected_at": collected_at,
        "status": status,
        "hardening_score": score,
        "controls": controls,
        "controls_passed": passed,
        "controls_total": 5,
        "total_access_ports": len(access_ports),
        "protected_access_ports": len(protected_access_ports),
        "exposed_access_ports": len(exposed_access_ports),
        "shutdown_access_ports": len(shutdown_access_ports),
        "exposed_port_names": exposed_access_ports[:24],
        "uplink_ports": uplink_ports[:12],
        "hardening_cli": hardening_cli,
    }


def audit_l2_port_security(site_filter: Optional[str] = None) -> Dict[str, Any]:
    """Audite le durcissement L2 (5 contrôles) sur l'ensemble des switches du parc."""
    all_devices = db.list_devices()
    switches = [
        d for d in all_devices
        if _is_switch_device(d) and _matches_site(d.get("site"), site_filter)
    ]

    # Chargement des métadonnées via list_latest_configs() + complétion batch running_config
    latest_meta_list = db.list_latest_configs()
    latest_by_dev: Dict[int, Dict[str, Any]] = {
        c["device_id"]: dict(c) for c in latest_meta_list if c.get("device_id") is not None
    }

    switch_ids_needing_rc = [
        d["id"] for d in switches
        if d.get("id") in latest_by_dev
        and not (latest_by_dev[d["id"]].get("running_config") or latest_by_dev[d["id"]].get("config_text"))
    ]
    if switch_ids_needing_rc:
        try:
            full_cfgs = db.get_latest_configs_by_device_ids(switch_ids_needing_rc)
            for dev_id, full_row in full_cfgs.items():
                if dev_id in latest_by_dev and full_row:
                    latest_by_dev[dev_id]["running_config"] = full_row.get("running_config") or ""
        except Exception:
            pass

    results: List[Dict[str, Any]] = []
    controls_adoption = {
        "port_security": 0,
        "bpdu_guard": 0,
        "dhcp_snooping": 0,
        "storm_control": 0,
        "dot1x_nac": 0,
    }

    audited_scores: List[int] = []
    total_access_ports = 0
    total_exposed_ports = 0
    hardened_count = 0
    exposed_count = 0
    uncollected_count = 0

    for sw in switches:
        cfg_row = latest_by_dev.get(sw.get("id"))
        running_cfg = (
            (cfg_row.get("running_config") or cfg_row.get("config_text") or "")
            if cfg_row
            else None
        )
        collected_at = cfg_row.get("observed_at") or cfg_row.get("collected_at") if cfg_row else None

        ev = evaluate_switch_l2_config(sw, running_cfg, collected_at=collected_at)
        results.append(ev)

        if ev["status"] == "UNCOLLECTED":
            uncollected_count += 1
        else:
            audited_scores.append(ev["hardening_score"])
            total_access_ports += ev["total_access_ports"]
            total_exposed_ports += ev["exposed_access_ports"]
            if ev["status"] == "HARDENED":
                hardened_count += 1
            elif ev["status"] == "EXPOSED":
                exposed_count += 1
            for ctrl_key, passed in ev["controls"].items():
                if passed:
                    controls_adoption[ctrl_key] += 1

    # Tri : switches les plus exposés en premier (les non collectés en dernier)
    results.sort(
        key=lambda r: (
            1 if r["hardening_score"] is None else 0,
            r["hardening_score"] if r["hardening_score"] is not None else 999,
            -r["exposed_access_ports"],
            r["hostname"].lower(),
        )
    )

    avg_score = (
        int(round(sum(audited_scores) / len(audited_scores)))
        if audited_scores
        else None
    )

    return {
        "summary": {
            "switches_total": len(switches),
            "switches_audited": len(audited_scores),
            "switches_uncollected": uncollected_count,
            "avg_hardening_score": avg_score,
            "hardened_switches": hardened_count,
            "exposed_switches": exposed_count,
            "total_access_ports": total_access_ports,
            "exposed_access_ports": total_exposed_ports,
            "controls_adoption": controls_adoption,
        },
        "switches": results,
    }


# ---------------------------------------------------------------------------
# Partie C — Détection des Règles FortiGate Inutilisées (0-Hit & Obsolètes > 90j)
# ---------------------------------------------------------------------------

_STALE_POLICY_DAYS = 90
_FORTIGATE_HITCOUNT_CLI = "diagnose firewall iprope show 100004"
_FORTIGATE_HITCOUNT_API = "/api/v2/monitor/firewall/policy"


def _parse_last_used_dt(raw: Any) -> Optional[datetime]:
    """Parse un horodatage FortiOS `last_used` (epoch secondes ou ISO-8601) en datetime UTC."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        if raw <= 0:
            return None
        try:
            return datetime.fromtimestamp(float(raw), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(raw, str):
        text = raw.strip()
        if not text or text == "0":
            return None
        try:
            num = float(text)
            if num <= 0:
                return None
            return datetime.fromtimestamp(num, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            pass
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _generate_unused_cleanup_cli(policy_ids: List[Any]) -> str:
    """Génère l'extrait FortiOS CLI de désactivation prudente pour une liste d'IDs de règles."""
    if not policy_ids:
        return ""
    lines = ["config firewall policy"]
    for pid in policy_ids:
        lines.append(f"  edit {pid}")
        lines.append("    set status disable")
        lines.append("  next")
    lines.append("end")
    return "\n".join(lines)


def _extract_policy_stats_from_snapshot(snap: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    data = snap.get("data")
    if isinstance(data, str):
        data = _safe_json_loads(data, {})
    if not isinstance(data, dict):
        return None
    stats = data.get("policy_stats")
    if stats is None and isinstance(data.get("raw"), dict):
        stats = data["raw"].get("policy_stats")
    return stats if isinstance(stats, list) else None


def _extract_policy_stats_from_scan(scan: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    counts = _safe_json_loads(scan.get("counts"), {})
    if isinstance(counts.get("policy_stats"), list):
        return counts["policy_stats"]
    findings = _safe_json_loads(scan.get("findings"), [])
    extracted: List[Dict[str, Any]] = []
    for idx, f in enumerate(findings):
        if isinstance(f, dict) and f.get("hit_count") is not None:
            extracted.append({
                "policyid": f.get("policyid", f.get("policy_id", f.get("id", idx + 1))),
                "name": f.get("policy") or f.get("name"),
                "hit_count": f.get("hit_count"),
                "bytes": f.get("bytes", 0),
                "packets": f.get("packets", 0),
                "last_used": f.get("last_used"),
            })
    return extracted if extracted else None


def analyze_unused_policies(site_filter: Optional[str] = None) -> Dict[str, Any]:
    """Détecte les politiques FortiGate jamais utilisées (hit_count == 0) ou obsolètes (> 90 jours).

    Respecte strictement la NAICA Truth : si `policy_stats` n'a pas encore été collecté pour un site,
    retourne `evidence_state: "UNCOLLECTED"` et `status: "HIT_COUNTS_UNCOLLECTED"` sans jamais
    inventer de règles 0-hit, et fournit la commande FortiOS exacte de vérification.
    """
    now = datetime.now(timezone.utc)

    try:
        snapshots = db.list_fortigate_snapshots()
    except Exception:
        snapshots = []
    if site_filter:
        snapshots = [s for s in snapshots if _matches_site(s.get("site"), site_filter)]

    scans = _load_latest_fortigate_scans(site_filter=site_filter)

    # Indexation par site (clé normalisée -> {display_name, snapshots, scan})
    by_site: Dict[str, Dict[str, Any]] = {}

    def _slot(site_name: Optional[str]) -> Dict[str, Any]:
        label = (site_name or "Inconnu").strip() or "Inconnu"
        key = label.lower()
        if key not in by_site:
            by_site[key] = {"site": label, "snapshots": [], "scan": None}
        return by_site[key]

    for snap in snapshots:
        _slot(snap.get("site")).get("snapshots").append(snap)
    for scan in scans:
        _slot(scan.get("site"))["scan"] = scan

    site_reports: List[Dict[str, Any]] = []
    all_zero_hit: List[Dict[str, Any]] = []
    all_stale: List[Dict[str, Any]] = []

    sites_collected = 0
    sites_uncollected = 0
    total_policies_analyzed = 0
    total_zero_hit = 0
    total_stale = 0
    total_active = 0

    for _, bundle in sorted(by_site.items(), key=lambda kv: kv[0]):
        site = bundle["site"]
        site_snaps: List[Dict[str, Any]] = bundle["snapshots"]
        scan: Optional[Dict[str, Any]] = bundle["scan"]

        policy_stats: Optional[List[Dict[str, Any]]] = None
        collected_at: Optional[str] = None
        hostname: Optional[str] = None
        source = "fortigate_snapshots"

        for snap in site_snaps:
            hostname = hostname or snap.get("hostname")
            collected_at = collected_at or snap.get("collected_at")
            extracted = _extract_policy_stats_from_snapshot(snap)
            if extracted is not None:
                policy_stats = extracted
                hostname = snap.get("hostname") or hostname
                collected_at = snap.get("collected_at") or collected_at
                source = "fortigate_snapshots"
                break

        if policy_stats is None and scan is not None:
            extracted_scan = _extract_policy_stats_from_scan(scan)
            if extracted_scan is not None:
                policy_stats = extracted_scan
                collected_at = scan.get("scanned_at")
                source = "fortigate_scans"

        if policy_stats is None:
            sites_uncollected += 1
            known_policy_count = (
                int(scan.get("policy_count") or 0)
                if scan and scan.get("policy_count") is not None
                else None
            )
            site_reports.append({
                "site": site,
                "hostname": hostname,
                "collected_at": collected_at or (scan.get("scanned_at") if scan else None),
                "evidence_state": "UNCOLLECTED",
                "status": "HIT_COUNTS_UNCOLLECTED",
                "source": None,
                "total_policies": known_policy_count,
                "zero_hit_count": None,
                "stale_count": None,
                "active_count": None,
                "unused_pct": None,
                "zero_hit_policies": [],
                "stale_policies": [],
                "cleanup_cli": "",
                "verification_cli": _FORTIGATE_HITCOUNT_CLI,
                "verification_api": _FORTIGATE_HITCOUNT_API,
                "reason": (
                    "Compteurs hit_count non collectés pour ce site. "
                    "Relancer la collecte FortiOS monitor ou vérifier directement sur le pare-feu."
                ),
            })
            continue

        sites_collected += 1
        zero_hit_list: List[Dict[str, Any]] = []
        stale_list: List[Dict[str, Any]] = []
        valid_count = 0

        for raw_item in policy_stats:
            if not isinstance(raw_item, dict):
                continue
            pid = raw_item.get("policyid", raw_item.get("policy_id", raw_item.get("id")))
            if pid is None:
                continue
            valid_count += 1
            try:
                hit_count = int(raw_item.get("hit_count") or 0)
            except (TypeError, ValueError):
                hit_count = 0
            try:
                n_bytes = int(raw_item.get("bytes") or 0)
            except (TypeError, ValueError):
                n_bytes = 0
            try:
                n_packets = int(raw_item.get("packets") or 0)
            except (TypeError, ValueError):
                n_packets = 0

            last_used_dt = _parse_last_used_dt(raw_item.get("last_used"))
            days_since: Optional[int] = (
                max(0, int((now - last_used_dt).total_seconds() // 86400))
                if last_used_dt is not None
                else None
            )

            entry = {
                "site": site,
                "hostname": hostname,
                "policyid": pid,
                "name": raw_item.get("name") or f"Policy #{pid}",
                "hit_count": hit_count,
                "bytes": n_bytes,
                "packets": n_packets,
                "last_used": last_used_dt.isoformat() if last_used_dt is not None else None,
                "days_since_last_used": days_since,
            }

            if hit_count == 0:
                entry["classification"] = "ZERO_HIT"
                entry["disable_cli"] = _generate_unused_cleanup_cli([pid])
                zero_hit_list.append(entry)
                all_zero_hit.append(entry)
            elif days_since is not None and days_since > _STALE_POLICY_DAYS:
                entry["classification"] = "STALE"
                entry["disable_cli"] = _generate_unused_cleanup_cli([pid])
                stale_list.append(entry)
                all_stale.append(entry)

        zero_cnt = len(zero_hit_list)
        stale_cnt = len(stale_list)
        active_cnt = max(0, valid_count - zero_cnt - stale_cnt)
        unused_pct = round((zero_cnt / valid_count) * 100, 1) if valid_count > 0 else 0.0

        total_policies_analyzed += valid_count
        total_zero_hit += zero_cnt
        total_stale += stale_cnt
        total_active += active_cnt

        cleanup_ids = [p["policyid"] for p in zero_hit_list]
        cleanup_cli = _generate_unused_cleanup_cli(cleanup_ids)

        site_reports.append({
            "site": site,
            "hostname": hostname,
            "collected_at": collected_at,
            "evidence_state": "COLLECTED",
            "status": "NEEDS_CLEANUP" if (zero_cnt > 0 or stale_cnt > 0) else "CLEAN",
            "source": source,
            "total_policies": valid_count,
            "zero_hit_count": zero_cnt,
            "stale_count": stale_cnt,
            "active_count": active_cnt,
            "unused_pct": unused_pct,
            "zero_hit_policies": zero_hit_list,
            "stale_policies": stale_list,
            "cleanup_cli": cleanup_cli,
            "verification_cli": _FORTIGATE_HITCOUNT_CLI,
            "verification_api": _FORTIGATE_HITCOUNT_API,
            "reason": None,
        })

    # Tri : sites collectés avec le plus fort taux d'inutilisation en premier, non collectés ensuite
    site_reports.sort(
        key=lambda s: (
            1 if s["evidence_state"] != "COLLECTED" else 0,
            -(s["unused_pct"] or 0.0),
            s["site"].lower(),
        )
    )

    if sites_collected == 0:
        global_evidence = "UNCOLLECTED"
        global_status = "HIT_COUNTS_UNCOLLECTED"
        summary_zero: Optional[int] = None
        summary_stale: Optional[int] = None
        summary_active: Optional[int] = None
        summary_unused_pct: Optional[float] = None
    else:
        global_evidence = "PARTIAL" if sites_uncollected > 0 else "COLLECTED"
        global_status = "PARTIAL" if sites_uncollected > 0 else "ANALYZED"
        summary_zero = total_zero_hit
        summary_stale = total_stale
        summary_active = total_active
        summary_unused_pct = (
            round((total_zero_hit / total_policies_analyzed) * 100, 1)
            if total_policies_analyzed > 0
            else 0.0
        )

    return {
        "generated_at": now.isoformat(),
        "site_filter": site_filter,
        "stale_threshold_days": _STALE_POLICY_DAYS,
        "verification_cli": _FORTIGATE_HITCOUNT_CLI,
        "verification_api": _FORTIGATE_HITCOUNT_API,
        "summary": {
            "evidence_state": global_evidence,
            "status": global_status,
            "sites_total": len(site_reports),
            "sites_collected": sites_collected,
            "sites_uncollected": sites_uncollected,
            "total_policies_analyzed": total_policies_analyzed,
            "zero_hit_policies": summary_zero,
            "stale_policies": summary_stale,
            "active_policies": summary_active,
            "unused_pct": summary_unused_pct,
        },
        "sites": site_reports,
        "zero_hit_rules": all_zero_hit,
        "stale_rules": all_stale,
    }


# ---------------------------------------------------------------------------
# Point d'entrée principal
# ---------------------------------------------------------------------------

def build_security_hygiene_overview(site_filter: Optional[str] = None) -> Dict[str, Any]:
    """Construit la vue consolidée Module 5/7 : Hygiène FortiGate + Durcissement L2 + Règles Inutilisées."""
    fg = analyze_fortigate_hygiene(site_filter=site_filter)
    l2 = audit_l2_port_security(site_filter=site_filter)
    unused = analyze_unused_policies(site_filter=site_filter)

    fg_score = fg["summary"]["avg_hygiene_score"]
    l2_score = l2["summary"]["avg_hardening_score"]
    available_scores = [s for s in (fg_score, l2_score) if s is not None]
    global_score = (
        int(round(sum(available_scores) / len(available_scores)))
        if available_scores
        else None
    )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "site_filter": site_filter,
        "summary": {
            "global_security_score": global_score,
            "fortigate_avg_score": fg_score,
            "l2_avg_score": l2_score,
            "fortigate_sites_audited": fg["summary"]["sites_audited"],
            "fortigate_p1_tasks": fg["summary"]["p1_tasks"],
            "fortigate_p2_tasks": fg["summary"]["p2_tasks"],
            "fortigate_total_tasks": fg["summary"]["total_tasks"],
            "l2_switches_audited": l2["summary"]["switches_audited"],
            "l2_exposed_switches": l2["summary"]["exposed_switches"],
            "l2_exposed_access_ports": l2["summary"]["exposed_access_ports"],
        },
        "fortigate": fg,
        "l2_port_security": l2,
        "unused_policies": unused["summary"],
    }
