"""Moteur de détection de dérive de topologie (Topology Drift & Diff) pour NAICA.

Permet de :
- Figer un snapshot de l'état instantané du câblage et de la topologie L2 :
  liens physiques (CDP/LLDP), vitesses négociées, statuts de port, VLANs d'accès/trunks, et rôles STP Root.
- Calculer le différentiel exact (diff) entre deux snapshots temporels :
  liens ajoutés, liaisons rompues / disparues, dégradations de vitesse (ex. 1G -> 100M),
  changements de configuration VLAN, et usurpations / déplacements du Root Bridge Spanning-Tree.
- Évaluer un score global de stabilité (0-100%) et un niveau de sévérité (CRITICAL, WARNING, INFO).
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from naica.database import db
from naica.parsers import (
    device_id_short,
    normalize_ifname,
    parse_int_status,
    parse_trunks,
    parse_vlans,
)
from naica.topology import derive_graph, parsed_config

# ---------------------------------------------------------------------------
# Schéma SQLite pour l'historique des snapshots et rapports de dérive
# ---------------------------------------------------------------------------

CREATE_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS topology_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    snapshot_hash TEXT,
    is_reference INTEGER DEFAULT 0,
    data_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS topology_drift_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    previous_snapshot_id INTEGER,
    current_snapshot_id INTEGER,
    drift_score REAL NOT NULL,
    severity TEXT NOT NULL,
    report_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_topo_snap_created ON topology_snapshots(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_topo_drift_created ON topology_drift_reports(created_at DESC);
"""


def _ensure_schema(conn: sqlite3.Connection) -> None:
    """Crée les tables de stockage des snapshots et diffs si nécessaires."""
    conn.executescript(CREATE_TABLES_SQL)


# ---------------------------------------------------------------------------
# Normalisation et aides
# ---------------------------------------------------------------------------

_SPEED_RANKS: Dict[str, int] = {
    "10M": 10,
    "100M": 100,
    "1G": 1000,
    "2.5G": 2500,
    "5G": 5000,
    "10G": 10000,
    "25G": 25000,
    "40G": 40000,
    "100G": 100000,
}


def normalize_speed(speed: Optional[str]) -> Optional[str]:
    """Normalise une chaîne de vitesse de port en désignation canonique (10M, 100M, 1G, 10G...)."""
    if not speed:
        return None
    s = str(speed).strip().lower()
    if s.startswith("a-"):
        s = s[2:]
    if s in ("1000", "1000m", "1000mb/s", "1000mbps", "1g", "1gbps", "1000basetx", "1000base-t"):
        return "1G"
    if s in ("100", "100m", "100mb/s", "100mbps", "100basetx", "100base-tx"):
        return "100M"
    if s in ("10000", "10g", "10gbps", "10000m", "10000mbps", "10gbaset", "10gbase-sr", "10gbase-lr"):
        return "10G"
    if s in ("10", "10m", "10mb/s", "10mbps", "10baset"):
        return "10M"
    if s in ("2500", "2.5g", "2.5gbps"):
        return "2.5G"
    if s in ("5000", "5g", "5gbps"):
        return "5G"
    if s in ("25000", "25g", "25gbps"):
        return "25G"
    if s in ("40000", "40g", "40gbps"):
        return "40G"
    if s in ("100000", "100g", "100gbps"):
        return "100G"
    return speed.strip()


def speed_to_mbps(speed_str: Optional[str]) -> Optional[int]:
    """Convertit une vitesse normalisée en valeur numérique comparable (Mb/s)."""
    norm = normalize_speed(speed_str)
    if not norm:
        return None
    if norm in _SPEED_RANKS:
        return _SPEED_RANKS[norm]
    m = re.search(r"(\d+(?:\.\d+)?)", norm)
    if m:
        val = float(m.group(1))
        if "g" in norm.lower():
            return int(val * 1000)
        return int(val)
    return None


def infer_speed_from_port_name(port_name: str) -> Optional[str]:
    """Déduit la vitesse maximale nominale depuis le préfixe de port Cisco."""
    p = (port_name or "").strip()
    if re.match(r"^(?:Gi|GigabitEthernet)", p, re.I):
        return "1G"
    if re.match(r"^(?:Fa|FastEthernet)", p, re.I):
        return "100M"
    if re.match(r"^(?:Te|TenGigabitEthernet)", p, re.I):
        return "10G"
    if re.match(r"^(?:Tw|TwoGigabitEthernet)", p, re.I):
        return "2.5G"
    if re.match(r"^(?:Fo|FortyGigabitEthernet)", p, re.I):
        return "40G"
    if re.match(r"^(?:Hu|HundredGigE)", p, re.I):
        return "100G"
    if re.match(r"^(?:Et|Ethernet)", p, re.I):
        return "10M"
    return None


def canonical_link_key(link: Dict[str, Any]) -> Tuple[Tuple[str, str], Tuple[str, str]]:
    """Génère une clé canonique immuable pour un lien non-orienté (A:portA <-> B:portB)."""
    src_sw = (link.get("source_switch") or link.get("from") or "").strip()
    src_pt = normalize_ifname(link.get("source_port") or link.get("from_port") or "")
    tgt_sw = (link.get("target_switch") or link.get("to") or "").strip()
    tgt_pt = normalize_ifname(link.get("target_port") or link.get("to_port") or "")
    end1 = (src_sw, src_pt)
    end2 = (tgt_sw, tgt_pt)
    return (end1, end2) if end1 <= end2 else (end2, end1)


def canonical_link_id(link: Dict[str, Any]) -> str:
    (s1, p1), (s2, p2) = canonical_link_key(link)
    return f"{s1}:{p1}|{s2}:{p2}"


# ---------------------------------------------------------------------------
# Extraction de snapshot
# ---------------------------------------------------------------------------

def _get_connection(db_path: Optional[str] = None):
    if db_path:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        return conn
    return db.get_conn()


def take_topology_snapshot(db_path: Optional[str] = None, is_reference: bool = False, persist: bool = True) -> Dict[str, Any]:
    """Extrait l'état instantané complet de la topologie réseau et le sauvegarde.

    - ensemble des liens (switch source, port local, switch distant, port distant, vitesse, statut)
    - VLANs configurés par interface (accès et trunks)
    - rôles STP root observés par VLAN
    """
    now_iso = datetime.now(timezone.utc).isoformat()

    with _get_connection(db_path) as conn:
        if persist:
            _ensure_schema(conn)

        # Vérifier la présence des tables de base devices/configs
        tables = db.list_tables(conn)
        devices: List[Dict[str, Any]] = []
        configs: List[Dict[str, Any]] = []

        if "devices" in tables:
            devices = [dict(r) for r in conn.execute("SELECT * FROM devices").fetchall()]
        dev_map = {d["id"]: d.get("hostname", "") for d in devices}

        if "configs" in tables:
            if "devices" in tables:
                configs = [dict(r) for r in conn.execute("""
                    SELECT c.*, d.hostname, d.ip, d.site FROM configs c
                    INNER JOIN devices d ON c.device_id = d.id
                    INNER JOIN (
                        SELECT device_id, MAX(id) as max_id FROM configs GROUP BY device_id
                    ) m ON c.id = m.max_id
                """).fetchall()]
            else:
                configs = [dict(r) for r in conn.execute("""
                    SELECT c.* FROM configs c
                    INNER JOIN (
                        SELECT device_id, MAX(id) as max_id FROM configs GROUP BY device_id
                    ) m ON c.id = m.max_id
                """).fetchall()]
        for c in configs:
            if not c.get("hostname") and c.get("device_id") in dev_map:
                c["hostname"] = dev_map[c["device_id"]]

        # Dérivation du graphe L2
        graph = derive_graph(devices, configs)
        raw_links = graph.get("links", [])

        # Indexation des configs par device_id et hostname
        cfg_by_dev_id = {c["device_id"]: c for c in configs}
        cfg_by_host = {c.get("hostname", ""): c for c in configs}
        for d in devices:
            if d["id"] in cfg_by_dev_id and d.get("hostname"):
                cfg_by_host[d["hostname"]] = cfg_by_dev_id[d["id"]]

        # 1. Extraction des interfaces, statuts, vitesses et VLANs
        interface_states: Dict[str, Dict[str, Dict[str, Any]]] = {}
        vlans_by_interface: Dict[str, Dict[str, Any]] = {}
        stp_roots: Dict[str, Dict[str, Any]] = {}

        for d in devices:
            host = d["hostname"]
            cfg = cfg_by_host.get(host)
            interface_states[host] = {}
            if not cfg:
                continue

            parsed = parsed_config(cfg)
            extra = {}
            if cfg.get("extra_shows"):
                try:
                    extra = json.loads(cfg["extra_shows"]) if isinstance(cfg["extra_shows"], str) else cfg["extra_shows"]
                except Exception:
                    extra = {}

            # Status et vitesses depuis show interfaces status
            int_status_rows = parsed.get("int_status") or []
            for row in int_status_rows:
                port_norm = normalize_ifname(row.get("port", ""))
                raw_type = row.get("type", "")
                parts = raw_type.split()
                speed_token = parts[0] if parts else None
                speed_norm = normalize_speed(speed_token) or infer_speed_from_port_name(port_norm)

                interface_states[host][port_norm] = {
                    "status": row.get("status", "connected"),
                    "vlan": row.get("vlan"),
                    "speed": speed_norm,
                    "duplex": row.get("duplex"),
                    "name": row.get("name"),
                }

            # Trunks
            for trk in parsed.get("trunks") or []:
                port_norm = normalize_ifname(trk.get("port", ""))
                vlan_entry = vlans_by_interface.setdefault(f"{host}:{port_norm}", {})
                vlan_entry.update({
                    "switch": host,
                    "port": port_norm,
                    "mode": "trunk",
                    "native_vlan": trk.get("native_vlan", 1),
                    "allowed_vlans": trk.get("allowed_vlans", ""),
                    "status": trk.get("status", "trunking"),
                })
                if port_norm in interface_states[host]:
                    interface_states[host][port_norm]["mode"] = "trunk"
                    interface_states[host][port_norm]["vlan"] = "trunk"

            # Access VLANs
            for v_obj in parsed.get("vlans") or []:
                vid = v_obj.get("vlan_id") or v_obj.get("vlan")
                for p_raw in v_obj.get("port_list") or []:
                    port_norm = normalize_ifname(p_raw)
                    vlan_entry = vlans_by_interface.setdefault(f"{host}:{port_norm}", {})
                    vlan_entry.update({
                        "switch": host,
                        "port": port_norm,
                        "mode": "access",
                        "vlan": vid,
                    })
                    if port_norm in interface_states[host]:
                        interface_states[host][port_norm]["vlan"] = str(vid)
                        interface_states[host][port_norm]["mode"] = "access"

            # 2. Rôles STP Root observés
            show_stp_root = extra.get("show_stp_root") or ""
            show_stp = cfg.get("show_stp") or extra.get("show_stp") or ""

            # Extraction depuis show spanning-tree root (format standard IOS)
            if show_stp_root:
                for line in show_stp_root.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[0].upper().startswith("VLAN"):
                        vlan_name = parts[0].upper()
                        root_id = parts[2] if len(parts) > 2 else ""
                        cost_str = parts[3] if len(parts) > 3 else ""
                        cost = int(cost_str) if cost_str.isdigit() else None
                        is_this_root = (cost == 0)

                        if is_this_root or vlan_name not in stp_roots:
                            stp_roots[vlan_name] = {
                                "vlan": vlan_name,
                                "root_bridge": host if is_this_root else root_id,
                                "root_id": root_id,
                                "cost": cost,
                                "is_root": is_this_root,
                                "observed_by": host,
                            }

            # Extraction depuis show spanning-tree / "This bridge is the root"
            if show_stp:
                blocks = re.split(r"\n(?=VLAN\d+)", show_stp, flags=re.I)
                for blk in blocks:
                    m_vlan = re.search(r"VLAN(\d+)", blk, re.I)
                    if m_vlan:
                        vlan_name = f"VLAN{int(m_vlan.group(1)):04d}"
                        if "this bridge is the root" in blk.lower():
                            stp_roots[vlan_name] = {
                                "vlan": vlan_name,
                                "root_bridge": host,
                                "root_id": host,
                                "cost": 0,
                                "is_root": True,
                                "observed_by": host,
                            }

        # 3. Consolidation des liens L2 enrichis
        snapshot_links: List[Dict[str, Any]] = []
        for lk in raw_links:
            s_sw = lk.get("from", "")
            s_pt = normalize_ifname(lk.get("from_port", ""))
            t_sw = lk.get("to", "")
            t_pt = normalize_ifname(lk.get("to_port", ""))

            # Récupération état / vitesse / VLAN
            s_st = interface_states.get(s_sw, {}).get(s_pt, {})
            t_st = interface_states.get(t_sw, {}).get(t_pt, {})

            speed = s_st.get("speed") or t_st.get("speed") or infer_speed_from_port_name(s_pt) or infer_speed_from_port_name(t_pt) or "1G"
            status = s_st.get("status") or t_st.get("status") or "connected"

            s_vlan = s_st.get("vlan") or vlans_by_interface.get(f"{s_sw}:{s_pt}", {}).get("vlan")
            t_vlan = t_st.get("vlan") or vlans_by_interface.get(f"{t_sw}:{t_pt}", {}).get("vlan")
            vlan_summary = str(s_vlan) if s_vlan else (str(t_vlan) if t_vlan else None)

            c_key = canonical_link_key({"source_switch": s_sw, "source_port": s_pt, "target_switch": t_sw, "target_port": t_pt})
            c_id = f"{c_key[0][0]}:{c_key[0][1]}|{c_key[1][0]}:{c_key[1][1]}"

            snapshot_links.append({
                "id": c_id,
                "source_switch": c_key[0][0],
                "source_port": c_key[0][1],
                "target_switch": c_key[1][0],
                "target_port": c_key[1][1],
                "speed": normalize_speed(speed),
                "status": status,
                "vlan": vlan_summary,
                "evidence": lk.get("evidence"),
            })

        # Assemblage final du snapshot
        snapshot_dict: Dict[str, Any] = {
            "timestamp": now_iso,
            "is_reference": bool(is_reference),
            "links": snapshot_links,
            "vlans_by_interface": vlans_by_interface,
            "interfaces": interface_states,
            "stp_roots": stp_roots,
            "metadata": {
                "devices_total": len(devices),
                "links_total": len(snapshot_links),
                "stp_vlans_monitored": len(stp_roots),
            },
        }

        # Calcul d'un hash reproductible du contenu
        snap_json = json.dumps(snapshot_dict, sort_keys=True)
        snap_hash = hashlib.sha256(snap_json.encode("utf-8")).hexdigest()
        snapshot_dict["snapshot_hash"] = snap_hash

        if persist:
            # Sauvegarde en base
            cur = conn.execute(
                "INSERT INTO topology_snapshots (created_at, snapshot_hash, is_reference, data_json) VALUES (?, ?, ?, ?)",
                (now_iso, snap_hash, 1 if is_reference else 0, snap_json),
            )
            snapshot_dict["id"] = cur.lastrowid

        return snapshot_dict


# ---------------------------------------------------------------------------
# Moteur de différentiel (Diff)
# ---------------------------------------------------------------------------

def compute_topology_drift(previous_snapshot: Dict[str, Any], current_snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Compare deux instantanés de topologie et produit le rapport différentiel complet.

    Détecte :
      - added_links : nouvelles liaisons détectées
      - removed_links : liaisons déconnectées ou disparues
      - modified_links : variations de vitesse (dégradations 1G -> 100M) et de VLANs (accès / trunk)
      - stp_root_changes : déplacements inattendus ou usurpations du Root Bridge Spanning-Tree
      - drift_score : score de stabilité de 0 à 100%
      - severity : CRITICAL, WARNING, ou INFO
    """
    prev_raw_links = previous_snapshot.get("links") or []
    curr_raw_links = current_snapshot.get("links") or []

    prev_links: Dict[Tuple, Dict[str, Any]] = {canonical_link_key(l): l for l in prev_raw_links}
    curr_links: Dict[Tuple, Dict[str, Any]] = {canonical_link_key(l): l for l in curr_raw_links}

    added_links: List[Dict[str, Any]] = []
    removed_links: List[Dict[str, Any]] = []
    modified_links: List[Dict[str, Any]] = []
    stp_root_changes: List[Dict[str, Any]] = []

    # 1. Analyse des liens ajoutés
    for k, curr_l in curr_links.items():
        if k not in prev_links:
            # Lien apparu
            c_id = canonical_link_id(curr_l)
            s_sw = curr_l.get("source_switch") or curr_l.get("from")
            s_pt = curr_l.get("source_port") or curr_l.get("from_port")
            t_sw = curr_l.get("target_switch") or curr_l.get("to")
            t_pt = curr_l.get("target_port") or curr_l.get("to_port")
            added_links.append({
                "link_id": c_id,
                "source_switch": s_sw,
                "source_port": s_pt,
                "target_switch": t_sw,
                "target_port": t_pt,
                "speed": curr_l.get("speed"),
                "status": curr_l.get("status", "connected"),
                "vlan": curr_l.get("vlan"),
                "description": f"Nouvelle liaison détectée : {s_sw}:{s_pt} <-> {t_sw}:{t_pt} ({curr_l.get('speed') or 'vitesse inconnue'})",
            })
        else:
            # Vérifier si un lien précédemment inactif ou down est redevenu actif
            prev_l = prev_links[k]
            prev_st = prev_l.get("status", "connected").lower()
            curr_st = curr_l.get("status", "connected").lower()
            if prev_st in ("down", "notconnect", "disconnected") and curr_st in ("connected", "up"):
                c_id = canonical_link_id(curr_l)
                added_links.append({
                    "link_id": c_id,
                    "source_switch": curr_l.get("source_switch") or curr_l.get("from"),
                    "source_port": curr_l.get("source_port") or curr_l.get("from_port"),
                    "target_switch": curr_l.get("target_switch") or curr_l.get("to"),
                    "target_port": curr_l.get("target_port") or curr_l.get("to_port"),
                    "speed": curr_l.get("speed"),
                    "status": curr_st,
                    "description": f"Liaison reconnectée : {curr_l.get('source_switch')}:{curr_l.get('source_port')} <-> {curr_l.get('target_switch')}:{curr_l.get('target_port')}",
                })

    # 2. Analyse des liens supprimés / déconnectés
    for k, prev_l in prev_links.items():
        c_id = canonical_link_id(prev_l)
        s_sw = prev_l.get("source_switch") or prev_l.get("from")
        s_pt = normalize_ifname(prev_l.get("source_port") or prev_l.get("from_port") or "")
        t_sw = prev_l.get("target_switch") or prev_l.get("to")
        t_pt = normalize_ifname(prev_l.get("target_port") or prev_l.get("to_port") or "")

        if k not in curr_links:
            # Lien totalement absent du graphe courant
            removed_links.append({
                "link_id": c_id,
                "source_switch": s_sw,
                "source_port": s_pt,
                "target_switch": t_sw,
                "target_port": t_pt,
                "previous_speed": prev_l.get("speed"),
                "previous_status": prev_l.get("status", "connected"),
                "current_status": "disconnected",
                "description": f"Liaison déconnectée ou disparue : {s_sw}:{s_pt} <-> {t_sw}:{t_pt}",
            })
        else:
            # Lien présent mais passé en statut down / notconnect
            curr_l = curr_links[k]
            prev_st = prev_l.get("status", "connected").lower()
            curr_st = curr_l.get("status", "connected").lower()
            if prev_st in ("connected", "up") and curr_st in ("down", "notconnect", "disconnected", "err-disabled"):
                removed_links.append({
                    "link_id": c_id,
                    "source_switch": s_sw,
                    "source_port": s_pt,
                    "target_switch": t_sw,
                    "target_port": t_pt,
                    "previous_speed": prev_l.get("speed"),
                    "previous_status": prev_st,
                    "current_status": curr_st,
                    "description": f"Liaison passée hors service ({curr_st}) : {s_sw}:{s_pt} <-> {t_sw}:{t_pt}",
                })

    # 3. Analyse des liaisons modifiées (vitesse et VLANs)
    has_speed_degradation = False
    for k in (set(prev_links.keys()) & set(curr_links.keys())):
        prev_l = prev_links[k]
        curr_l = curr_links[k]
        c_id = canonical_link_id(curr_l)
        s_sw = curr_l.get("source_switch") or curr_l.get("from")
        s_pt = normalize_ifname(curr_l.get("source_port") or curr_l.get("from_port") or "")
        t_sw = curr_l.get("target_switch") or curr_l.get("to")
        t_pt = normalize_ifname(curr_l.get("target_port") or curr_l.get("to_port") or "")

        # A. Changement de vitesse
        prev_spd = normalize_speed(prev_l.get("speed"))
        curr_spd = normalize_speed(curr_l.get("speed"))
        if prev_spd and curr_spd and prev_spd != curr_spd:
            p_mbps = speed_to_mbps(prev_spd)
            c_mbps = speed_to_mbps(curr_spd)
            is_degraded = (p_mbps is not None and c_mbps is not None and c_mbps < p_mbps)
            if is_degraded:
                has_speed_degradation = True

            change_type = "speed_degradation" if is_degraded else "speed_change"
            desc = (
                f"Dégradation de vitesse de négociation ({prev_spd} -> {curr_spd}) sur {s_sw}:{s_pt} <-> {t_sw}:{t_pt}"
                if is_degraded else
                f"Changement de vitesse de liaison ({prev_spd} -> {curr_spd}) sur {s_sw}:{s_pt} <-> {t_sw}:{t_pt}"
            )
            modified_links.append({
                "link_id": c_id,
                "source_switch": s_sw,
                "source_port": s_pt,
                "target_switch": t_sw,
                "target_port": t_pt,
                "change_type": change_type,
                "previous_speed": prev_spd,
                "current_speed": curr_spd,
                "is_degradation": is_degraded,
                "description": desc,
            })

        # B. Changement de VLAN direct sur le lien
        prev_vlan = str(prev_l.get("vlan") or "") if prev_l.get("vlan") is not None else ""
        curr_vlan = str(curr_l.get("vlan") or "") if curr_l.get("vlan") is not None else ""
        if prev_vlan and curr_vlan and prev_vlan != curr_vlan:
            modified_links.append({
                "link_id": c_id,
                "source_switch": s_sw,
                "source_port": s_pt,
                "target_switch": t_sw,
                "target_port": t_pt,
                "change_type": "vlan_change",
                "previous_vlan": prev_vlan,
                "current_vlan": curr_vlan,
                "description": f"Changement de configuration VLAN ({prev_vlan} -> {curr_vlan}) sur la liaison {c_id}",
            })

    # C. Changement de VLAN sur les interfaces (accès / trunk)
    prev_v_ifaces = previous_snapshot.get("vlans_by_interface") or {}
    curr_v_ifaces = current_snapshot.get("vlans_by_interface") or {}
    all_iface_keys = set(prev_v_ifaces.keys()) | set(curr_v_ifaces.keys())

    # Éviter les doublons avec les liens déjà flagués
    seen_modified_ifaces = {(m.get("source_switch"), m.get("source_port")) for m in modified_links} | \
                           {(m.get("target_switch"), m.get("target_port")) for m in modified_links}

    for iface_key in all_iface_keys:
        p_info = prev_v_ifaces.get(iface_key) or {}
        c_info = curr_v_ifaces.get(iface_key) or {}
        if not p_info or not c_info:
            continue

        parts = iface_key.split(":")
        sw = parts[0]
        pt = parts[1] if len(parts) > 1 else ""

        if (sw, pt) in seen_modified_ifaces:
            continue

        p_mode = p_info.get("mode")
        c_mode = c_info.get("mode")
        p_val = p_info.get("vlan") if p_mode == "access" else p_info.get("allowed_vlans") or p_info.get("native_vlan")
        c_val = c_info.get("vlan") if c_mode == "access" else c_info.get("allowed_vlans") or c_info.get("native_vlan")

        if p_mode != c_mode or str(p_val) != str(c_val):
            desc = f"Changement de VLAN sur {sw} port {pt} : {p_mode} {p_val} -> {c_mode} {c_val}"
            modified_links.append({
                "switch": sw,
                "port": pt,
                "change_type": "vlan_change",
                "previous_mode": p_mode,
                "current_mode": c_mode,
                "previous_vlan": str(p_val),
                "current_vlan": str(c_val),
                "description": desc,
            })
            seen_modified_ifaces.add((sw, pt))

    # 4. Analyse des changements de Root Bridge Spanning-Tree (STP)
    prev_roots = previous_snapshot.get("stp_roots") or {}
    curr_roots = current_snapshot.get("stp_roots") or {}

    def _extract_root_name(val: Any) -> str:
        if isinstance(val, dict):
            return str(val.get("root_bridge") or val.get("root_id") or "")
        return str(val or "")

    for vlan, prev_val in prev_roots.items():
        if vlan in curr_roots:
            p_root = _extract_root_name(prev_val)
            c_root = _extract_root_name(curr_roots[vlan])
            if p_root and c_root and p_root != c_root:
                stp_root_changes.append({
                    "vlan": vlan,
                    "previous_root": p_root,
                    "current_root": c_root,
                    "is_usurped": True,
                    "description": (
                        f"Déplacement inattendu du Root Bridge STP pour le {vlan} : "
                        f"{p_root} -> {c_root} (risque de boucle ou de goulet d'étranglement)"
                    ),
                })

    # 5. Calcul du score de stabilité (0 - 100%)
    penalty = 0.0
    penalty += len(stp_root_changes) * 35.0   # Déplacement de Root STP : impact critique
    penalty += len(removed_links) * 20.0       # Rupture de liaison physique : haute sévérité
    if has_speed_degradation:
        penalty += 15.0                        # Dégradation de débit négocié
    penalty += len([m for m in modified_links if m.get("change_type") == "vlan_change"]) * 10.0
    penalty += len(added_links) * 5.0          # Changement additif de câblage

    drift_score = max(0.0, round(100.0 - penalty, 1))

    # 6. Évaluation du niveau de sévérité
    if stp_root_changes:
        severity = "CRITICAL"
    elif has_speed_degradation or len(removed_links) >= 2 or drift_score < 70.0:
        severity = "CRITICAL"
    elif removed_links or modified_links or added_links:
        severity = "WARNING"
    else:
        severity = "INFO"

    # 7. Génération des alertes structurées
    alerts: List[Dict[str, Any]] = []
    for stp in stp_root_changes:
        alerts.append({
            "severity": "CRITICAL",
            "type": "stp_root_usurped",
            "title": f"Root Bridge STP usurpé / déplacé ({stp['vlan']})",
            "description": stp["description"],
            "vlan": stp["vlan"],
            "previous_root": stp["previous_root"],
            "current_root": stp["current_root"],
        })

    for rem in removed_links:
        alerts.append({
            "severity": "WARNING",
            "type": "link_disconnected",
            "title": f"Liaison déconnectée : {rem['link_id']}",
            "description": rem["description"],
            "link_id": rem["link_id"],
        })

    for mod in modified_links:
        sev = "CRITICAL" if mod.get("is_degradation") else "WARNING"
        title_prefix = "Dégradation de débit" if mod.get("is_degradation") else "Configuration modifiée"
        alerts.append({
            "severity": sev,
            "type": mod.get("change_type", "link_modified"),
            "title": f"{title_prefix} ({mod.get('link_id') or mod.get('switch')})",
            "description": mod["description"],
        })

    for add in added_links:
        alerts.append({
            "severity": "INFO",
            "type": "link_added",
            "title": f"Nouvelle liaison détectée : {add['link_id']}",
            "description": add["description"],
            "link_id": add["link_id"],
        })

    return {
        "drift_score": drift_score,
        "severity": severity,
        "has_drift": bool(added_links or removed_links or modified_links or stp_root_changes),
        "added_links": added_links,
        "removed_links": removed_links,
        "modified_links": modified_links,
        "stp_root_changes": stp_root_changes,
        "alerts": alerts,
        "summary": {
            "total_added": len(added_links),
            "total_removed": len(removed_links),
            "total_modified": len(modified_links),
            "total_stp_root_changes": len(stp_root_changes),
        },
        "compared_at": datetime.now(timezone.utc).isoformat(),
        "previous_snapshot_timestamp": previous_snapshot.get("timestamp"),
        "current_snapshot_timestamp": current_snapshot.get("timestamp"),
    }


# ---------------------------------------------------------------------------
# Rapport de dérive actuel
# ---------------------------------------------------------------------------

def get_latest_drift_report(db_path: Optional[str] = None, persist: bool = True) -> Dict[str, Any]:
    """Calcule et retourne le rapport de dérive entre le point de référence (ou snapshot précédent) et l'état courant."""
    with _get_connection(db_path) as conn:
        if persist:
            _ensure_schema(conn)

        # Chercher les snapshots existants (compatible SQLite & PostgreSQL via pg_compat)
        rows = []
        try:
            if db.table_exists(conn, "topology_snapshots"):
                rows = conn.execute(
                    "SELECT id, is_reference, data_json, created_at FROM topology_snapshots ORDER BY id DESC"
                ).fetchall()
        except Exception:
            rows = []

        if not rows:
            # Aucun snapshot : on fige l'état actuel comme référence baseline
            ref_snap = take_topology_snapshot(db_path=db_path, is_reference=True, persist=persist)
            report = {
                "drift_score": 100.0,
                "severity": "INFO",
                "has_drift": False,
                "added_links": [],
                "removed_links": [],
                "modified_links": [],
                "stp_root_changes": [],
                "alerts": [],
                "summary": {
                    "total_added": 0,
                    "total_removed": 0,
                    "total_modified": 0,
                    "total_stp_root_changes": 0,
                },
                "previous_snapshot_timestamp": None,
                "current_snapshot_timestamp": ref_snap.get("timestamp"),
                "message": ("Point de référence initial créé avec succès. Topologie stable." if persist else
                            "Aucun point de référence figé : aucune dérive ne peut encore être mesurée."),
            }
            return report

        # Trouver le point de comparaison
        # Priorité : le snapshot de référence le plus récent, ou le deuxième plus récent
        ref_row = None
        for r in rows:
            if r["is_reference"]:
                ref_row = r
                break
        if not ref_row:
            ref_row = rows[-1]  # Le plus ancien si aucune référence explicite

        prev_snap = json.loads(ref_row["data_json"])

        # Prendre un snapshot frais de l'état présent
        curr_snap = take_topology_snapshot(db_path=db_path, is_reference=False, persist=persist)

        # Calculer le diff
        report = compute_topology_drift(prev_snap, curr_snap)
        report["reference_snapshot_id"] = ref_row["id"]
        report["current_snapshot_id"] = curr_snap.get("id")

        if persist:
            # Sauvegarder le rapport
            conn.execute(
                """INSERT INTO topology_drift_reports
                   (created_at, previous_snapshot_id, current_snapshot_id, drift_score, severity, report_json)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    report["compared_at"],
                    ref_row["id"],
                    curr_snap.get("id"),
                    report["drift_score"],
                    report["severity"],
                    json.dumps(report),
                ),
            )

        return report
