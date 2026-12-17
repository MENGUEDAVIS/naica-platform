"""
NAICA — Météo des liens WAN (supervision active).

Pings synthétiques depuis le backend (siège) vers les PE / IP publiques de chaque
accès opérateur (MTN / Orange) pour mesurer latence, gigue et perte.

Problème SD-WAN : sans contrainte de sortie, le système d'exploitation (ou le
pare-feu SD-WAN) choisit un underlay unique. Les deux cibles « MTN » et « Orange »
peuvent donc sortir par le **même** chemin → latences faussées / croisées.

Contre-mesures :
1. **Bind de source** (`source_ip` par lien ou `wan_probe.source_by_operator`) :
   si le serveur a 2 cartes / 2 sous-réseaux (un par underlay), le ping part
   explicitement par l'interface dédiée (`ping -S` / `ping -I` / icmplib source=).
2. **Traceroute court** : empreinte des premiers sauts pour **vérifier** quel
   opérateur le paquet traverse réellement (préfixes PE MTN/Orange connus).
3. Flag `path_mismatch` si l'opérateur observé ≠ opérateur déclaré.
"""

import json
import re
import platform
import statistics
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple

from naica.database import db

_RTT = re.compile(r"(?:time|temps)[=<]\s*(\d+(?:[.,]\d+)?)", re.I)
_HOP_IP = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")

# Seuils de qualité
LAT_WARN = 150.0   # ms
JIT_WARN = 30.0    # ms

# --------------------------------------------------------------------------
# Données de seed réseau : config/network_seed.yaml est la source prioritaire.
# La table wan_links (base de données) fait autorité au runtime.
# Aucun préfixe ou IP client n'est codé en dur dans le code applicatif.
# --------------------------------------------------------------------------
LEGACY_BOOTSTRAP_ONLY_WAN_LINKS: Dict[str, Dict[str, str]] = {}

LEGACY_BOOTSTRAP_ONLY_OPERATOR_PREFIXES: Dict[str, Tuple[str, ...]] = {}

# Alias de compatibilité
WAN_LINKS = LEGACY_BOOTSTRAP_ONLY_WAN_LINKS
OPERATOR_PREFIXES = LEGACY_BOOTSTRAP_ONLY_OPERATOR_PREFIXES


def _load_network_seed() -> Dict[str, Any]:
    """Charge config/network_seed.yaml si présent."""
    try:
        import yaml
        from config import paths
        seed_path = paths.config_dir() / "network_seed.yaml"
        if seed_path.exists():
            with open(seed_path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
    except Exception:
        pass
    return {}


# État de la sonde en arrière-plan (une seule à la fois)
_probe_lock = threading.Lock()
_probing = {"running": False, "started_at": None}


def is_probing() -> bool:
    return _probing["running"]


def _defaults_links() -> Dict[str, Dict[str, str]]:
    """Liens par défaut : network_seed.yaml > settings.yaml `wan_links` > LEGACY_BOOTSTRAP_ONLY_WAN_LINKS."""
    seed = _load_network_seed()
    seed_links = seed.get("wan_links")
    if isinstance(seed_links, dict) and seed_links:
        links = {k: dict(v) for k, v in seed_links.items()}
    else:
        links = {k: dict(v) for k, v in LEGACY_BOOTSTRAP_ONLY_WAN_LINKS.items()}

    try:
        from config.loader import load_settings
        override = load_settings().raw().get("wan_links") or {}
        for site, ops in override.items():
            if isinstance(ops, dict):
                links.setdefault(site, {}).update({k: str(v) for k, v in ops.items()})
    except Exception:
        pass
    return links


# --------------------------------------------------------------------------
# Liens WAN gérables depuis l'interface (ajout / édition / suppression)
# La base fait autorité une fois amorcée avec les valeurs par défaut : sans cela,
# une suppression serait annulée au prochain démarrage par les constantes du code.
# --------------------------------------------------------------------------

def _ensure_links_table() -> None:
    with db.get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS wan_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site TEXT NOT NULL,
                operator TEXT NOT NULL,
                target TEXT NOT NULL,
                source_ip TEXT,
                enabled INTEGER DEFAULT 1,
                updated_at TEXT
            )
            """
        )
        cols = db.table_columns(conn, "wan_links")
        if "source_ip" not in cols:
            conn.execute("ALTER TABLE wan_links ADD COLUMN source_ip TEXT")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_wan_links_uniq ON wan_links(site, operator)")


def _seed_links_if_empty() -> None:
    """Amorçage unique : recopie les liens par défaut en base pour les rendre éditables."""
    _ensure_links_table()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db.get_conn() as conn:
        if conn.execute("SELECT COUNT(*) AS c FROM wan_links").fetchone()["c"]:
            return
        for site, ops in _defaults_links().items():
            for operator, ip in (ops or {}).items():
                if ip:
                    conn.execute(
                        "INSERT INTO wan_links(site,operator,target,source_ip,enabled,updated_at) "
                        "VALUES(?,?,?,NULL,1,?) ON CONFLICT DO NOTHING",
                        (site, operator, str(ip), now),
                    )


def list_links() -> List[Dict[str, Any]]:
    """Tous les liens WAN configurés (source de vérité de la sonde)."""
    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT id, site, operator, target, source_ip, enabled, updated_at "
            "FROM wan_links ORDER BY site, operator"
        ).fetchall()
    return [{**dict(r), "enabled": bool(r["enabled"])} for r in rows]


def save_link(site: str, operator: str, target: str, enabled: bool = True,
              link_id: Optional[int] = None, source_ip: Optional[str] = None) -> int:
    """Crée ou met à jour un lien (site + opérateur unique).

    `source_ip` : IP locale de la carte réseau par laquelle forcer le ping
    (indispensable en dual-WAN / multi-homing pour éviter le balancement SD-WAN).
    """
    _ensure_links_table()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    src = (source_ip or "").strip() or None
    with db.get_conn() as conn:
        if link_id:
            conn.execute(
                "UPDATE wan_links SET site=?, operator=?, target=?, source_ip=?, enabled=?, updated_at=? WHERE id=?",
                (site, operator, target, src, 1 if enabled else 0, now, link_id),
            )
            return link_id
        conn.execute(
            """
            INSERT INTO wan_links(site,operator,target,source_ip,enabled,updated_at) VALUES(?,?,?,?,?,?)
            ON CONFLICT(site,operator) DO UPDATE SET
                target=excluded.target, source_ip=excluded.source_ip,
                enabled=excluded.enabled, updated_at=excluded.updated_at
            """,
            (site, operator, target, src, 1 if enabled else 0, now),
        )
        return conn.execute(
            "SELECT id FROM wan_links WHERE site=? AND operator=?", (site, operator)
        ).fetchone()["id"]


def delete_link(link_id: int) -> bool:
    _ensure_links_table()
    with db.get_conn() as conn:
        return conn.execute("DELETE FROM wan_links WHERE id=?", (link_id,)).rowcount > 0


def _wan_links() -> Dict[str, Dict[str, str]]:
    """Liens sondés : ceux activés en base (repli sur les défauts si base indisponible)."""
    out: Dict[str, Dict[str, str]] = {}
    try:
        for l in list_links():
            if l["enabled"] and l.get("target"):
                out.setdefault(l["site"], {})[l["operator"]] = l["target"]
    except Exception:
        pass
    return out or _defaults_links()


def _wan_probe_cfg() -> Dict[str, Any]:
    """Options de sonde (settings.yaml → wan_probe)."""
    try:
        from config.loader import load_settings
        return dict(load_settings().raw().get("wan_probe") or {})
    except Exception:
        return {}


def _source_for(operator: str, link_source: Optional[str] = None) -> Optional[str]:
    """IP source à binder : priorité lien, puis map globale opérateur."""
    if link_source and str(link_source).strip():
        return str(link_source).strip()
    cfg = _wan_probe_cfg()
    by_op = cfg.get("source_by_operator") or {}
    # match souple : "MTN" / "mtn" / "MTN Cameroun"
    op_l = (operator or "").lower()
    for k, v in by_op.items():
        if not k or not v:
            continue
        kl = str(k).lower()
        if kl in op_l or op_l in kl:
            return str(v).strip()
    return None


def _ensure_table() -> None:
    with db.get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS wan_probes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                probed_at TEXT NOT NULL,
                site TEXT NOT NULL,
                operator TEXT,
                target TEXT,
                latency_ms REAL,
                jitter_ms REAL,
                loss_pct REAL,
                status TEXT,
                up INTEGER
            )
            """
        )
        cols = db.table_columns(conn, "wan_probes")
        if "operator" not in cols:
            conn.execute("ALTER TABLE wan_probes ADD COLUMN operator TEXT")
        for col, typ in (
            ("source_ip", "TEXT"),
            ("path_hops", "TEXT"),
            ("path_fingerprint", "TEXT"),
            ("observed_operator", "TEXT"),
            ("path_mismatch", "INTEGER"),
            ("probe_source", "TEXT"),  # 'fortigate' | 'ping'
            ("iface", "TEXT"),         # port12 / wan1 côté Forti
            # Provenance du fournisseur (RC2 remédiation live) — migration ADDITIVE ; les lignes historiques restent
            # NULL (« inconnu »), jamais déduites rétroactivement.
            ("provider", "TEXT"),
            ("provider_source", "TEXT"),       # configured | collector | normalized_alias | heuristic | unknown
            ("provider_confidence", "REAL"),
        ):
            if col not in cols:
                try:
                    conn.execute(f"ALTER TABLE wan_probes ADD COLUMN {col} {typ}")
                except Exception:
                    pass
        try:
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_wan_site_op_probed ON wan_probes(site, operator, probed_at DESC, id DESC)"
            )
        except Exception:
            pass
        try:
            conn.execute("CREATE INDEX IF NOT EXISTS idx_wan_site ON wan_probes(site, id)")
        except Exception:
            pass
        try:
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_wan_src ON wan_probes(probe_source, site, operator, id)"
            )
        except Exception:
            pass


_WIN = platform.system().lower().startswith("win")


def _ping_icmplib(host: str, count: int, timeout_ms: int,
                  source_ip: Optional[str] = None) -> Dict[str, Any]:
    """Ping via icmplib (raw socket). En conteneur Linux, root a CAP_NET_RAW → pas besoin
    du binaire `ping` (absent des images slim). `source=` force la carte de sortie."""
    from icmplib import ping as _icmp
    kwargs: Dict[str, Any] = dict(
        count=count, interval=0.2, timeout=timeout_ms / 1000, privileged=True,
    )
    if source_ip:
        kwargs["source"] = source_ip
    h = _icmp(host, **kwargs)
    rec = h.packets_received
    return {"up": rec > 0, "loss_pct": round(h.packet_loss * 100, 1),
            "latency_ms": round(h.avg_rtt, 1) if rec else None,
            "jitter_ms": round(h.jitter, 1) if rec > 1 else 0.0, "samples": rec,
            "source_ip": source_ip}


def _ping_subprocess(host: str, count: int, timeout_ms: int,
                     source_ip: Optional[str] = None) -> Dict[str, Any]:
    """Ping via le binaire système. Windows: -S source ; Linux: -I source."""
    if _WIN:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms)]
        if source_ip:
            cmd += ["-S", source_ip]
        cmd.append(host)
    else:
        cmd = ["ping", "-c", str(count), "-W", str(max(1, timeout_ms // 1000))]
        if source_ip:
            cmd += ["-I", source_ip]
        cmd.append(host)
    out_proc = subprocess.run(cmd, capture_output=True,
                              timeout=count * (timeout_ms / 1000) + 5)
    out = (out_proc.stdout or b"").decode("cp850", errors="replace")
    rtts = [float(m.replace(",", ".")) for m in _RTT.findall(out)]
    received = len(rtts)
    loss = round(100 * (count - received) / count, 1) if count else 100.0
    avg = round(statistics.fmean(rtts), 1) if rtts else None
    jitter = (round(statistics.fmean([abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]), 1)
              if len(rtts) > 1 else 0.0)
    return {"up": received > 0, "loss_pct": loss, "latency_ms": avg, "jitter_ms": jitter,
            "samples": received, "source_ip": source_ip}


def _ping(host: str, count: int = 4, timeout_ms: int = 1000,
          source_ip: Optional[str] = None) -> Dict[str, Any]:
    """Windows : binaire ping (sans admin). Linux/conteneur : icmplib (raw socket)."""
    order = [_ping_subprocess, _ping_icmplib] if _WIN else [_ping_icmplib, _ping_subprocess]
    for fn in order:
        try:
            return fn(host, count, timeout_ms, source_ip)
        except Exception:
            continue
    return {"up": False, "loss_pct": 100.0, "latency_ms": None, "jitter_ms": 0.0,
            "samples": 0, "source_ip": source_ip}


def _traceroute(host: str, max_hops: int = 8, timeout_ms: int = 800) -> List[str]:
    """Traceroute court (IPs uniquement) pour empreinte de chemin underlay."""
    try:
        if _WIN:
            cmd = ["tracert", "-d", "-h", str(max_hops), "-w", str(timeout_ms), host]
        else:
            # traceroute peut manquer en conteneur slim → repli sur tracepath
            cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", "-q", "1", host]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max_hops * 2 + 8)
        text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except FileNotFoundError:
        if _WIN:
            return []
        try:
            proc = subprocess.run(
                ["tracepath", "-n", host], capture_output=True, text=True, timeout=20,
            )
            text = proc.stdout or ""
        except Exception:
            return []
    except Exception:
        return []

    hops: List[str] = []
    for line in text.splitlines():
        # ignore header lines
        if "tracing" in line.lower() or "traceroute" in line.lower():
            continue
        ips = _HOP_IP.findall(line)
        # take first IP on the hop line that is not the destination only... keep all unique order
        for ip in ips:
            if ip not in hops and not ip.startswith("127."):
                hops.append(ip)
                break
    return hops[:max_hops]


def _operator_from_hops(hops: List[str], target: str = "") -> Optional[str]:
    """Déduit l'opérateur à partir des sauts (préfixes PE connus + cible)."""
    # Cible elle-même
    for op, prefixes in OPERATOR_PREFIXES.items():
        if any(target.startswith(p) for p in prefixes):
            # la cible est un PE opérateur, mais le chemin peut différer :
            # on regarde d'abord les sauts intermédiaires
            break
    scores: Dict[str, int] = {op: 0 for op in OPERATOR_PREFIXES}
    for hop in hops:
        for op, prefixes in OPERATOR_PREFIXES.items():
            if any(hop.startswith(p) for p in prefixes):
                scores[op] += 1
    # Si aucun saut match, inférer depuis la cible
    if sum(scores.values()) == 0:
        for op, prefixes in OPERATOR_PREFIXES.items():
            if any(target.startswith(p) for p in prefixes):
                return op
        return None
    best = max(scores.items(), key=lambda kv: kv[1])
    return best[0] if best[1] > 0 else None


def _path_fingerprint(hops: List[str]) -> Optional[str]:
    """Signature courte : 1er hop public + dernier hop utile."""
    if not hops:
        return None
    public = [h for h in hops if not h.startswith(("10.", "192.168.", "172."))]
    if not public:
        public = hops
    if len(public) == 1:
        return public[0]
    return f"{public[0]}…{public[-1]}"


def _targets() -> List[Dict[str, Any]]:
    """Une cible par (site, opérateur) avec source_ip résolue."""
    out: List[Dict[str, Any]] = []
    try:
        links = list_links()
    except Exception:
        links = []
    if links:
        for l in links:
            if not l.get("enabled") or not l.get("target"):
                continue
            op = l["operator"]
            src = _source_for(op, l.get("source_ip"))
            out.append({
                "site": l["site"], "operator": op, "ip": str(l["target"]),
                "source_ip": src,
            })
        return out
    # repli constantes
    for site, ops in _defaults_links().items():
        for operator, ip in (ops or {}).items():
            if ip:
                out.append({
                    "site": site, "operator": operator, "ip": str(ip),
                    "source_ip": _source_for(operator),
                })
    return out


def _baseline(site: str, operator: str, n: int = 20) -> Optional[float]:
    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT latency_ms FROM wan_probes WHERE site=? AND operator=? AND up=1 AND latency_ms IS NOT NULL ORDER BY id DESC LIMIT ?",
            (site, operator, n),
        ).fetchall()
    vals = [r[0] for r in rows]
    return statistics.median(vals) if vals else None


def _status(r: Dict[str, Any]) -> str:
    if not r["up"]:
        return "down"
    if r["loss_pct"] > 0 or (r["latency_ms"] or 0) > LAT_WARN or r["jitter_ms"] > JIT_WARN:
        return "degraded"
    return "ok"


def _probe_one(t: Dict[str, Any], count: int, do_trace: bool = True) -> Dict[str, Any]:
    src = t.get("source_ip")
    r = _ping(t["ip"], count=count, source_ip=src)
    status = _status(r)
    base = _baseline(t["site"], t["operator"])
    # Bascule probable : lien up mais latence > 2× la médiane historique (et > 80 ms)
    failover = bool(r["up"] and base and r["latency_ms"] and r["latency_ms"] > max(80.0, base * 2))

    hops: List[str] = []
    observed: Optional[str] = None
    fingerprint: Optional[str] = None
    mismatch = False
    if do_trace and r.get("up"):
        hops = _traceroute(t["ip"])
        fingerprint = _path_fingerprint(hops)
        observed = _operator_from_hops(hops, t["ip"])
        if observed and t.get("operator"):
            # mismatch si l'opérateur déclaré n'est pas celui vu sur le chemin
            declared = (t["operator"] or "").lower()
            obs = observed.lower()
            mismatch = obs not in declared and declared not in obs

    return {
        "site": t["site"], "operator": t["operator"], "target": t["ip"],
        "status": status, "failover": failover, "baseline_ms": base,
        "source_ip": src or r.get("source_ip"),
        "path_hops": hops,
        "path_fingerprint": fingerprint,
        "observed_operator": observed,
        "path_mismatch": mismatch,
        **{k: v for k, v in r.items() if k != "source_ip"},
    }


def _shape(links: List[Dict[str, Any]], now: Optional[str], probing: bool) -> Dict[str, Any]:
    """Groupe les liens par site et calcule l'état du site (dual-WAN)."""
    by_site: Dict[str, List[Dict[str, Any]]] = {}
    for l in links:
        by_site.setdefault(l["site"], []).append(l)
    sites = []
    for site in sorted(by_site):
        ls = sorted(by_site[site], key=lambda x: x.get("operator") or "")
        up = [l for l in ls if l["status"] != "down"]
        if not up:
            st = "down"          # site isolé : tous les liens HS
        elif any(l["status"] in ("down", "degraded") for l in ls):
            st = "degraded"      # au moins un lien HS/dégradé (site tient sur l'autre)
        else:
            st = "ok"
        sites.append({"site": site, "status": st, "links": ls})
    summary = {
        "links_ok": sum(1 for l in links if l["status"] == "ok"),
        "links_degraded": sum(1 for l in links if l["status"] == "degraded"),
        "links_down": sum(1 for l in links if l["status"] == "down"),
        "sites_isolated": sum(1 for s in sites if s["status"] == "down"),
        "failover": sum(1 for l in links if l.get("failover")),
        "path_mismatch": sum(1 for l in links if l.get("path_mismatch")),
        "sourced": sum(1 for l in links if l.get("source_ip")),
    }
    # Avertissement SD-WAN si aucune source bindée et mismatches observés
    cfg = _wan_probe_cfg()
    warn = None
    if summary["path_mismatch"] > 0:
        warn = (
            "Chemin observé (traceroute) différent de l'opérateur déclaré sur "
            f"{summary['path_mismatch']} lien(s) — probable balancement SD-WAN. "
            "Configurez une IP source par carte (source_ip / wan_probe.source_by_operator)."
        )
    elif summary["sourced"] == 0 and links:
        warn = (
            "Sondes sans bind d'interface : le SD-WAN peut faire sortir MTN et Orange "
            "par le même underlay. Renseignez source_ip (2 cartes réseau) pour des mesures fiables."
        )
    return {
        "generated_at": now, "sites": sites, "summary": summary, "probing": probing,
        "sdwan_warning": warn,
        "probe_options": {
            "traceroute": bool(cfg.get("traceroute", True)),
            "source_by_operator": cfg.get("source_by_operator") or {},
        },
    }


def _fortigate_enrichment() -> Dict[str, Any]:
    """Lit l'état WAN depuis **tous** les FortiGate (parallèle) — source de vérité underlay."""
    out: Dict[str, Any] = {"available": False, "sites": {}, "errors": [], "note": None}
    try:
        from config.loader import get_all_devices, load_settings
        from naica.collect.fortigate_api import fetch_wan_snapshot, FortiGateError
        cfg = load_settings().raw().get("fortigate", {})
        if not cfg.get("enabled", True):
            out["note"] = "Intégration FortiGate désactivée (fortigate.enabled=false)."
            return out
        from naica.collect.fortigate_api import collection_available
        if not collection_available():
            # Garde lecture seule : pas de jeton -> aucune requête FortiGate ; la sonde retombe sur l'ICMP approuvé.
            out["note"] = "FortiGate ignoré (jeton lecture seule absent ; mot de passe non autorisé) — repli ICMP."
            return out
        fws = [d for d in get_all_devices() if (d.get("role") or "") == "firewall" and d.get("ip")]
        fws.sort(key=lambda d: (0 if "bonab" in (d.get("site") or "").lower() else 1, d.get("site") or ""))
        max_fw = int((_wan_probe_cfg().get("fortigate_max") or 16))
        workers = int((_wan_probe_cfg().get("fortigate_workers") or 8))
        fws = fws[:max_fw]

        def _one(d: Dict[str, Any]) -> Tuple[str, Optional[Dict[str, Any]], Optional[str]]:
            site = d.get("site") or d.get("hostname") or d["ip"]
            try:
                snap = fetch_wan_snapshot(d["ip"], read_only=True)
                snap["site"] = site
                snap["hostname"] = d.get("hostname")
                snap["ip"] = d["ip"]
                return site, snap, None
            except FortiGateError as e:
                return site, None, f"{site} ({d['ip']}): {e}"
            except Exception as e:
                return site, None, f"{site} ({d['ip']}): {e}"

        if not fws:
            out["note"] = "Aucun équipement role=firewall dans l'inventaire."
            return out

        with ThreadPoolExecutor(max_workers=min(workers, len(fws))) as ex:
            for site, snap, err in ex.map(_one, fws):
                if snap is not None:
                    out["sites"][site] = snap
                    out["available"] = True
                if err:
                    out["errors"].append(err)

        n_ok = len(out["sites"])
        n_err = len(out["errors"])
        if not out["available"] and out["errors"]:
            out["note"] = (
                "API FortiGate : authentification refusée ou injoignable. "
                "Vérifier vault fortigate_pass / jeton API / trusted hosts."
            )
        elif out["available"]:
            out["note"] = (
                f"Latences underlay FortiGate SD-WAN : {n_ok} site(s) OK"
                + (f", {n_err} en erreur." if n_err else ".")
            )
    except Exception as e:
        out["errors"].append(str(e))
        out["note"] = f"Enrichissement FortiGate indisponible : {e}"
    return out


def _forti_links_from_enrichment(fg: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Convertit les health-checks SD-WAN Forti en liens météo (site × opérateur)."""
    links: List[Dict[str, Any]] = []
    for site, snap in (fg.get("sites") or {}).items():
        # Map interface → IP publique (uplinks)
        iface_ip = {}
        for u in snap.get("wan_uplinks") or []:
            if u.get("name"):
                iface_ip[u["name"]] = u.get("ip")
        for sl in snap.get("sdwan_links") or []:
            op = sl.get("operator")
            if not op:
                # ignorer tunnels IPsec sans opérateur pour la météo ISP
                continue
            st = sl.get("status") or "unknown"
            if st == "ok":
                status = "ok"
            elif st == "degraded":
                status = "degraded"
            else:
                status = "down"
            lat = sl.get("latency_ms")
            loss = sl.get("loss_pct") if sl.get("loss_pct") is not None else 0.0
            jit = sl.get("jitter_ms") if sl.get("jitter_ms") is not None else 0.0
            up = status != "down"
            # seuils qualité
            if up and (loss > 0 or (lat or 0) > LAT_WARN or (jit or 0) > JIT_WARN):
                status = "degraded"
            iface = sl.get("interface") or ""
            links.append({
                "site": site,
                "operator": op,
                "target": iface_ip.get(iface) or sl.get("gateway") or iface,
                "iface": iface,
                "status": status,
                "up": up,
                "latency_ms": lat,
                "jitter_ms": jit,
                "loss_pct": loss if loss is not None else 0.0,
                "failover": False,
                "baseline_ms": None,
                "probe_source": "fortigate",
                # `operator` vient de fortigate_api._guess_operator (nom d'interface / ISP1-ISP2 / préfixe IP) :
                # une INFÉRENCE, pas une identité confirmée.
                "provider_source": "heuristic",
                "path_mismatch": False,
                "path_hops": [],
                "path_fingerprint": None,
                "observed_operator": op,
                "source_ip": None,
                "hostname_fgt": snap.get("hostname"),
            })
    return links


# Confiance par source de fournisseur (même hiérarchie que naica.operational.wan.PROVIDER_CONFIDENCE).
# SÉMANTIQUE : « configured » = l'étiquette du fournisseur vient d'une déclaration (table `wan_links`) ; elle dit QUI a été
# déclaré pour cette cible, pas que le chemin mesuré traverse réellement ce fournisseur (aucune observation en direct).
_PROVIDER_CONF = {"configured": 1.0, "collector": 0.9, "normalized_alias": 0.7, "heuristic": 0.5, "unknown": 0.0}


def _provider_provenance(r: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[float]]:
    """(provider, provider_source, provider_confidence) à persister. Sans source déclarée : NULL (jamais inventé)."""
    src = r.get("provider_source")
    if src not in _PROVIDER_CONF:
        return (r.get("provider") or None), None, None
    conf = r.get("provider_confidence")
    return (r.get("provider") or r.get("operator")), src, (conf if conf is not None else _PROVIDER_CONF[src])


def _insert_probe_rows(conn, now: str, results: List[Dict[str, Any]], probe_source: str) -> None:
    for r in results:
        hops_json = json.dumps(r.get("path_hops") or [], ensure_ascii=False)
        prov, prov_src, prov_conf = _provider_provenance(r)
        conn.execute(
            "INSERT INTO wan_probes(probed_at,site,operator,target,latency_ms,jitter_ms,"
            "loss_pct,status,up,source_ip,path_hops,path_fingerprint,observed_operator,"
            "path_mismatch,probe_source,iface,provider,provider_source,provider_confidence) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                now, r["site"], r.get("operator"), r.get("target"),
                r.get("latency_ms"), r.get("jitter_ms"), r.get("loss_pct"),
                r.get("status"), 1 if r.get("up") else 0,
                r.get("source_ip"), hops_json, r.get("path_fingerprint"),
                r.get("observed_operator"), 1 if r.get("path_mismatch") else 0,
                probe_source, r.get("iface"), prov, prov_src, prov_conf,
            ),
        )


def probe_sites(count: int = 4) -> Dict[str, Any]:
    """Sonde WAN : **priorité FortiGate SD-WAN**, ping ICMP uniquement en secours.

    Les latences affichées viennent des health-checks underlay (MTN/Orange) sur chaque FGT.
    Le ping PE depuis le LAN reste optionnel (souvent faussé par le SD-WAN).
    """
    _ensure_table()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cfg = _wan_probe_cfg()
    use_forti = bool(cfg.get("fortigate_enrich", True))
    # Par défaut on NE fait plus le ping massif (bruit SD-WAN) sauf forcé
    use_ping = bool(cfg.get("icmp_fallback", False)) or bool(cfg.get("icmp_always", False))

    fg: Dict[str, Any] = {"available": False, "sites": {}, "errors": [], "note": None}
    forti_links: List[Dict[str, Any]] = []
    if use_forti:
        try:
            fg = _fortigate_enrichment()
            _fg_cache["at"] = __import__("time").time()
            _fg_cache["data"] = fg
            forti_links = _forti_links_from_enrichment(fg)
        except Exception as e:
            fg = {"available": False, "errors": [str(e)], "sites": {}, "note": str(e)}

    ping_links: List[Dict[str, Any]] = []
    # Repli ICMP PAR LIEN (RC2 D2) : chaque lien déclaré sans observation FortiGate valide reçoit son propre repli ICMP
    # approuvé ; un FortiGate qui répond ailleurs ne le supprime JAMAIS. `icmp_always` force l'ICMP même pour les liens
    # couverts ; `icmp_fallback_per_link: false` désactive explicitement tout repli.
    fallback_on = bool(cfg.get("icmp_fallback_per_link", True))
    targets = _targets() if (fallback_on or use_ping) else []
    if not use_ping:
        covered = {(l["site"], l["operator"]) for l in forti_links}
        targets = [t for t in targets if (t["site"], t["operator"]) not in covered]
    do_trace = bool(cfg.get("traceroute", False))  # traceroute off par défaut (lent, peu utile)
    if targets:
        with ThreadPoolExecutor(max_workers=min(16, len(targets))) as ex:
            ping_links = list(ex.map(lambda t: _probe_one(t, count, do_trace), targets))
        for r in ping_links:
            r["probe_source"] = "ping"
            r["provider_source"] = "configured"  # cible issue de la table déclarée `wan_links`
            r["probed_at"] = now

    with db.get_conn() as conn:
        if forti_links:
            for r in forti_links:
                r["probed_at"] = now
            _insert_probe_rows(conn, now, forti_links, "fortigate")
        if ping_links:
            _insert_probe_rows(conn, now, ping_links, "ping")

    # Affichage : Forti d'abord, ping seulement pour trous
    display: Dict[tuple, Dict[str, Any]] = {}
    for r in ping_links:
        display[(r["site"], r["operator"])] = r
    for r in forti_links:  # écrase le ping
        display[(r["site"], r["operator"])] = r
    results = list(display.values())

    shaped = _shape(results, now, probing=False)
    shaped["fortigate"] = fg
    shaped["metric_source"] = ("mixed" if (forti_links and ping_links) else "fortigate" if forti_links
                               else "ping" if ping_links else "none")
    shaped["sdwan_warning"] = None if forti_links else shaped.get("sdwan_warning")
    if forti_links:
        shaped["note"] = (
            f"Latences FortiGate SD-WAN ({len(forti_links)} lien(s) ISP). "
            + (f"{len(ping_links)} repli ping." if ping_links else "Pas de ping PE.")
        )
    return shaped


def probe_async(count: int = 4) -> Dict[str, Any]:
    """Lance une sonde en arrière-plan (retour immédiat). Le front rafraîchit /wan/weather."""
    with _probe_lock:
        if _probing["running"]:
            return {"ok": True, "running": True, "message": "Sonde déjà en cours."}
        _probing["running"] = True
        _probing["started_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _run():
        try:
            probe_sites(count)
        except Exception as e:
            print(f"[WAN] probe error: {e}")
        finally:
            _probing["running"] = False

    threading.Thread(target=_run, daemon=True).start()
    return {"ok": True, "running": True, "message": "Sonde lancée."}


_wan_probes_cols_cache: Dict[str, set] = {}


def _latest_probe_rows(fortigate_only: bool = False, conn: Optional[Any] = None, source: Optional[str] = None):
    """Dernière mesure par (site, opérateur) — « dernière » = la plus récente par `probed_at` (puis `id`).

    RÈGLE (RC2 remédiation live) : la source (FortiGate, ICMP…) ne surclasse JAMAIS une observation plus récente
    parce qu'elle est plus riche. Qualité de preuve et récence sont deux faits distincts. Une date inconnue
    (NULL / vide) classe l'observation en dernier. `source` ('fortigate' | 'ping') restreint la recherche à une
    source (preuves parallèles) ; `fortigate_only=True` est l'ancien alias de source='fortigate'."""
    if fortigate_only and source is None:
        source = "fortigate"

    def _query(c):
        cols = db.table_columns(c, "wan_probes")
        if not cols:
            return []  # Schema creation belongs to startup/acquisition, never reads.
        has_src = "probe_source" in cols
        src_sql, params = "", []
        if source is not None:
            if not has_src:
                if source == "fortigate":
                    return []        # schéma ancien : aucune mesure FortiGate historisée
            else:
                src_sql = (" AND (probe_source = ? OR probe_source IS NULL)" if source == "ping"
                           else " AND probe_source = ?")
                params.append(source)
        if db.is_pg_conn(c):
            indexes = {
                r[0] for r in c.execute(
                    "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'wan_probes'"
                ).fetchall()
            }
        else:
            indexes = {r[1] for r in c.execute("PRAGMA index_list(wan_probes)")}
        if "idx_wan_site_op_probed" not in indexes:
            # Legacy/unmigrated database: never turn top-1 seeks into one full
            # scan per link. Read without repairing the schema on the GET path.
            return c.execute(f"""WITH ranked AS (
                SELECT id, ROW_NUMBER() OVER (
                    PARTITION BY site,operator
                    ORDER BY (probed_at IS NULL OR probed_at='') ASC,probed_at DESC,id DESC
                ) rn FROM wan_probes WHERE operator IS NOT NULL{src_sql}
            ) SELECT w.* FROM wan_probes w JOIN ranked r ON w.id=r.id AND r.rn=1
              ORDER BY w.site,w.operator""", params).fetchall()
        # Enumerate link keys once, then perform one indexed top-1 lookup per link.
        # Ranking every raw row (ROW_NUMBER) cost 15s at 500k observations in R4.
        # SQLite DESC already places nonempty timestamps before '' and NULL;
        # preserve the historical timestamp/id ordering without an indexed-sort blocker.
        sql = f"""
            WITH links AS (
                SELECT site, operator
                FROM wan_probes
                WHERE operator IS NOT NULL{src_sql}
                GROUP BY site, operator
            )
            SELECT w.* FROM links l
            JOIN wan_probes w ON w.id = (
                SELECT id FROM wan_probes
                WHERE site IS l.site AND operator = l.operator{src_sql}
                ORDER BY probed_at DESC, id DESC LIMIT 1
            )
            ORDER BY w.site, w.operator
        """
        return c.execute(sql, params + params).fetchall()

    if conn is not None:
        return _query(conn)
    with db.get_conn() as c:
        return _query(c)


def _compact_obs(row: Optional[Any]) -> Optional[Dict[str, Any]]:
    """Observation parallèle compacte (preuve, pas « dernier état »)."""
    if row is None:
        return None
    d = dict(row)
    return {"id": d.get("id"), "observed_at": d.get("probed_at"), "status": d.get("status"),
            "latency_ms": d.get("latency_ms"), "loss_pct": d.get("loss_pct"),
            "probe_source": d.get("probe_source") or "ping", "iface": d.get("iface")}


# Qualité de preuve (distincte de la récence) : une mesure FortiGate SD-WAN décrit l'underlay vu par le pare-feu ;
# un ICMP serveur→cible décrit l'accessibilité depuis NAICA.
EVIDENCE_QUALITY = {"fortigate": "device_reported_sdwan", "ping": "server_icmp_reachability"}


def latest_weather() -> Dict[str, Any]:
    """Dernier état connu par lien = observation la PLUS RÉCENTE (`observed_at`), quelle que soit sa source.

    Lecture SQLite (pas d'I/O live) ; les appels API FortiGate sont réservés au job / POST /wan/probe.
    Chaque lien expose `status`, `observed_at`, `probe_source`, `evidence_quality` et, en parallèle (jamais
    présentées comme « dernier »), `latest_fortigate_observation` / `latest_icmp_observation`.
    """
    empty_summary = {
        "links_ok": 0, "links_degraded": 0, "links_down": 0,
        "sites_isolated": 0, "failover": 0,
    }
    try:
        rows = _latest_probe_rows()
        with db.get_conn() as _c:
            fg_rows = {(r['site'], r['operator']): r for r in _latest_probe_rows(source='fortigate', conn=_c)}
            icmp_rows = {(r['site'], r['operator']): r for r in _latest_probe_rows(source='ping', conn=_c)}
    except Exception as e:
        return {
            "generated_at": None,
            "sites": [],
            "summary": empty_summary,
            "probing": _probing["running"],
            "metric_source": "none",
            "error": f"Lecture wan_probes : {e}",
            "fortigate": _fortigate_memory_only(),
            "sdwan_warning": None,
        }
    if not rows:
        return {
            "generated_at": None,
            "sites": [],
            "summary": empty_summary,
            "probing": False,
            "metric_source": "none",
            "data_state": "NO_OBSERVATION",
            "note": "Aucune mesure WAN enregistrée.",
            "fortigate": _fortigate_memory_only(),
            "sdwan_warning": None,
        }
    links = []
    for r in rows:
        d = dict(r)
        d["up"] = bool(d.get("up"))
        d["failover"] = False
        d["path_mismatch"] = bool(d.get("path_mismatch"))
        d["probe_source"] = d.get("probe_source") or "ping"
        d["observed_at"] = d.get("probed_at")
        d["evidence_quality"] = EVIDENCE_QUALITY.get(d["probe_source"], "unknown")
        # provenance du fournisseur : absente des lignes historiques -> « unknown » (jamais déduite rétroactivement)
        d["provider"] = d.get("provider") or None
        d["provider_source"] = d.get("provider_source") or "unknown"
        d["provider_confidence"] = d.get("provider_confidence") if d.get("provider_confidence") is not None else 0.0
        key = (d.get("site"), d.get("operator"))
        d["latest_fortigate_observation"] = _compact_obs(fg_rows.get(key))
        d["latest_icmp_observation"] = _compact_obs(icmp_rows.get(key))
        if not d.get("status"):
            d["status"] = "ok" if d["up"] else "down"
        try:
            d["path_hops"] = json.loads(d["path_hops"]) if d.get("path_hops") else []
        except Exception:
            d["path_hops"] = []
        for k in ("latency_ms", "jitter_ms", "loss_pct", "baseline_ms"):
            v = d.get(k)
            if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
                d[k] = None
        links.append(d)
    stamps = [l["probed_at"] for l in links if l.get("probed_at")]
    now = max(stamps) if stamps else None      # horodatage de la mesure la plus récente, pas d'une ligne arbitraire
    shaped = _shape(links, now, _probing["running"])
    srcs = {l["probe_source"] for l in links}
    shaped["metric_source"] = srcs.pop() if len(srcs) == 1 else "mixed"
    shaped["note"] = (f"Dernière observation par lien ({len(links)} lien(s)) ; source la plus récente affichée, "
                      f"sans priorité à la source.")
    shaped["fortigate"] = _fortigate_memory_only()
    # Plus d'alerte SD-WAN liée au ping
    shaped["sdwan_warning"] = None
    return shaped


_fg_cache: Dict[str, Any] = {"at": 0.0, "data": None}


def _fortigate_memory_only() -> Dict[str, Any]:
    """Dernier snapshot Forti en mémoire (rempli par probe_sites), sans réseau."""
    data = _fg_cache.get("data")
    if data is not None:
        return data
    return {
        "available": False,
        "sites": {},
        "errors": [],
        "note": "Snapshot FortiGate non encore chargé — lancé par la sonde périodique ou « Sonder maintenant ».",
    }


def _fortigate_cached(ttl: int = 90, allow_fetch: bool = True) -> Dict[str, Any]:
    """Cache mémoire Forti. `allow_fetch=False` = lecture seule (chemin UI)."""
    import time
    now = time.time()
    if _fg_cache["data"] is not None and (now - _fg_cache["at"]) < ttl:
        return _fg_cache["data"]
    if not allow_fetch:
        return _fortigate_memory_only()
    data = _fortigate_enrichment()
    _fg_cache["at"] = now
    _fg_cache["data"] = data
    return data


def history(site: str, limit: int = 60) -> List[Dict[str, Any]]:
    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT probed_at, latency_ms, jitter_ms, loss_pct, status FROM wan_probes WHERE site=? ORDER BY id DESC LIMIT ?",
            (site, limit),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]


def history_series_all(limit: int = 40) -> Dict[str, Any]:
    """Séries FortiGate uniquement — alimente les courbes des cartes météo."""
    with db.get_conn() as conn:
        cols = db.table_columns(conn, "wan_probes")
        if "probe_source" in cols:
            rows = conn.execute(
                "SELECT DISTINCT site FROM wan_probes "
                "WHERE operator IS NOT NULL AND COALESCE(probe_source,'ping')='fortigate'"
            ).fetchall()
        else:
            rows = []
    sites = sorted({r["site"] for r in rows})
    return {"sites": {s: history_series(s, limit) for s in sites}}


def history_series(site: str, limit: int = 120) -> Dict[str, Any]:
    """Séries temporelles par opérateur — **FortiGate uniquement** (plus de repli ping)."""
    with db.get_conn() as conn:
        cols = db.table_columns(conn, "wan_probes")
        lim = max(limit * 6, 80)
        rows = []
        if "probe_source" in cols:
            rows = conn.execute(
                "SELECT probed_at, operator, latency_ms, jitter_ms, loss_pct, up, probe_source FROM wan_probes "
                "WHERE site=? AND operator IS NOT NULL AND COALESCE(probe_source,'ping')='fortigate' "
                "ORDER BY id DESC LIMIT ?",
                (site, lim),
            ).fetchall()
    rows = list(reversed(rows))

    operators: List[str] = []
    by_t: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        op = r["operator"]
        if not op:
            continue
        if op not in operators:
            operators.append(op)
        pt = by_t.setdefault(r["probed_at"], {"t": r["probed_at"]})
        lat = r["latency_ms"]
        if isinstance(lat, float) and (lat != lat or lat in (float("inf"), float("-inf"))):
            lat = None
        if r["up"] is not None and not bool(r["up"]):
            lat = None
        pt[op] = lat
        pt[f"{op}_loss"] = r["loss_pct"]
        pt[f"{op}_up"] = bool(r["up"]) if r["up"] is not None else None
    series = [by_t[t] for t in sorted(by_t)][-limit:]

    links = _wan_links().get(site, {})
    return {
        "site": site,
        "operators": sorted(operators),
        "series": series,
        "targets": {op: links.get(op) for op in operators},
        "metric_source": "fortigate" if series else "none",
        "points": len(series),
        "building": bool(series) and len(series) < 3,
    }


def wan_facts_by_site() -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """Faits WAN bruts par site, SÉPARÉS : {site: {declared: [...], observed: [...]}}.
    declared = table wan_links (déclaré) ; observed = dernière mesure FortiGate par opérateur.
    Lecture seule, tolérant à l'absence de tables."""
    out: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    with db.get_conn() as conn:
        try:
            for r in conn.execute("SELECT site, operator, target, source_ip, enabled, updated_at FROM wan_links ORDER BY site, operator"):
                if r["enabled"]:
                    out.setdefault(r["site"], {"declared": [], "observed": []})["declared"].append(
                        {"operator": r["operator"], "target": r["target"], "source_ip": r["source_ip"],
                         "updated_at": r["updated_at"]})
        except Exception:
            pass
        try:
            for r in _latest_probe_rows(conn=conn):
                d = dict(r)
                out.setdefault(d["site"], {"declared": [], "observed": []})["observed"].append(d)
        except Exception:
            pass
    return out


def site_wan_state(facts: Optional[Dict[str, Dict[str, List[Dict[str, Any]]]]] = None) -> Dict[str, Dict[str, Any]]:
    """État WAN par site pour la cartographie — **lecture seule** (aucune sonde lancée,
    aucun appel Forti, aucune écriture), tolérant à l'absence de tables.

    {site: {state: ok|degraded|down|unknown, links: [...], observed_at, technology: None}}
    - `declared` : liens configurés (table wan_links : opérateur + IP sondée) ;
    - `observed` : dernière mesure FortiGate par opérateur (statut, latence, interface).
    La technologie (MPLS / fibre / FH / 4G…) n'est collectée nulle part : toujours None.
    """
    facts = facts if facts is not None else wan_facts_by_site()
    declared: Dict[str, List[Dict[str, Any]]] = {s: f["declared"] for s, f in facts.items()}
    observed: Dict[str, Dict[str, Dict[str, Any]]] = {
        s: {(o.get("operator") or "?"): o for o in f["observed"]} for s, f in facts.items()}

    out: Dict[str, Dict[str, Any]] = {}
    for site in set(declared) | set(observed):
        links: List[Dict[str, Any]] = []
        ops = {l["operator"] for l in declared.get(site, [])} | set(observed.get(site, {}))
        for op in sorted(ops):
            o = observed.get(site, {}).get(op)
            decl = next((l for l in declared.get(site, []) if l["operator"] == op), None)
            status = None
            if o:
                status = o.get("status") or ("ok" if o.get("up") else "down")
            links.append({
                "operator": op,
                "target": (decl or {}).get("target") or (o or {}).get("target"),
                "status": status,
                "latency_ms": (o or {}).get("latency_ms"),
                "loss_pct": (o or {}).get("loss_pct"),
                "iface": (o or {}).get("iface"),
                "observed_at": (o or {}).get("probed_at"),
                "technology": None,
                "declared": decl is not None,
                "observed": o is not None,
            })
        known = [l["status"] for l in links if l["status"]]
        if not known:
            state = "unknown"
        elif all(s == "down" for s in known):
            state = "down"
        elif any(s in ("down", "degraded") for s in known):
            state = "degraded"
        else:
            state = "ok"
        times = [l["observed_at"] for l in links if l["observed_at"]]
        out[site] = {"state": state, "links": links, "observed_at": max(times) if times else None,
                     "technology": None}
    return out
