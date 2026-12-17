"""
NAICA — Collecteur d'analyse de flux (NetFlow v5 / v9).

Écoute en UDP les exports NetFlow des équipements, parse les enregistrements
(struct pur, aucune dépendance externe), résout l'application (protocole + port),
agrège les conversations sur une fenêtre, puis flush en base.

Objectif mémoire : répondre à « qui parle à qui et avec quelle application »,
en complément de la topologie (« vers quoi mène un port »).

Activation : config `flows.enabled` + l'équipement doit exporter vers l'IP NAICA
(`ip flow-export destination <ip-naica> 2055` côté Cisco).
"""

import socket
import struct
import threading
import time
from typing import Dict, List, Optional, Tuple

from naica.database import db
from config.loader import load_settings

# Protocoles IP courants
_PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 88: "EIGRP"}

# Résolution applicative par port « bien connu » (port serveur = généralement le plus bas)
_PORT_APP = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3",
    123: "NTP", 135: "MS-RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 162: "SNMP-trap", 179: "BGP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 515: "Imprimante-LPD",
    587: "SMTP-sub", 631: "IPP-Impression", 636: "LDAPS", 989: "FTPS", 990: "FTPS",
    993: "IMAPS", 995: "POP3S", 1433: "MS-SQL", 1521: "Oracle", 1645: "RADIUS",
    1646: "RADIUS", 1812: "RADIUS", 1813: "RADIUS", 3306: "MySQL", 3389: "RDP",
    5060: "SIP-VoIP", 5061: "SIP-VoIP", 5432: "PostgreSQL", 5900: "VNC",
    8080: "HTTP-proxy", 8443: "HTTPS-alt", 9100: "Imprimante-RAW",
}


def resolve_app(protocol: int, src_port: int, dst_port: int) -> str:
    """Déduit l'application : on tente le port le plus bas (port serveur typique)."""
    lo, hi = sorted((src_port or 0, dst_port or 0))
    for p in (lo, hi):
        if p in _PORT_APP:
            return _PORT_APP[p]
    proto = _PROTO.get(protocol, f"proto-{protocol}")
    port = lo or hi
    return f"{proto}/{port}" if port else proto


class _Aggregator:
    """Agrège les conversations en mémoire entre deux flush (réduit le volume DB)."""

    def __init__(self):
        self._lock = threading.Lock()
        # clé = (exporter, src, dst, src_port, dst_port, proto) -> [bytes, packets]
        self._data: Dict[Tuple, List[int]] = {}

    def add(self, exporter: str, src: str, dst: str, sport: int, dport: int,
            proto: int, nbytes: int, npkts: int):
        key = (exporter, src, dst, sport, dport, proto)
        with self._lock:
            cur = self._data.get(key)
            if cur:
                cur[0] += nbytes
                cur[1] += npkts
            else:
                self._data[key] = [nbytes, npkts]

    def drain(self) -> List[Dict]:
        with self._lock:
            data, self._data = self._data, {}
        rows = []
        for (exporter, src, dst, sport, dport, proto), (nbytes, npkts) in data.items():
            rows.append({
                "exporter_ip": exporter, "src_ip": src, "dst_ip": dst,
                "src_port": sport, "dst_port": dport, "protocol": proto,
                "app": resolve_app(proto, sport, dport),
                "bytes": nbytes, "packets": npkts,
            })
        return rows


class FlowCollector:
    def __init__(self, host: str = "0.0.0.0", port: int = 2055, flush_interval: int = 30):
        self.host = host
        self.port = port
        self.flush_interval = flush_interval
        self._agg = _Aggregator()
        self._sock: Optional[socket.socket] = None
        self._running = False
        # Templates NetFlow v9 : (exporter, source_id, template_id) -> [(field_type, length), ...]
        self._templates: Dict[Tuple, List[Tuple[int, int]]] = {}
        self.stats = {"packets": 0, "flows": 0, "errors": 0, "started_at": None}

    # ---- Cycle de vie ----

    def start(self) -> bool:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.host, self.port))
        except Exception as e:
            print(f"[FLOW] Impossible d'écouter sur {self.host}:{self.port} : {e}")
            return False
        self._running = True
        self.stats["started_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        threading.Thread(target=self._recv_loop, daemon=True, name="naica-flow-recv").start()
        threading.Thread(target=self._flush_loop, daemon=True, name="naica-flow-flush").start()
        print(f"[FLOW] Collecteur NetFlow à l'écoute sur {self.host}:{self.port} (UDP)")
        return True

    def stop(self):
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

    # ---- Réception ----

    def _recv_loop(self):
        while self._running:
            try:
                data, addr = self._sock.recvfrom(8192)
            except OSError:
                break
            self.stats["packets"] += 1
            try:
                self._parse_packet(data, addr[0])
            except Exception:
                self.stats["errors"] += 1

    def _flush_loop(self):
        while self._running:
            time.sleep(self.flush_interval)
            rows = self._agg.drain()
            if rows:
                try:
                    db.insert_flows_bulk(rows)
                except Exception as e:
                    print(f"[FLOW] flush échoué : {e}")

    # ---- Parsing ----

    def _parse_packet(self, data: bytes, exporter: str):
        if len(data) < 4:
            return
        version = struct.unpack("!H", data[:2])[0]
        if version == 5:
            self._parse_v5(data, exporter)
        elif version == 9:
            self._parse_v9(data, exporter)
        # v10/IPFIX et sFlow non gérés ici (extension future)

    def _parse_v5(self, data: bytes, exporter: str):
        count = struct.unpack("!H", data[2:4])[0]
        offset = 24  # header v5
        REC = 48
        for _ in range(count):
            if offset + REC > len(data):
                break
            rec = data[offset:offset + REC]
            src = socket.inet_ntoa(rec[0:4])
            dst = socket.inet_ntoa(rec[4:8])
            d_pkts, d_octets = struct.unpack("!II", rec[16:24])
            src_port, dst_port = struct.unpack("!HH", rec[32:36])
            proto = rec[38]
            self._agg.add(exporter, src, dst, src_port, dst_port, proto, d_octets, d_pkts)
            self.stats["flows"] += 1
            offset += REC

    def _parse_v9(self, data: bytes, exporter: str):
        # Header v9 : version(2) count(2) uptime(4) secs(4) seq(4) source_id(4)
        source_id = struct.unpack("!I", data[16:20])[0]
        offset = 20
        n = len(data)
        while offset + 4 <= n:
            fs_id, fs_len = struct.unpack("!HH", data[offset:offset + 4])
            if fs_len < 4 or offset + fs_len > n:
                break
            body = data[offset + 4:offset + fs_len]
            if fs_id == 0:
                self._parse_v9_templates(body, exporter, source_id)
            elif fs_id == 1:
                pass  # options template — ignoré
            elif fs_id >= 256:
                self._parse_v9_data(body, exporter, source_id, fs_id)
            offset += fs_len

    def _parse_v9_templates(self, body: bytes, exporter: str, source_id: int):
        i = 0
        while i + 4 <= len(body):
            tpl_id, field_count = struct.unpack("!HH", body[i:i + 4])
            i += 4
            fields = []
            for _ in range(field_count):
                if i + 4 > len(body):
                    break
                ftype, flen = struct.unpack("!HH", body[i:i + 4])
                fields.append((ftype, flen))
                i += 4
            if fields:
                self._templates[(exporter, source_id, tpl_id)] = fields

    def _parse_v9_data(self, body: bytes, exporter: str, source_id: int, tpl_id: int):
        fields = self._templates.get((exporter, source_id, tpl_id))
        if not fields:
            return  # template pas encore reçu — l'équipement le renvoie périodiquement
        rec_len = sum(flen for _, flen in fields)
        if rec_len == 0:
            return
        for off in range(0, len(body) - rec_len + 1, rec_len):
            rec = body[off:off + rec_len]
            vals: Dict[int, int] = {}
            src_ip = dst_ip = None
            pos = 0
            for ftype, flen in fields:
                chunk = rec[pos:pos + flen]
                pos += flen
                if ftype == 8 and flen == 4:      # IPV4_SRC_ADDR
                    src_ip = socket.inet_ntoa(chunk)
                elif ftype == 12 and flen == 4:   # IPV4_DST_ADDR
                    dst_ip = socket.inet_ntoa(chunk)
                elif ftype in (1, 2, 4, 7, 11):   # bytes, pkts, proto, sport, dport
                    vals[ftype] = int.from_bytes(chunk, "big")
            if not src_ip or not dst_ip:
                continue
            self._agg.add(
                exporter, src_ip, dst_ip,
                vals.get(7, 0), vals.get(11, 0), vals.get(4, 0),
                vals.get(1, 0), vals.get(2, 0),
            )
            self.stats["flows"] += 1


# Singleton process-wide
_collector: Optional[FlowCollector] = None


def get_collector() -> Optional[FlowCollector]:
    return _collector


def start_flow_collector() -> Optional[FlowCollector]:
    """Démarre le collecteur si activé dans la config. Idempotent."""
    global _collector
    if _collector and _collector._running:
        return _collector
    cfg = load_settings().raw().get("flows", {})
    if not cfg.get("enabled", False):
        print("[FLOW] Analyse de flux désactivée (flows.enabled=false).")
        return None
    _collector = FlowCollector(
        host=cfg.get("listen_host", "0.0.0.0"),
        port=int(cfg.get("listen_port", 2055)),
        flush_interval=int(cfg.get("flush_interval_seconds", 30)),
    )
    return _collector if _collector.start() else None


def cleanup_old_flows() -> int:
    cfg = load_settings().raw().get("flows", {})
    return db.cleanup_old_flows(int(cfg.get("retention_days", 7)))
