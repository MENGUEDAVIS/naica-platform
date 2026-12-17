"""
NAICA CFAO — Offline Operational Assurance Failure Injection & Correlation Harness.

Garantit :
- Isolation stricte des scénarios sur copies SQLite jetables (zéro mutation de la base source CFAO)
- Garde-fou réseau strict (interception socket.connect, SSH, Telnet, HTTP vers équipements, SNMP, ping subprocess)
- Tagging obligatoire de toute donnée synthétique :
    source = 'synthetic_test'
    synthetic = True
    scenario_id = <id>
- Distinction formelle : persisted_evidence vs synthetic vs live (live interdit hors réseau CFAO)
"""

from contextlib import contextmanager
from datetime import datetime, timedelta
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import urllib.request
from typing import Any, Dict, List, Optional

from naica.assurance.workspace import clear_assurance_caches
from naica.database import db
from naica.operational import events as ev_engine
from naica.operational.service import clear_operational_caches


def resolve_source_cfao_db() -> Path:
    """Localise la base SQLite CFAO locale de référence."""
    candidates = [
        Path("deploy/data/naica.db").resolve(),
        Path(__file__).resolve().parent.parent.parent.parent / "deploy" / "data" / "naica.db",
        Path("backend/data/naica.db").resolve(),
        Path("data/naica.db").resolve(),
        Path(__file__).resolve().parent.parent.parent / "data" / "naica.db",
    ]
    for p in candidates:
        if p.exists():
            return p.resolve()
    raise FileNotFoundError("Base locale CFAO data/naica.db introuvable.")


def compute_file_sha256(path: Path) -> str:
    """Calcule l'empreinte SHA-256 exacte d'un fichier."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class SourceDatabaseIntegrityTracker:
    """Suit l'intégrité SHA-256 de la base CFAO source pour prouver SOURCE_DB_UNCHANGED = true."""

    def __init__(self, source_db_path: Optional[Path] = None) -> None:
        self.source_path = (source_db_path or resolve_source_cfao_db()).resolve()
        self.initial_sha256 = compute_file_sha256(self.source_path)
        self.initial_size = self.source_path.stat().st_size
        self.mutations_detected = 0

    def verify_unchanged(self) -> bool:
        current_sha = compute_file_sha256(self.source_path)
        if current_sha != self.initial_sha256:
            self.mutations_detected += 1
            return False
        return True


class NetworkCallGuard:
    """Intercepte toute tentative d'accès réseau live (socket, SSH, Telnet, HTTP, SNMP, ping)."""

    FORBIDDEN_BINARIES = {"ping", "ping.exe", "snmpwalk", "snmpget", "ssh", "ssh.exe", "telnet", "nmap", "tracert", "traceroute"}

    def __init__(self) -> None:
        self.attempts: List[str] = []
        self._patches: List[Any] = []

    @property
    def count(self) -> int:
        return len(self.attempts)

    def _record_and_fail(self, kind: str, target: Any) -> None:
        msg = f"FORBIDDEN_NETWORK_CALL[{kind}]: {target}"
        self.attempts.append(msg)
        raise RuntimeError(msg)

    @contextmanager
    def activate(self):
        orig_connect = socket.socket.connect
        orig_connect_ex = socket.socket.connect_ex
        orig_create_conn = socket.create_connection
        orig_http_connect = http.client.HTTPConnection.connect
        orig_https_connect = http.client.HTTPSConnection.connect
        orig_urlopen = urllib.request.urlopen
        orig_popen = subprocess.Popen
        orig_run = subprocess.run

        guard = self

        def _is_loopback(address):
            if isinstance(address, tuple) and len(address) >= 2:
                host = str(address[0])
                return host in ("127.0.0.1", "::1", "localhost")
            if isinstance(address, str):
                return address in ("127.0.0.1", "::1", "localhost")
            return False

        def _guarded_connect(sock_self, address):
            if _is_loopback(address):
                return orig_connect(sock_self, address)
            guard._record_and_fail("socket.connect", address)

        def _guarded_connect_ex(sock_self, address):
            if _is_loopback(address):
                return orig_connect_ex(sock_self, address)
            guard._record_and_fail("socket.connect_ex", address)

        def _guarded_create_conn(address, *args, **kwargs):
            if _is_loopback(address):
                return orig_create_conn(address, *args, **kwargs)
            guard._record_and_fail("socket.create_connection", address)

        def _guarded_http_connect(http_self):
            guard._record_and_fail("http.connect", getattr(http_self, "host", "unknown"))

        def _guarded_urlopen(url, *args, **kwargs):
            guard._record_and_fail("urllib.urlopen", url)

        def _check_cmd(cmd_args):
            if isinstance(cmd_args, (list, tuple)) and cmd_args:
                first = Path(str(cmd_args[0])).name.lower()
            elif isinstance(cmd_args, str):
                first = Path(cmd_args.strip().split()[0]).name.lower() if cmd_args.strip() else ""
            else:
                first = ""
            if first in guard.FORBIDDEN_BINARIES:
                guard._record_and_fail("subprocess", cmd_args)

        def _guarded_popen(cmd_args, *args, **kwargs):
            _check_cmd(cmd_args)
            return orig_popen(cmd_args, *args, **kwargs)

        def _guarded_run(cmd_args, *args, **kwargs):
            _check_cmd(cmd_args)
            return orig_run(cmd_args, *args, **kwargs)

        socket.socket.connect = _guarded_connect
        socket.socket.connect_ex = _guarded_connect_ex
        socket.create_connection = _guarded_create_conn
        http.client.HTTPConnection.connect = _guarded_http_connect
        http.client.HTTPSConnection.connect = _guarded_http_connect
        urllib.request.urlopen = _guarded_urlopen
        subprocess.Popen = _guarded_popen
        subprocess.run = _guarded_run

        try:
            yield self
        finally:
            socket.socket.connect = orig_connect
            socket.socket.connect_ex = orig_connect_ex
            socket.create_connection = orig_create_conn
            http.client.HTTPConnection.connect = orig_http_connect
            http.client.HTTPSConnection.connect = orig_https_connect
            urllib.request.urlopen = orig_urlopen
            subprocess.Popen = orig_popen
            subprocess.run = orig_run


class OfflineScenarioSandbox:
    """Environnement d'exécution isolé pour un scénario d'injection de pannes hors-ligne."""

    def __init__(
        self,
        scenario_id: str,
        source_db_path: Optional[Path] = None,
        frozen_now: str = "2026-10-14T18:20:51",
    ) -> None:
        self.scenario_id = scenario_id
        self.source_db_path = (source_db_path or resolve_source_cfao_db()).resolve()
        self.frozen_now = frozen_now
        self._tmpdir: Optional[str] = None
        self.db_path: Optional[Path] = None
        self._orig_db_path: Optional[Path] = None
        self._orig_now: Optional[str] = None

    def _get_now(self) -> datetime:
        if self.frozen_now:
            try:
                return datetime.fromisoformat(self.frozen_now).replace(tzinfo=None)
            except Exception:
                try:
                    return datetime.strptime(self.frozen_now, "%Y-%m-%d %H:%M:%S")
                except Exception:
                    pass
        return datetime.now()

    def __enter__(self) -> "OfflineScenarioSandbox":
        self._tmpdir = tempfile.mkdtemp(prefix=f"naica_offline_{self.scenario_id}_")
        self.db_path = Path(self._tmpdir) / "naica_disposable.db"
        shutil.copy2(self.source_db_path, self.db_path)

        self._orig_db_path = db.DB_PATH
        self._orig_now = os.environ.get("NAICA_NOW")
        db.DB_PATH = self.db_path
        os.environ["NAICA_NOW"] = self.frozen_now

        db.init_db()
        self._normalize_baseline()
        clear_assurance_caches()
        clear_operational_caches()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        clear_assurance_caches()
        clear_operational_caches()
        if self._orig_db_path is not None:
            db.DB_PATH = self._orig_db_path
        if self._orig_now is not None:
            os.environ["NAICA_NOW"] = self._orig_now
        else:
            os.environ.pop("NAICA_NOW", None)
        if self._tmpdir:
            shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _normalize_baseline(self) -> None:
        """Nettoie les artefacts de tests antérieurs sur la copie jetable pour garantir une base de départ identique."""
        with db.get_conn() as conn:
            conn.execute("DROP TRIGGER IF EXISTS trg_audit_log_no_delete")
            conn.execute("DELETE FROM operational_events")
            conn.execute("DELETE FROM operational_synthetic_observations")
            conn.execute("DELETE FROM alert_suppression_rules")
            conn.execute("DELETE FROM compliance_exceptions")
            conn.execute("DELETE FROM operational_audit_log")
            conn.execute(
                """CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
                   BEFORE DELETE ON operational_audit_log
                   BEGIN
                       SELECT RAISE(ABORT, 'audit_log_immutable: operational_audit_log cannot be deleted');
                   END"""
            )
            conn.execute("DELETE FROM incident_timeline")
            conn.execute("DELETE FROM alert_incident_correlations")
            conn.execute("DELETE FROM operational_incidents")
            conn.execute("DELETE FROM operational_alerts")
            conn.execute("DELETE FROM operational_entity_states WHERE site = 'TestSite'")
            conn.execute(
                "DELETE FROM operational_entity_states WHERE entity_key = 'reachability:Yaounde:CMACADLASW04a'"
            )
            for tbl in (
                "assurance_outbox",
                "assurance_processed_events",
                "assurance_aggregate_offsets",
                "site_assurance_projection",
                "fleet_operations_projection",
                "incident_projection",
            ):
                try:
                    conn.execute(f"DELETE FROM {tbl}")
                except Exception:
                    pass
            conn.commit()

    def _emit_synth_outbox(
        self,
        conn: sqlite3.Connection,
        event_type: str,
        aggregate_id: str,
        site: str,
        payload: Dict[str, Any],
        *,
        aggregate_type: Optional[str] = None,
        occurred_at: Optional[str] = None,
    ) -> None:
        from naica.events.envelope import build_event
        from naica.events.outbox import emit_outbox_event

        ev = build_event(
            event_type=event_type,
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            site=site,
            occurred_at=occurred_at,
            payload={**payload, "source": "synthetic_test", "synthetic": True, "scenario_id": self.scenario_id},
        )
        emit_outbox_event(conn, ev)

    def _synthetic_meta(self, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        base = {
            "source": "synthetic_test",
            "synthetic": True,
            "scenario_id": self.scenario_id,
            "verification_source": "synthetic",
        }
        if extra:
            base.update(extra)
        return base

    # ==================== Injection Helpers ====================

    def inject_reachability(
        self,
        site: str,
        hostname: str,
        new_state: str,  # ONLINE | OFFLINE | MGT_UNREACHABLE
        deterministic_dependency_proven: bool = False,
        transition_time: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """Injecte une transition synthétique reachable -> unreachable (ou inversement)."""
        st_upper = new_state.upper()
        is_online = 0 if st_upper in ("OFFLINE", "UNREACHABLE", "DOWN") else 1
        is_reachable = 1 if st_upper in ("ONLINE", "REACHABLE", "UP") else 0
        norm_state = "OFFLINE" if is_online == 0 else ("MGT_UNREACHABLE" if is_reachable == 0 else "ONLINE")

        meta = self._synthetic_meta({
            "hostname": hostname,
            "site": site,
            "state": norm_state,
            "is_online": is_online,
            "is_reachable": is_reachable,
            "deterministic_dependency_proven": deterministic_dependency_proven,
        })

        _stamp = (transition_time or self._get_now()).strftime("%Y-%m-%d %H:%M:%S")
        with db.get_conn() as conn:
            conn.execute(
                # Scénario synthétique : on simule une mesure, donc on l'horodate (sinon tri-état = inconnu).
                "UPDATE devices SET is_online = ?, is_reachable = ?, last_ping = ?, last_seen = ? WHERE site = ? AND hostname = ?",
                (is_online, is_reachable, _stamp, _stamp, site, hostname),
            )
            ev = ev_engine.record_event(
                conn,
                event_key=f"reachability:{site}:{hostname}",
                site=site,
                hostname=hostname,
                event_type="device_reachability",
                current_state=norm_state,
                evidence=meta,
                confidence=1.0,
                transition_time=transition_time,
            )
            if ev is not None:
                self._emit_synth_outbox(
                    conn,
                    "DeviceReachabilityChanged",
                    hostname,
                    site,
                    {"hostname": hostname, "previous_state": ev.get("previous_state"), "current_state": norm_state, **meta},
                )
            conn.commit()
        clear_assurance_caches(site=site)
        return ev

    def inject_interface_state(
        self,
        site: str,
        hostname: str,
        interface_name: str,
        new_state: str,  # UP | DOWN
        device_role: str = "access",
        is_uplink: bool = False,
        severity: str = "MEDIUM",
        transition_time: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """Injecte une observation synthétique d'interface (ex: UP -> DOWN sur un port d'accès)."""
        st_upper = new_state.upper()
        now_dt = transition_time or self._get_now()
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        ek = f"interface_status:{site}:{hostname}:{interface_name}"

        meta = self._synthetic_meta({
            "interface": interface_name,
            "is_uplink": is_uplink,
            "state": st_upper,
            "summary": f"Interface {interface_name} sur {hostname} observée à l'état {st_upper} (synthetic_test)",
        })

        with db.get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT last_state FROM operational_entity_states WHERE entity_key = ?", (ek,))
            row = cur.fetchone()
            prev_st = row[0] if row else None

            if prev_st is None and st_upper == "DOWN":
                # Initialiser l'état préalable à UP pour modéliser fidèlement la transition UP -> DOWN
                ev_engine.record_event(
                    conn,
                    event_key=ek,
                    site=site,
                    hostname=hostname,
                    event_type="link_state",
                    current_state="UP",
                    evidence=self._synthetic_meta({"interface": interface_name, "state": "UP"}),
                    confidence=1.0,
                    transition_time=now_dt - timedelta(minutes=2),
                )
                prev_st = "UP"

            ev = ev_engine.record_event(
                conn,
                event_key=ek,
                site=site,
                hostname=hostname,
                event_type="link_state",
                current_state=st_upper,
                evidence=meta,
                confidence=1.0,
                transition_time=now_dt,
            )
            if ev is not None:
                self._emit_synth_outbox(
                    conn,
                    event_type="InterfaceStateChanged",
                    aggregate_type="interface",
                    aggregate_id=f"{hostname}:{interface_name}",
                    site=site,
                    occurred_at=now_str,
                    payload={
                        **meta,
                        "hostname": hostname,
                        "previous_state": prev_st or "UP",
                        "current_state": st_upper,
                    },
                )

            conn.execute(
                """INSERT INTO operational_synthetic_observations
                   (scenario_id, site, hostname, device_role, observation_type, target,
                    previous_state, current_state, severity, evidence_state, evidence_freshness,
                    source, synthetic, evidence_json, observed_at)
                   VALUES (?, ?, ?, ?, 'interface_status', ?, ?, ?, ?, 'confirmed', 'fresh', 'synthetic_test', 1, ?, ?)
                   ON CONFLICT(site, hostname, observation_type, target) DO UPDATE SET
                       previous_state = excluded.previous_state,
                       current_state = excluded.current_state,
                       severity = excluded.severity,
                       evidence_json = excluded.evidence_json,
                       observed_at = excluded.observed_at""",
                (
                    self.scenario_id, site, hostname, device_role, interface_name,
                    prev_st or "UP", st_upper, severity, json.dumps(meta), now_str,
                ),
            )
            conn.commit()
        clear_assurance_caches(site=site)
        return ev

    def inject_neighbor_state(
        self,
        site: str,
        hostname: str,
        local_interface: str,
        neighbor_hostname: str,
        new_state: str,  # PRESENT | MISSING
        device_role: str = "distribution",
        transition_time: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """Injecte une transition synthétique de voisinage CDP/LLDP (present -> missing)."""
        st_upper = new_state.upper()
        now_dt = transition_time or self._get_now()
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        target = f"{local_interface}->{neighbor_hostname}"
        ek = f"neighbor_state:{site}:{hostname}:{target}"

        meta = self._synthetic_meta({
            "local_interface": local_interface,
            "neighbor": neighbor_hostname,
            "state": st_upper,
            "summary": f"Voisin {neighbor_hostname} sur {local_interface} ({hostname}) : {st_upper}",
        })

        with db.get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT last_state FROM operational_entity_states WHERE entity_key = ?", (ek,))
            row = cur.fetchone()
            if row is None and st_upper == "MISSING":
                ev_engine.record_event(
                    conn, ek, site, hostname, "neighbor_state", "PRESENT",
                    evidence=self._synthetic_meta({"neighbor": neighbor_hostname, "state": "PRESENT"}),
                    transition_time=now_dt - timedelta(minutes=2),
                )

            ev = ev_engine.record_event(
                conn, ek, site, hostname, "neighbor_state", st_upper,
                evidence=meta, transition_time=now_dt,
            )
            if ev is not None:
                self._emit_synth_outbox(
                    conn,
                    event_type="NeighborChanged",
                    aggregate_type="neighbor",
                    aggregate_id=f"{hostname}:{target}",
                    site=site,
                    occurred_at=now_str,
                    payload={
                        **meta,
                        "hostname": hostname,
                        "previous_state": row[0] if row else "PRESENT",
                        "current_state": st_upper,
                    },
                )
            conn.execute(
                """INSERT INTO operational_synthetic_observations
                   (scenario_id, site, hostname, device_role, observation_type, target,
                    previous_state, current_state, severity, evidence_state, evidence_freshness,
                    source, synthetic, evidence_json, observed_at)
                   VALUES (?, ?, ?, ?, 'neighbor_state', ?, 'PRESENT', ?, 'HIGH', 'confirmed', 'fresh', 'synthetic_test', 1, ?, ?)
                   ON CONFLICT(site, hostname, observation_type, target) DO UPDATE SET
                       current_state = excluded.current_state,
                       evidence_json = excluded.evidence_json,
                       observed_at = excluded.observed_at""",
                (self.scenario_id, site, hostname, device_role, target, st_upper, json.dumps(meta), now_str),
            )
            conn.commit()
        clear_assurance_caches(site=site)
        return ev

    def inject_wan_state(
        self,
        site: str,
        hostname: str,
        link_name: str,
        new_state: str,  # HEALTHY | DEGRADED | DOWN
        latency_ms: float = 280.0,
        loss_pct: float = 22.0,
        transition_time: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """Injecte une transition synthétique WAN (healthy -> degraded)."""
        st_upper = new_state.upper()
        now_dt = transition_time or self._get_now()
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        ek = f"wan_state:{site}:{hostname}:{link_name}"

        meta = self._synthetic_meta({
            "link": link_name,
            "latency_ms": latency_ms,
            "loss_pct": loss_pct,
            "state": st_upper,
            "summary": f"Lien WAN {link_name} ({site}) en état {st_upper} (latence={latency_ms}ms, perte={loss_pct}%)",
        })

        with db.get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT last_state FROM operational_entity_states WHERE entity_key = ?", (ek,))
            if cur.fetchone() is None and st_upper in ("DEGRADED", "DOWN"):
                ev_engine.record_event(
                    conn, ek, site, hostname, "wan_state", "HEALTHY",
                    evidence=self._synthetic_meta({"link": link_name, "state": "HEALTHY"}),
                    transition_time=now_dt - timedelta(minutes=2),
                )

            ev = ev_engine.record_event(
                conn, ek, site, hostname, "wan_state", st_upper,
                evidence=meta, transition_time=now_dt,
            )
            if ev is not None:
                self._emit_synth_outbox(
                    conn,
                    event_type="TopologyChanged",
                    aggregate_type="topology",
                    aggregate_id=f"{hostname}:{link_name}",
                    site=site,
                    occurred_at=now_str,
                    payload={
                        **meta,
                        "hostname": hostname,
                        "previous_state": "HEALTHY",
                        "current_state": st_upper,
                    },
                )
            conn.execute(
                """INSERT INTO operational_synthetic_observations
                   (scenario_id, site, hostname, device_role, observation_type, target,
                    previous_state, current_state, severity, evidence_state, evidence_freshness,
                    source, synthetic, evidence_json, observed_at)
                   VALUES (?, ?, ?, 'firewall', 'wan_state', ?, 'HEALTHY', ?, 'HIGH', 'confirmed', 'fresh', 'synthetic_test', 1, ?, ?)
                   ON CONFLICT(site, hostname, observation_type, target) DO UPDATE SET
                       current_state = excluded.current_state,
                       evidence_json = excluded.evidence_json,
                       observed_at = excluded.observed_at""",
                (self.scenario_id, site, hostname, link_name, st_upper, json.dumps(meta), now_str),
            )
            conn.commit()
        clear_assurance_caches(site=site)
        return ev

    def inject_compliance_transition(
        self,
        site: str,
        hostname: str,
        policy_id: str,
        new_state: str,  # PASS | FAIL | UNKNOWN
        stale: bool = False,
        reason: Optional[str] = None,
        transition_time: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """Injecte une transition synthétique de conformité (PASS -> FAIL, FAIL -> FAIL, FAIL -> PASS, stale PASS -> UNKNOWN)."""
        st_upper = new_state.upper()
        now_dt = transition_time or self._get_now()
        if stale:
            eval_dt = now_dt - timedelta(hours=72)
        else:
            eval_dt = now_dt
        eval_str = eval_dt.strftime("%Y-%m-%d %H:%M:%S")

        meta = self._synthetic_meta({
            "policy_id": policy_id,
            "hostname": hostname,
            "stale": stale,
        })

        with db.get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id FROM devices WHERE site = ? AND hostname = ?", (site, hostname))
            d_row = cur.fetchone()
            if not d_row:
                raise ValueError(f"Équipement {hostname} introuvable sur le site {site}")
            dev_id = d_row[0]

            effective_state = "UNKNOWN" if (st_upper == "PASS" and stale) else st_upper
            r_text = reason or (
                "Preuve obsolète (> 48h) : PASS dégradé en UNKNOWN"
                if effective_state == "UNKNOWN" and st_upper == "PASS"
                else f"Transition synthétique {policy_id} -> {effective_state}"
            )

            conn.execute(
                """INSERT INTO policy_evaluations
                   (device_id, policy_id, policy_version, evaluator_version, state, reason, stale, details, state_since, evaluated_at)
                   VALUES (?, ?, 1, 'v3-synth', ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(device_id, policy_id) DO UPDATE SET
                       state = excluded.state,
                       reason = excluded.reason,
                       stale = excluded.stale,
                       details = excluded.details,
                       evaluated_at = excluded.evaluated_at""",
                (dev_id, policy_id, st_upper, r_text, 1 if stale else 0, json.dumps(meta), eval_str, eval_str),
            )

            ek = f"compliance:{site}:{hostname}:{policy_id}"
            ev_type = "compliance_degradation" if (st_upper == "PASS" and stale) else "compliance"
            ev = ev_engine.record_event(
                conn,
                event_key=ek,
                site=site,
                hostname=hostname,
                event_type=ev_type,
                current_state=effective_state,
                evidence={**meta, "reason": r_text, "requested_state": st_upper},
                confidence=0.5 if stale else 1.0,
                transition_time=now_dt,
            )
            if ev is not None:
                self._emit_synth_outbox(
                    conn,
                    event_type="EvidenceBecameStale" if (st_upper == "PASS" and stale) else "ComplianceEvaluationChanged",
                    aggregate_type="compliance",
                    aggregate_id=f"{hostname}:{policy_id}",
                    site=site,
                    occurred_at=now_dt.strftime("%Y-%m-%d %H:%M:%S"),
                    payload={
                        **meta,
                        "reason": r_text,
                        "previous_state": ev.get("previous_state"),
                        "current_state": effective_state,
                        "confidence": 0.5 if stale else 1.0,
                    },
                )
            if st_upper == "PASS" and stale:
                conn.execute(
                    "UPDATE policy_evaluations SET state = 'UNKNOWN', stale = 1 WHERE device_id = ? AND policy_id = ?",
                    (dev_id, policy_id),
                )
            conn.commit()
        clear_assurance_caches(site=site)
        return ev

    def inject_vulnerability_transition(
        self,
        site: str,
        hostname: str,
        cve_id: str,
        new_applicability: str,  # possible | confirmed | not_applicable | unknown
        cvss_score: float = 9.8,
        description: Optional[str] = None,
        transition_time: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """Injecte une transition synthétique d'applicabilité de vulnérabilité (possible -> confirmed)."""
        app_lower = new_applicability.lower()
        now_dt = transition_time or self._get_now()
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        ek = f"vulnerability:{site}:{hostname}:{cve_id}"

        meta = self._synthetic_meta({
            "cve_id": cve_id,
            "applicability": app_lower,
            "cvss_score": cvss_score,
        })

        with db.get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id, ios_version FROM devices WHERE site = ? AND hostname = ?", (site, hostname))
            d_row = cur.fetchone()
            if not d_row:
                raise ValueError(f"Équipement {hostname} introuvable sur le site {site}")
            dev_id, ios_ver = d_row[0], d_row[1] or "15.2"

            cur.execute("SELECT last_state FROM operational_entity_states WHERE entity_key = ?", (ek,))
            if cur.fetchone() is None and app_lower == "confirmed":
                ev_engine.record_event(
                    conn, ek, site, hostname, "vulnerability", "possible",
                    evidence=self._synthetic_meta({"cve_id": cve_id, "applicability": "possible"}),
                    confidence=0.5,
                    transition_time=now_dt - timedelta(minutes=2),
                )

            cur.execute("SELECT id FROM cve_findings WHERE device_id = ? AND cve_id = ?", (dev_id, cve_id))
            existing_cve = cur.fetchone()
            if existing_cve:
                conn.execute(
                    "UPDATE cve_findings SET applicability = ?, cvss_score = ?, is_resolved = 0 WHERE id = ?",
                    (app_lower, cvss_score, existing_cve[0]),
                )
            else:
                conn.execute(
                    """INSERT INTO cve_findings
                       (device_id, cve_id, cvss_score, description, advisory_url, is_resolved, applicability, advisory_id)
                       VALUES (?, ?, ?, ?, 'https://sec.cloudapps.cisco.com/security/center', 0, ?, ?)""",
                    (dev_id, cve_id, cvss_score, description or f"Synthetic advisory {cve_id}", app_lower, cve_id),
                )

            conn.execute(
                """INSERT INTO advisory_applicability
                   (device_id, advisory_id, state, confidence, reasons, conditions, installed_version, vendor_says_release_affected, assessed_at)
                   VALUES (?, ?, ?, ?, ?, '[]', ?, 1, ?)
                   ON CONFLICT(device_id, advisory_id) DO UPDATE SET
                       state = excluded.state,
                       confidence = excluded.confidence,
                       reasons = excluded.reasons,
                       assessed_at = excluded.assessed_at""",
                (dev_id, cve_id, app_lower, 0.95 if app_lower == "confirmed" else 0.5, json.dumps([meta]), ios_ver, now_str),
            )

            ev = ev_engine.record_event(
                conn,
                event_key=ek,
                site=site,
                hostname=hostname,
                event_type="vulnerability",
                current_state=app_lower,
                evidence=meta,
                confidence=0.95 if app_lower == "confirmed" else 0.5,
                transition_time=now_dt,
            )
            if ev is not None:
                self._emit_synth_outbox(
                    conn,
                    event_type="VulnerabilityApplicabilityChanged",
                    aggregate_type="vulnerability",
                    aggregate_id=f"{hostname}:{cve_id}",
                    site=site,
                    occurred_at=now_str,
                    payload={
                        **meta,
                        "hostname": hostname,
                        "previous_state": ev.get("previous_state"),
                        "current_state": app_lower,
                        "confidence": 0.95 if app_lower == "confirmed" else 0.5,
                    },
                )
            conn.commit()
        clear_assurance_caches(site=site)
        return ev

    def inject_evidence_missing_or_aged(
        self,
        site: str,
        hostname: str,
        policy_id: Optional[str] = None,
        age_hours: int = 96,
    ) -> None:
        """Vieillit ou retire la preuve courante afin que la prochaine évaluation ne puisse pas prouver l'état (Règle 14)."""
        aged_str = (self._get_now() - timedelta(hours=age_hours)).strftime("%Y-%m-%d %H:%M:%S")
        with db.get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id FROM devices WHERE site = ? AND hostname = ?", (site, hostname))
            row = cur.fetchone()
            if not row:
                raise ValueError(f"Équipement {hostname} introuvable sur {site}")
            dev_id = row[0]

            if policy_id:
                conn.execute(
                    "UPDATE policy_evaluations SET state = 'UNKNOWN', stale = 1, evaluated_at = ? WHERE device_id = ? AND policy_id = ?",
                    (aged_str, dev_id, policy_id),
                )
            conn.execute(
                "UPDATE configs SET observed_at = ?, collected_at = ? WHERE device_id = ?",
                (aged_str, aged_str, dev_id),
            )
            conn.execute(
                """UPDATE operational_synthetic_observations
                   SET current_state = 'UNKNOWN', evidence_state = 'evidence_missing', evidence_freshness = 'missing'
                   WHERE site = ? AND hostname = ?""",
                (site, hostname),
            )
            conn.commit()
        clear_assurance_caches(site=site)

    def inject_compliance_exception(
        self,
        site: str,
        policy_id: str,
        scope_type: str,
        scope_value: str,
        active: bool = True,
        owner: str = "sec_governance",
    ) -> int:
        """Injecte ou fait expirer synthétiquement une exception de conformité acceptée (Règle 13)."""
        now = self._get_now()
        now_str = now.strftime("%Y-%m-%d %H:%M:%S")
        if active:
            exp_str = (now + timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        else:
            exp_str = (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")

        meta_justif = json.dumps(self._synthetic_meta({"justification": "Exception synthétique de test"}))
        with db.get_conn() as conn:
            cur = conn.cursor()
            cur.execute(
                "SELECT id FROM compliance_exceptions WHERE policy_id = ? AND scope_type = ? AND scope_value = ?",
                (policy_id, scope_type, scope_value),
            )
            row = cur.fetchone()
            if row:
                exc_id = row[0]
                conn.execute(
                    "UPDATE compliance_exceptions SET status = 'approved', expires_at = ?, justification = ? WHERE id = ?",
                    (exp_str, meta_justif, exc_id),
                )
            else:
                cur.execute(
                    """INSERT INTO compliance_exceptions
                       (policy_id, scope_type, scope_value, justification, compensating_controls, owner, status, approved_by, approved_at, expires_at, created_at)
                       VALUES (?, ?, ?, ?, 'Contrôle compensatoire synthétique', ?, 'approved', 'ciso_test', ?, ?, ?)""",
                    (policy_id, scope_type, scope_value, meta_justif, owner, now_str, exp_str, now_str),
                )
                exc_id = cur.lastrowid
            conn.commit()
        clear_assurance_caches(site=site)
        return exc_id

    def inject_maintenance_window(
        self,
        site: str,
        scope_type: str,
        scope_value: str,
        active: bool = True,
        name: str = "MAINT-SYNTH-WINDOW",
        created_by: str = "ops_supervisor",
    ) -> int:
        """Injecte ou fait expirer synthétiquement une fenêtre de maintenance (Règle 12)."""
        now = self._get_now()
        starts_str = (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
        if active:
            exp_str = (now + timedelta(hours=4)).strftime("%Y-%m-%d %H:%M:%S")
            is_act = 1
        else:
            exp_str = (now - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
            is_act = 0

        meta_json = json.dumps(self._synthetic_meta({"maintenance_window": name}))
        with db.get_conn() as conn:
            cur = conn.cursor()
            cur.execute(
                "SELECT id FROM alert_suppression_rules WHERE name = ? AND scope_type = ? AND scope_value = ?",
                (name, scope_type, scope_value),
            )
            row = cur.fetchone()
            if row:
                rule_id = row[0]
                conn.execute(
                    "UPDATE alert_suppression_rules SET active = ?, starts_at = ?, expires_at = ?, metadata_json = ? WHERE id = ?",
                    (is_act, starts_str, exp_str, meta_json, rule_id),
                )
            else:
                cur.execute(
                    """INSERT INTO alert_suppression_rules
                       (name, scope_type, scope_value, reason, created_by, starts_at, expires_at, active, metadata_json)
                       VALUES (?, ?, ?, 'maintenance_window', ?, ?, ?, ?, ?)""",
                    (name, scope_type, scope_value, created_by, starts_str, exp_str, is_act, meta_json),
                )
                rule_id = cur.lastrowid
            conn.commit()
        clear_assurance_caches(site=site)
        return rule_id
