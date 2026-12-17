"""Mise en service, veille opérateurs (module 11) et couverture terrain par module.

Principes : tout ce qui est saisi ici est DÉCLARÉ (auteur et date conservés, jamais présenté comme observé) ; une
maintenance annoncée ne prouve pas la cause d'une panne ; rien n'est supprimé (une maintenance s'annule, avec motif) ;
les lectures n'écrivent rien ; aucun secret n'est lu ni renvoyé.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from naica.database import db

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS declared_sites (
        name TEXT PRIMARY KEY, role TEXT, note TEXT, declared_by TEXT NOT NULL, declared_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS declared_operators (
        name TEXT PRIMARY KEY, link_types TEXT, support_contact TEXT, declared_by TEXT NOT NULL, declared_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS operator_maintenances (
        id INTEGER PRIMARY KEY AUTOINCREMENT, operator TEXT NOT NULL, site TEXT, starts_at TEXT NOT NULL, ends_at TEXT NOT NULL,
        description TEXT NOT NULL, reference TEXT, declared_by TEXT NOT NULL, declared_at TEXT NOT NULL,
        cancelled_by TEXT, cancelled_at TEXT, cancel_reason TEXT)""",
    "CREATE INDEX IF NOT EXISTS idx_maintenance_window ON operator_maintenances(ends_at, starts_at)",
]

_FMT = "%Y-%m-%d %H:%M"


def _now() -> str:
    return datetime.now().strftime(_FMT)


def parse_time(value: str) -> str:
    try:
        return datetime.strptime((value or "").strip().replace("T", " ")[:16], _FMT).strftime(_FMT)
    except ValueError:
        raise ValueError("date attendue au format AAAA-MM-JJ HH:MM")


def _required(value: Optional[str], label: str) -> str:
    v = (value or "").strip()
    if not v:
        raise ValueError(f"{label} obligatoire")
    return v


def _rows(sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
    """Lecture tolérante : tant que le schéma 0020 n'est pas appliqué, il n'y a simplement rien de déclaré."""
    import sqlite3
    try:
        with db.get_conn() as conn:
            cur = conn.execute(sql, params)
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]
    except sqlite3.OperationalError as exc:
        if "no such table" not in str(exc):
            raise
        return []


# ── Déclarations ─────────────────────────────────────────────────────────────
def list_sites() -> List[Dict[str, Any]]:
    return _rows("SELECT * FROM declared_sites ORDER BY name")


def list_operators() -> List[Dict[str, Any]]:
    return _rows("SELECT * FROM declared_operators ORDER BY name")


def declare_site(name: str, actor: str, role: str = "", note: str = "") -> None:
    with db.get_conn() as conn:
        conn.execute(
            """INSERT INTO declared_sites (name, role, note, declared_by, declared_at)
               VALUES (?,?,?,?,?)
               ON CONFLICT(name) DO UPDATE SET
                   role = excluded.role,
                   note = excluded.note,
                   declared_by = excluded.declared_by,
                   declared_at = excluded.declared_at""",
            (_required(name, "nom du site"), role.strip(), note.strip(), _required(actor, "auteur"), _now()),
        )
        conn.commit()


def declare_operator(name: str, actor: str, link_types: str = "", support_contact: str = "") -> None:
    with db.get_conn() as conn:
        conn.execute(
            """INSERT INTO declared_operators (name, link_types, support_contact, declared_by, declared_at)
               VALUES (?,?,?,?,?)
               ON CONFLICT(name) DO UPDATE SET
                   link_types = excluded.link_types,
                   support_contact = excluded.support_contact,
                   declared_by = excluded.declared_by,
                   declared_at = excluded.declared_at""",
            (_required(name, "nom de l'opérateur"), link_types.strip(), support_contact.strip(),
             _required(actor, "auteur"), _now()),
        )
        conn.commit()


# ── Maintenances annoncées ───────────────────────────────────────────────────
def maintenance_state(m: Dict[str, Any], now: Optional[str] = None) -> str:
    now = now or _now()
    if m.get("cancelled_at"):
        return "CANCELLED"
    if m["ends_at"] < now:
        return "PAST"
    return "ONGOING" if m["starts_at"] <= now else "UPCOMING"


def list_maintenances(now: Optional[str] = None) -> List[Dict[str, Any]]:
    rows = _rows("SELECT * FROM operator_maintenances ORDER BY starts_at DESC, id DESC LIMIT 500")
    for r in rows:
        r["state"] = maintenance_state(r, now)
        r["evidence"] = "DECLARED"
    return rows


def declare_maintenance(operator: str, starts_at: str, ends_at: str, description: str, actor: str,
                        site: Optional[str] = None, reference: str = "") -> int:
    start, end = parse_time(starts_at), parse_time(ends_at)
    if end <= start:
        raise ValueError("la fin doit suivre le début")
    with db.get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO operator_maintenances (operator, site, starts_at, ends_at, description, reference, declared_by, declared_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (_required(operator, "opérateur"), (site or "").strip() or None, start, end, _required(description, "description"),
             reference.strip(), _required(actor, "auteur"), _now()))
        conn.commit()
        return int(cur.lastrowid)


def cancel_maintenance(maintenance_id: int, actor: str, reason: str) -> None:
    reason = _required(reason, "motif d'annulation")
    with db.get_conn() as conn:
        cur = conn.execute("UPDATE operator_maintenances SET cancelled_by=?, cancelled_at=?, cancel_reason=?"
                           " WHERE id=? AND cancelled_at IS NULL", (_required(actor, "auteur"), _now(), reason, maintenance_id))
        conn.commit()
        if cur.rowcount != 1:
            raise LookupError("maintenance introuvable ou déjà annulée")


def relevant_maintenances(site: str, now: Optional[datetime] = None, ahead_hours: int = 24) -> List[Dict[str, Any]]:
    """Maintenances non annulées en cours ou commençant sous `ahead_hours`, pour ce site ou tous les sites."""
    ref = now or datetime.now()
    current, horizon = ref.strftime(_FMT), (ref + timedelta(hours=ahead_hours)).strftime(_FMT)
    return [m for m in list_maintenances(current)
            if m["state"] in ("ONGOING", "UPCOMING") and m["starts_at"] <= horizon and m.get("site") in (None, "", site)]


# ── Parcours de mise en service ──────────────────────────────────────────────
def commissioning_status() -> Dict[str, Any]:
    from config.vault import inspect_vault
    devices = db.list_devices()
    observed = sorted({d["site"] for d in devices if d.get("site")})
    declared = [s["name"] for s in list_sites()]
    without_device = sorted(set(declared) - set(observed))
    operators = list_operators()
    vault = inspect_vault()
    never = [d for d in devices if db.get_last_config(d["id"]) is None]
    collected = len(devices) - len(never)

    def step(key, label, state, detail, href):
        return {"id": key, "label": label, "state": state, "detail": detail, "href": href}

    steps = [
        step("sites", "Déclarer les sites",
             "TODO" if not declared else ("PARTIAL" if without_device else "DONE"),
             f"{len(declared)} déclaré(s), {len(observed)} observé(s) à l'inventaire"
             + (f" ; sans équipement : {', '.join(without_device)}" if without_device else ""), "/mise-en-service#sites"),
        step("operators", "Déclarer les opérateurs", "DONE" if operators else "TODO",
             f"{len(operators)} opérateur(s) déclaré(s)", "/mise-en-service#operateurs"),
        step("credentials", "Enregistrer les identifiants de collecte",
             "DONE" if vault.get("status") == "configured_readable" else "TODO",
             "Coffre chiffré présent et lisible (contenu jamais affiché)" if vault.get("status") == "configured_readable"
             else "Aucun coffre d'identifiants lisible", "/parametres"),
        step("collection", "Lancer la première collecte",
             "TODO" if not collected else ("DONE" if not never else "PARTIAL"),
             f"{collected} équipement(s) collecté(s) sur {len(devices)}", "/collections"),
        step("gaps", "Traiter les lacunes de connaissance", "DONE" if devices and not never else "TODO",
             f"{len(never)} équipement(s) jamais collecté(s)" if never else
             ("Aucun équipement jamais collecté" if devices else "Aucun équipement à l'inventaire"), "/couverture"),
    ]
    return {"steps": steps, "done": sum(1 for s in steps if s["state"] == "DONE"), "total": len(steps)}


# ── Deux mesures par module : code (déclaré) et couverture terrain (mesurée) ──
CODE_STATUS_SOURCE = "Déclaré par l'équipe de développement (feuille de route) ; ce n'est pas une mesure."


def module_coverage() -> Dict[str, Any]:
    devices = db.list_devices()
    total = len(devices)

    def count(fn) -> Optional[int]:
        try:
            return sum(1 for d in devices if fn(d))
        except Exception:  # noqa: BLE001 - une source illisible reste « non mesurable », jamais 0
            return None

    def module(name, code, covered, unit, scope=total):
        measurable = covered is not None and scope > 0
        return {"module": name, "code": code, "covered": covered if measurable else None, "total": scope if measurable else None,
                "field_pct": round(100.0 * covered / scope, 1) if measurable else None, "unit": unit}

    maintenances = list_maintenances()
    return {
        "modules": [
            module("Inventaire & configurations", "Livré", count(lambda d: db.get_last_config(d["id"]) is not None), "équipements collectés"),
            module("Joignabilité", "Livré", count(lambda d: bool(d.get("last_ping"))), "équipements mesurés"),
            module("Conformité CIS", "Livré", count(lambda d: db.get_latest_score(d["id"]) is not None), "équipements notés"),
            module("Vulnérabilités applicables", "Livré", count(lambda d: bool(d.get("ios_version") or d.get("os_version"))), "équipements dont la version est connue"),
            {"module": "Veille opérateurs (saisie manuelle)", "code": "Livré (saisie manuelle)", "covered": None, "total": None,
             "field_pct": None, "unit": f"{len(maintenances)} maintenance(s) déclarée(s) ; exhaustivité non mesurable"},
            {"module": "Veille normative", "code": "Absent", "covered": None, "total": None, "field_pct": None, "unit": "non mesurable"},
        ],
        "code_source": CODE_STATUS_SOURCE,
    }
