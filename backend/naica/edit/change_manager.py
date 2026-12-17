"""
NAICA — Module 1 : Automatisation, Change Management (CAB 4-yeux) & Config Vault.

Fournit :
1. Config Vault : inventaire des configurations archivées, historique de versions,
   diff unifié entre deux versions et export propre de restauration matériel.
2. Change Management (CAB 4-yeux) : création de demandes de changement en DRAFT,
   génération automatique d'un plan de rollback Cisco (reload in 10 / configure replace),
   validation Dry-Run (garde-fous syntaxiques + vérification des équipements cibles),
   et approbation stricte à 4 yeux (approver != created_by sauf override explicite).
"""

from __future__ import annotations

import difflib
import json
import re
from typing import Any, Dict, List, Optional, Sequence, Union

from naica.database import db
from naica.edit import guardrails

VALID_STATUSES = frozenset(
    {"DRAFT", "DRY_RUN_OK", "APPROVED", "EXECUTED", "ROLLED_BACK", "REJECTED"}
)

# Commandes critiques bloquées en Dry-Run (en complément de guardrails.BLACKLIST)
_DANGEROUS_PATTERNS: List[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^\s*write\s+erase\b", re.IGNORECASE), "Commande destructive interdite : 'write erase'"),
    (re.compile(r"^\s*erase\s+startup-config\b", re.IGNORECASE), "Commande destructive interdite : 'erase startup-config'"),
    (re.compile(r"^\s*reload\b(?!\s+in\s+\d+)", re.IGNORECASE), "Redémarrage immédiat interdit : utiliser 'reload in <min>'"),
    (re.compile(r"^\s*no\s+ip\s+routing\b", re.IGNORECASE), "Désactivation du routage interdite : 'no ip routing'"),
    (re.compile(r"^\s*delete\s+(flash|nvram)", re.IGNORECASE), "Suppression flash/nvram interdite"),
    (re.compile(r"^\s*format\b", re.IGNORECASE), "Formatage mémoire interdit"),
]

# Heuristique d'interface uplink (si le device n'a pas de show_trunk/CDP en base)
_UPLINK_IFACE_RE = re.compile(
    r"^\s*interface\s+(ten\S*|twent\S*|forty\S*|hundred\S*|po(?:rt-channel)?\s*\d+|gi(?:gabitethernet)?\s*\d+/\d+/(?:49|50|51|52)|(?:gi(?:gabitethernet)?|fa(?:stethernet)?)\s*0/(?:1|2|24|25|26|27|28|49|50|51|52))\b",
    re.IGNORECASE,
)
_IFACE_HEADER_RE = re.compile(r"^\s*interface\s+(.+)$", re.IGNORECASE)
_SHUTDOWN_RE = re.compile(r"^\s*shutdown\b", re.IGNORECASE)
_UPLINK_DESC_HINT = re.compile(r"\b(uplink|trunk|core|dist|interco|wan|fw|firewall)\b", re.IGNORECASE)


def ensure_change_tables() -> None:
    """Crée idempotemment la table SQLite netops_change_requests et ses index."""
    with db.get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS netops_change_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                site TEXT,
                target_devices_json TEXT NOT NULL,
                commands_text TEXT NOT NULL,
                rollback_commands_text TEXT NOT NULL,
                dry_run_result_json TEXT,
                status TEXT NOT NULL DEFAULT 'DRAFT',
                created_by TEXT NOT NULL,
                approved_by TEXT,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_netops_cr_status ON netops_change_requests(status, id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_netops_cr_site ON netops_change_requests(site, id)"
        )


# =====================================================================
# 1. Config Vault & Diff
# =====================================================================


def list_vault_devices(site: Optional[str] = None) -> List[Dict[str, Any]]:
    """Liste les équipements avec nombre de versions archivées, dernier checksum et date de collecte."""
    params: List[Any] = []
    where_clause = ""
    if site and site.strip():
        where_clause = "WHERE LOWER(d.site) = LOWER(?)"
        params.append(site.strip())

    sql = f"""
        SELECT
            d.id AS device_id,
            d.hostname,
            d.ip,
            d.site,
            d.model,
            d.role,
            d.ios_version,
            COALESCE(agg.version_count, 0) AS version_count,
            latest.id AS latest_config_id,
            latest.checksum AS latest_checksum,
            latest.collected_at AS latest_collected_at,
            OCTET_LENGTH(COALESCE(latest.running_config, '')) AS latest_size_bytes
        FROM devices d
        LEFT JOIN (
            SELECT device_id, COUNT(*) AS version_count, MAX(id) AS max_id
            FROM configs
            GROUP BY device_id
        ) agg ON agg.device_id = d.id
        LEFT JOIN configs latest ON latest.id = agg.max_id
        {where_clause}
        ORDER BY d.site ASC, d.hostname ASC
    """
    with db.get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [
        {
            "device_id": r["device_id"],
            "hostname": r["hostname"],
            "ip": r["ip"],
            "site": r["site"],
            "model": r["model"],
            "role": r["role"],
            "ios_version": r["ios_version"],
            "version_count": int(r["version_count"] or 0),
            "latest_config_id": r["latest_config_id"],
            "latest_checksum": r["latest_checksum"],
            "latest_collected_at": r["latest_collected_at"],
            "latest_size_bytes": int(r["latest_size_bytes"] or 0) if r["latest_config_id"] else 0,
        }
        for r in rows
    ]


def list_device_versions(device_id: int) -> List[Dict[str, Any]]:
    """Liste toutes les versions archivées d'un équipement dans la table configs (plus récentes en premier)."""
    with db.get_conn() as conn:
        dev = conn.execute("SELECT id FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not dev:
            raise LookupError(f"Équipement introuvable (id={device_id})")
        rows = conn.execute(
            """
            SELECT id, device_id, collected_at, checksum, running_config
            FROM configs
            WHERE device_id = ?
            ORDER BY id DESC
            """,
            (device_id,),
        ).fetchall()

    versions: List[Dict[str, Any]] = []
    for r in rows:
        cfg_text = r["running_config"] or ""
        versions.append(
            {
                "id": r["id"],
                "device_id": r["device_id"],
                "collected_at": r["collected_at"],
                "checksum": r["checksum"],
                "size_bytes": len(cfg_text.encode("utf-8")),
                "line_count": len(cfg_text.splitlines()) if cfg_text else 0,
            }
        )
    return versions


def diff_device_versions(device_id: int, from_id: int, to_id: int) -> Dict[str, Any]:
    """Calcule le diff unifié entre deux versions archivées (running_config) d'un équipement."""
    with db.get_conn() as conn:
        dev = conn.execute(
            "SELECT id, hostname, site, model FROM devices WHERE id = ?", (device_id,)
        ).fetchone()
        if not dev:
            raise LookupError(f"Équipement introuvable (id={device_id})")

        c_from = conn.execute(
            "SELECT id, collected_at, checksum, running_config FROM configs WHERE id = ? AND device_id = ?",
            (from_id, device_id),
        ).fetchone()
        c_to = conn.execute(
            "SELECT id, collected_at, checksum, running_config FROM configs WHERE id = ? AND device_id = ?",
            (to_id, device_id),
        ).fetchone()

    if not c_from:
        raise LookupError(f"Version source introuvable (id={from_id}) pour l'équipement {device_id}")
    if not c_to:
        raise LookupError(f"Version cible introuvable (id={to_id}) pour l'équipement {device_id}")

    from_lines = (c_from["running_config"] or "").splitlines(keepends=True)
    to_lines = (c_to["running_config"] or "").splitlines(keepends=True)

    diff_lines = list(
        difflib.unified_diff(
            from_lines,
            to_lines,
            fromfile=f"{dev['hostname']} (v{c_from['id']} — {c_from['collected_at']})",
            tofile=f"{dev['hostname']} (v{c_to['id']} — {c_to['collected_at']})",
            lineterm="\n",
        )
    )
    diff_text = "".join(diff_lines)

    added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))

    return {
        "device_id": dev["id"],
        "hostname": dev["hostname"],
        "site": dev["site"],
        "from_id": c_from["id"],
        "to_id": c_to["id"],
        "from_collected_at": c_from["collected_at"],
        "to_collected_at": c_to["collected_at"],
        "from_checksum": c_from["checksum"],
        "to_checksum": c_to["checksum"],
        "added_lines": added,
        "removed_lines": removed,
        "has_changes": bool(diff_text),
        "diff_text": diff_text,
    }


def _clean_restore_config(raw_config: str) -> str:
    """Nettoie les en-têtes parasites (Building configuration..., Current configuration...) pour restauration."""
    lines = (raw_config or "").splitlines()
    cleaned: List[str] = []
    skip_prefix = True
    for line in lines:
        stripped = line.strip()
        if skip_prefix:
            if (
                not stripped
                or stripped.startswith("Building configuration")
                or stripped.startswith("Current configuration")
                or stripped.startswith("Last configuration change")
                or stripped.startswith("NVRAM config last updated")
            ):
                continue
            skip_prefix = False
        cleaned.append(line)
    return "\n".join(cleaned).strip() + ("\n" if cleaned else "")


def export_restore_config(device_id: int, version_id: Optional[int] = None) -> Dict[str, Any]:
    """Exporte une configuration propre + métadonnées pour remplacement de switch/routeur."""
    with db.get_conn() as conn:
        dev = conn.execute(
            "SELECT id, hostname, ip, site, model, ios_version, serial FROM devices WHERE id = ?",
            (device_id,),
        ).fetchone()
        if not dev:
            raise LookupError(f"Équipement introuvable (id={device_id})")

        if version_id is not None:
            cfg = conn.execute(
                "SELECT id, collected_at, checksum, running_config FROM configs WHERE id = ? AND device_id = ?",
                (version_id, device_id),
            ).fetchone()
        else:
            cfg = conn.execute(
                "SELECT id, collected_at, checksum, running_config FROM configs WHERE device_id = ? ORDER BY id DESC LIMIT 1",
                (device_id,),
            ).fetchone()

    if not cfg:
        raise LookupError(
            f"Aucune configuration archivée trouvée pour {dev['hostname']}"
            + (f" (version {version_id})" if version_id is not None else "")
        )

    clean_text = _clean_restore_config(cfg["running_config"] or "")
    safe_host = re.sub(r"[^A-Za-z0-9._-]+", "_", dev["hostname"] or f"device_{device_id}")
    filename = f"{safe_host}_v{cfg['id']}_restore.cfg"

    restore_instructions = (
        f"! === Procédure de restauration matériel NAICA — {dev['hostname']} ===\n"
        f"! Modèle : {dev['model'] or 'Non renseigné'} | IOS : {dev['ios_version'] or 'Non renseigné'}\n"
        f"! Version archivée : #{cfg['id']} ({cfg['collected_at']}) | SHA256 : {cfg['checksum'] or 'N/A'}\n"
        f"! 1. Copier le fichier sur le nouvel équipement : copy tftp://<SERVEUR>/{filename} flash:{filename}\n"
        f"! 2. Vérifier l'intégrité avant application : more flash:{filename}\n"
        f"! 3. Appliquer avec rollback automatique (10 min) : configure replace flash:{filename} force revert trigger timer 10\n"
        f"! 4. Confirmer après validation de la connectivité : configure confirm && write memory\n"
    )

    return {
        "device_id": dev["id"],
        "hostname": dev["hostname"],
        "ip": dev["ip"],
        "site": dev["site"],
        "model": dev["model"],
        "ios_version": dev["ios_version"],
        "serial": dev["serial"],
        "version_id": cfg["id"],
        "collected_at": cfg["collected_at"],
        "checksum": cfg["checksum"],
        "size_bytes": len(clean_text.encode("utf-8")),
        "filename": filename,
        "config_text": clean_text,
        "restore_instructions": restore_instructions,
    }


# =====================================================================
# 2. Change Management (CAB 4-yeux & Rollback)
# =====================================================================


def _generate_cisco_rollback_plan(
    target_hostnames: Sequence[str],
    commands_text: str,
) -> str:
    """Génère un plan de rollback Cisco sécurisé (reload in 10 + configure replace)."""
    targets_label = ", ".join(target_hostnames) if target_hostnames else "équipement(s) cible(s)"
    lines = [
        f"! === PLAN DE ROLLBACK AUTOMATIQUE NAICA ({targets_label}) ===",
        "! Phase 1 — Pré-changement (filet de sécurité avant toute modification) :",
        "write memory",
        "copy running-config flash:naica-pre-change.cfg",
        "reload in 10",
        "!",
        "! Phase 2 — Si perte d'accès ou anomalie détectée :",
        "!   Option A (Cisco IOS avec Archive/Replace) :",
        "configure replace flash:naica-pre-change.cfg force",
        "!   Option B (Repli automatique si coupure SSH/Telnet) :",
        "!   Attendre l'expiration du timer 'reload in 10' (restauration startup-config).",
        "!",
        "! Phase 3 — Post-validation (si tout est conforme) :",
        "reload cancel",
        "write memory",
    ]

    # Ajoute des contre-commandes indicatives si des lignes simples sont identifiables
    inverse_hints: List[str] = []
    for raw in commands_text.splitlines():
        cmd = raw.strip()
        if not cmd or cmd.startswith("!"):
            continue
        low = cmd.lower()
        if low.startswith("interface ") or low.startswith("router ") or low.startswith("line "):
            inverse_hints.append(cmd)
        elif low.startswith("no "):
            inverse_hints.append(f"  ! Restaurer si nécessaire : {cmd[3:].strip()}")
        elif not low.startswith(("end", "exit", "configure ", "write", "do ")):
            inverse_hints.append(f"  ! Contre-commande indicative : no {cmd}")

    if inverse_hints:
        lines.append("!")
        lines.append("! Contre-commandes indicatives (à vérifier avant exécution) :")
        lines.extend(inverse_hints[:30])

    return "\n".join(lines) + "\n"


def _row_to_change_dict(row: Any) -> Dict[str, Any]:
    try:
        targets = json.loads(row["target_devices_json"] or "[]")
    except Exception:
        targets = []
    dry_run = None
    if row["dry_run_result_json"]:
        try:
            dry_run = json.loads(row["dry_run_result_json"])
        except Exception:
            dry_run = None
    return {
        "id": row["id"],
        "title": row["title"],
        "site": row["site"],
        "target_devices": targets,
        "commands_text": row["commands_text"],
        "rollback_commands_text": row["rollback_commands_text"],
        "dry_run_result": dry_run,
        "status": row["status"],
        "created_by": row["created_by"],
        "approved_by": row["approved_by"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def create_change_request(
    title: str,
    site: Optional[str],
    target_hostnames: Sequence[str],
    commands: Union[str, Sequence[str]],
    created_by: str,
) -> Dict[str, Any]:
    """Crée une demande de changement en statut DRAFT avec plan de rollback Cisco généré."""
    ensure_change_tables()

    clean_title = (title or "").strip()
    if not clean_title:
        raise ValueError("Le titre du changement est obligatoire")

    clean_creator = (created_by or "").strip()
    if not clean_creator:
        raise ValueError("L'auteur du changement (created_by) est obligatoire")

    clean_targets = [h.strip() for h in target_hostnames if h and h.strip()]
    if not clean_targets:
        raise ValueError("Au moins un équipement cible est requis")

    if isinstance(commands, str):
        commands_text = commands.strip()
    else:
        commands_text = "\n".join(c.rstrip() for c in commands if c is not None).strip()
    if not commands_text:
        raise ValueError("Les commandes à appliquer ne peuvent pas être vides")

    rollback_text = _generate_cisco_rollback_plan(clean_targets, commands_text)
    now = db._now()

    with db.get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO netops_change_requests (
                title, site, target_devices_json, commands_text, rollback_commands_text,
                dry_run_result_json, status, created_by, approved_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, NULL, 'DRAFT', ?, NULL, ?, ?)
            """,
            (
                clean_title,
                (site or "").strip() or None,
                json.dumps(clean_targets, ensure_ascii=False),
                commands_text,
                rollback_text,
                clean_creator,
                now,
                now,
            ),
        )
        change_id = cur.lastrowid
        row = conn.execute(
            "SELECT * FROM netops_change_requests WHERE id = ?", (change_id,)
        ).fetchone()

    return _row_to_change_dict(row)


def _analyze_commands_safety(
    commands_lines: List[str],
    device_rows: List[Dict[str, Any]],
) -> tuple[List[str], List[str]]:
    """Analyse les commandes : retourne (blocking_issues, warnings)."""
    blocking: List[str] = []
    warnings: List[str] = []
    seen_blocking: set[str] = set()

    def add_blocking(msg: str) -> None:
        if msg not in seen_blocking:
            seen_blocking.add(msg)
            blocking.append(msg)

    # 1. Vérification syntaxique globale (commandes destructrices + shutdown sur uplink heuristique)
    current_iface_line: Optional[str] = None
    current_iface_is_uplink = False

    for idx, raw in enumerate(commands_lines, start=1):
        line = raw.strip()
        if not line or line.startswith("!"):
            continue

        for pat, reason in _DANGEROUS_PATTERNS:
            if pat.search(line):
                add_blocking(f"Ligne {idx} (« {line} ») : {reason}")

        m_iface = _IFACE_HEADER_RE.match(line)
        if m_iface:
            current_iface_line = m_iface.group(1).strip()
            current_iface_is_uplink = bool(_UPLINK_IFACE_RE.match(line))
            continue

        if line.lower() in ("exit", "end"):
            current_iface_line = None
            current_iface_is_uplink = False
            continue

        if current_iface_line and _UPLINK_DESC_HINT.search(line) and line.lower().startswith("description"):
            current_iface_is_uplink = True

        if _SHUTDOWN_RE.match(line) and not line.lower().startswith("no "):
            if current_iface_is_uplink:
                add_blocking(
                    f"Ligne {idx} (« shutdown » sur {current_iface_line}) : "
                    f"coupure d'interface uplink/trunk interdite"
                )
            elif current_iface_line:
                warnings.append(
                    f"Ligne {idx} : 'shutdown' détecté sur {current_iface_line} — vérifier qu'il ne s'agit pas d'un lien critique"
                )

    # 2. Vérification via guardrails.check_commands (ports trunks/CDP réels + blacklist complète)
    if device_rows:
        for dev in device_rows:
            violations = guardrails.check_commands(commands_lines, device_id=dev["id"])
            for v in violations:
                add_blocking(f"[{dev['hostname']}] {v}")
    else:
        for v in guardrails.check_commands(commands_lines, device_id=None):
            add_blocking(v)

    return blocking, warnings


def run_dry_run(change_id: int) -> Dict[str, Any]:
    """Exécute la validation Dry-Run d'une demande de changement.

    Vérifie :
    - l'existence de tous les équipements cibles dans la base SQLite ;
    - la sûreté syntaxique des commandes (commandes destructrices, placeholders, shutdown uplink).
    Passe le statut à DRY_RUN_OK si aucun problème bloquant n'est détecté.
    """
    ensure_change_tables()

    with db.get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM netops_change_requests WHERE id = ?", (change_id,)
        ).fetchone()
        if not row:
            raise LookupError(f"Demande de changement introuvable (id={change_id})")

        change = _row_to_change_dict(row)
        targets: List[str] = change["target_devices"]

        found_devices: List[Dict[str, Any]] = []
        missing_devices: List[str] = []
        for hostname in targets:
            dev = conn.execute(
                "SELECT id, hostname, ip, site, model FROM devices WHERE LOWER(hostname) = LOWER(?)",
                (hostname,),
            ).fetchone()
            if dev:
                found_devices.append(
                    {
                        "id": dev["id"],
                        "hostname": dev["hostname"],
                        "ip": dev["ip"],
                        "site": dev["site"],
                        "model": dev["model"],
                    }
                )
            else:
                missing_devices.append(hostname)

    commands_lines = (change["commands_text"] or "").splitlines()
    blocking_issues, warnings = _analyze_commands_safety(commands_lines, found_devices)

    for missing in missing_devices:
        blocking_issues.append(f"Équipement cible introuvable en base NAICA : {missing}")

    ok = len(blocking_issues) == 0
    checked_at = db._now()
    new_status = "DRY_RUN_OK" if ok else "DRAFT"

    dry_run_result = {
        "ok": ok,
        "checked_at": checked_at,
        "found_devices": found_devices,
        "missing_devices": missing_devices,
        "blocking_issues": blocking_issues,
        "warnings": warnings,
        "command_count": sum(
            1 for ln in commands_lines if ln.strip() and not ln.strip().startswith("!")
        ),
    }

    with db.get_conn() as conn:
        conn.execute(
            """
            UPDATE netops_change_requests
            SET dry_run_result_json = ?, status = ?, updated_at = ?
            WHERE id = ?
            """,
            (json.dumps(dry_run_result, ensure_ascii=False), new_status, checked_at, change_id),
        )
        updated = conn.execute(
            "SELECT * FROM netops_change_requests WHERE id = ?", (change_id,)
        ).fetchone()

    return {
        "change": _row_to_change_dict(updated),
        "dry_run": dry_run_result,
    }


def approve_change_request(
    change_id: int,
    approver: str,
    single_admin_override: bool = False,
) -> Dict[str, Any]:
    """Approuve une demande de changement en appliquant la règle des 4 yeux (CAB).

    - Refuse si le statut n'est pas DRY_RUN_OK.
    - Refuse si approver == created_by (sauf si single_admin_override=True est explicitement passé).
    """
    ensure_change_tables()

    clean_approver = (approver or "").strip()
    if not clean_approver:
        raise ValueError("L'approbateur est obligatoire")

    with db.get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM netops_change_requests WHERE id = ?", (change_id,)
        ).fetchone()
        if not row:
            raise LookupError(f"Demande de changement introuvable (id={change_id})")

        status = row["status"]
        if status != "DRY_RUN_OK":
            raise ValueError(
                f"Approbation impossible : la demande #{change_id} est en statut '{status}' "
                f"(un Dry-Run validé 'DRY_RUN_OK' est requis avant approbation)."
            )

        creator = (row["created_by"] or "").strip()
        if creator.lower() == clean_approver.lower() and not single_admin_override:
            raise PermissionError(
                f"Règle des 4 yeux (CAB) : l'auteur '{creator}' ne peut pas approuver sa propre demande "
                f"(sauf override administrateur unique explicitement activé)."
            )

        now = db._now()
        approved_label = (
            f"{clean_approver} (single-admin-override)"
            if (creator.lower() == clean_approver.lower() and single_admin_override)
            else clean_approver
        )
        conn.execute(
            """
            UPDATE netops_change_requests
            SET status = 'APPROVED', approved_by = ?, updated_at = ?
            WHERE id = ?
            """,
            (approved_label, now, change_id),
        )
        updated = conn.execute(
            "SELECT * FROM netops_change_requests WHERE id = ?", (change_id,)
        ).fetchone()

    return _row_to_change_dict(updated)


def executable_commands(text_or_lines: Any) -> List[str]:
    """Lignes réellement envoyées à l'équipement (sans lignes vides ni commentaires)."""
    lines = text_or_lines.splitlines() if isinstance(text_or_lines, str) else list(text_or_lines)
    return [ln.rstrip() for ln in lines if ln.strip() and not ln.strip().startswith("!")]


def get_change_request(change_id: int) -> Optional[Dict[str, Any]]:
    ensure_change_tables()
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM netops_change_requests WHERE id = ?", (change_id,)).fetchone()
    return _row_to_change_dict(row) if row else None


def execution_refusal(change_id: int, hostname: str, commands: Sequence[str]) -> Optional[str]:
    """Raison pour laquelle ces commandes ne peuvent pas partir sur cet équipement ; None = autorisé."""
    change = get_change_request(change_id)
    if not change:
        return f"demande #{change_id} introuvable"
    if change["status"] != "APPROVED":
        return f"demande #{change_id} au statut {change['status']} (APPROVED requis)"
    if hostname.lower() not in {h.lower() for h in change["target_devices"]}:
        return f"{hostname} n'est pas visé par la demande #{change_id}"
    if executable_commands(commands) != executable_commands(change["commands_text"]):
        return f"commandes différentes de celles approuvées dans la demande #{change_id}"
    return None


def execute_change(change_id: int, requested_by: str, save_config: bool = False, auto_rollback: bool = True) -> Dict[str, Any]:
    """Met en file l'application d'une demande approuvée, équipement par équipement (les réussites ne sont pas rejouées)."""
    from naica.edit import executor
    change = get_change_request(change_id)
    if not change:
        raise LookupError(f"Demande de changement introuvable (id={change_id})")
    if change["status"] != "APPROVED":
        raise ValueError(f"Exécution impossible : statut '{change['status']}' (APPROVED requis)")
    jobs = db.list_change_jobs(change_id)
    if any(j["status"] in ("queued", "running") for j in jobs):
        raise ValueError("Une exécution de cette demande est déjà en cours")
    done = {j["hostname"].lower() for j in jobs if j["status"] == "success"}
    commands = executable_commands(change["commands_text"])
    results = []
    for host in change["target_devices"]:
        if host.lower() in done:
            continue
        res = executor.submit_job(host, commands, requested_by=requested_by, dry_run=False, save_config=save_config,
                                  change_id=change_id, auto_rollback=auto_rollback)
        results.append({"hostname": host, **res})
        if res["status"] == "refused":
            break
    return {"change_id": change_id, "jobs": results}


def sync_execution_status(change_id: int) -> Optional[str]:
    """EXECUTED si tous les équipements ont réussi ; ROLLED_BACK si tout ce qui a été tenté a été annulé ; sinon inchangé."""
    change = get_change_request(change_id)
    if not change or change["status"] != "APPROVED":
        return change["status"] if change else None
    jobs = db.list_change_jobs(change_id)
    if not jobs or any(j["status"] in ("queued", "running") for j in jobs):
        return change["status"]
    latest = {j["hostname"].lower(): j for j in jobs}
    targets = [h.lower() for h in change["target_devices"]]
    states = [latest[h] for h in targets if h in latest]
    new = None
    if len(states) == len(targets) and all(j["status"] == "success" for j in states):
        new = "EXECUTED"
    elif any(j.get("rollback_state") == "reverted" for j in states) and not any(j["status"] == "success" for j in states):
        new = "ROLLED_BACK"
    if new:
        with db.get_conn() as conn:
            conn.execute("UPDATE netops_change_requests SET status = ?, updated_at = ? WHERE id = ?", (new, db._now(), change_id))
    return new or change["status"]


def list_change_requests(status: Optional[str] = None) -> List[Dict[str, Any]]:
    """Liste les demandes de changement CAB, optionnellement filtrées par statut."""
    params: List[Any] = []
    where_clause = ""
    if status and status.strip():
        norm = status.strip().upper()
        if norm not in VALID_STATUSES:
            raise ValueError(f"Statut invalide : {status}")
        where_clause = "WHERE status = ?"
        params.append(norm)

    with db.get_conn() as conn:
        # lecture seule : aucune table créée par un GET ; sans table, aucune demande n'a jamais été saisie
        if not db.table_exists(conn, "netops_change_requests"):
            return []
        rows = conn.execute(
            f"SELECT * FROM netops_change_requests {where_clause} ORDER BY id DESC",
            params,
        ).fetchall()

    return [_row_to_change_dict(r) for r in rows]
