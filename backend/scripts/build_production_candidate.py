"""Construit une base CANDIDATE de production à partir d'une base SOURCE, sans jamais modifier la source.

Étapes (toutes tracées dans un rapport JSON) :
  1. empreinte de la source (chemin, taille, SHA-256, mtime) — lecture seule ;
  2. copie octet pour octet vers `--candidate` (refusée si la destination existe) ; empreinte de la copie ;
  3. sauvegarde « avant migration » (retour arrière) du candidat ;
  4. migration à blanc sur une copie jetable (durée, schéma, comptes, intégrité, clés étrangères) ;
  5. migrations RC2 appliquées au CANDIDAT uniquement (déterministes : `init_db`) ; comparées à la migration à blanc ;
  6. exercice sauvegarde → restauration → vérification (schéma, comptes, intégrité, clés étrangères, lecture critique,
     compatibilité /ready) et exercice de retour arrière (restauration de la sauvegarde pré-migration = empreinte source).

Usage : python scripts/build_production_candidate.py --source <db> --candidate <db> --workdir <dir> --report <json>
Ne démarre ni runtime, ni planificateur ; n'écrit jamais dans `--source`.
"""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Dict

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fingerprint(path: Path) -> Dict[str, Any]:
    st = path.stat()
    return {"path": str(path), "size": st.st_size, "sha256": sha256(path),
            "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))}


def _ro(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{path.as_posix()}?mode=ro&immutable=1", uri=True)


def table_counts(path: Path) -> Dict[str, int]:
    c = _ro(path)
    try:
        names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        return {n: c.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0] for n in names}
    finally:
        c.close()


def schema_signature(path: Path) -> str:
    c = _ro(path)
    try:
        rows = c.execute("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").fetchall()
        return hashlib.sha256(json.dumps(rows, ensure_ascii=False).encode("utf-8")).hexdigest()
    finally:
        c.close()


def integrity(path: Path) -> Dict[str, Any]:
    c = _ro(path)
    try:
        return {"integrity_check": c.execute("PRAGMA integrity_check").fetchone()[0],
                "foreign_key_violations": len(c.execute("PRAGMA foreign_key_check").fetchall())}
    finally:
        c.close()


def migrate(path: Path) -> Dict[str, Any]:
    """Applique les migrations RC2 (init_db) sur `path` — et SEULEMENT sur lui."""
    os.environ["NAICA_DB_PATH"] = str(path)
    from naica.database import db
    db.DB_PATH = path
    t0 = time.perf_counter()
    db.init_db()
    with db.get_conn() as conn:
        status = db.get_migration_status(conn)
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return {"duration_s": round(time.perf_counter() - t0, 3), "up_to_date": bool(status.get("up_to_date")),
            "applied_versions": [m["version"] if isinstance(m, dict) else m for m in status.get("applied_versions", [])],
            "missing_versions": status.get("missing_versions", [])}


def backup_to(src: Path, dst: Path) -> None:
    """Sauvegarde cohérente (API de sauvegarde SQLite) — sûre même avec un journal WAL."""
    s = sqlite3.connect(str(src))
    d = sqlite3.connect(str(dst))
    try:
        s.backup(d)
    finally:
        d.close()
        s.close()


def ready_compatible(path: Path) -> Dict[str, Any]:
    """Compatibilité /ready : base joignable, migrations à jour, lecture des tables critiques (aucun contact externe)."""
    os.environ["NAICA_DB_PATH"] = str(path)
    from naica.database import db
    db.DB_PATH = path
    out: Dict[str, Any] = {}
    with db.get_conn() as conn:
        out["db_reachable"] = conn.execute("SELECT 1").fetchone()[0] == 1
        out["migrations_up_to_date"] = bool(db.get_migration_status(conn).get("up_to_date"))
        out["critical_reads"] = {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                                 for t in ("devices", "configs", "operational_alerts", "assurance_outbox") if _has(conn, t)}
        out["writable"] = True
        try:
            conn.execute("CREATE TEMP TABLE _w (x)")
            conn.execute("INSERT INTO _w VALUES (1)")
        except sqlite3.Error:
            out["writable"] = False
    return out


def _has(conn: sqlite3.Connection, table: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def build(source: Path, candidate: Path, workdir: Path) -> Dict[str, Any]:
    if candidate.exists():
        raise SystemExit(f"Refus : le candidat existe déjà ({candidate}) — jamais d'écrasement.")
    if source.resolve() == candidate.resolve():
        raise SystemExit("Refus : source et candidat identiques.")
    workdir.mkdir(parents=True, exist_ok=True)
    candidate.parent.mkdir(parents=True, exist_ok=True)
    rep: Dict[str, Any] = {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S")}

    rep["source"] = fingerprint(source)
    rep["source"]["counts"] = table_counts(source)
    shutil.copy2(source, candidate)
    rep["candidate_copy"] = fingerprint(candidate)
    rep["copy_identical_to_source"] = rep["candidate_copy"]["sha256"] == rep["source"]["sha256"]

    pre = workdir / "candidate.pre-migration.bak"
    shutil.copy2(candidate, pre)               # retour arrière : copie fichier octet pour octet
    rep["pre_migration_backup"] = fingerprint(pre)

    # migration à blanc sur une copie jetable
    dry = workdir / "dry-run.db"
    shutil.copy2(source, dry)
    size_before = dry.stat().st_size
    dry_res = migrate(dry)
    dry_res.update({"size_before": size_before, "size_after": dry.stat().st_size, "schema_signature": schema_signature(dry),
                    "counts_after": table_counts(dry), **integrity(dry)})
    rep["dry_run"] = dry_res

    # migration du candidat
    size_before = candidate.stat().st_size
    res = migrate(candidate)
    res.update({"size_before": size_before, "size_after": candidate.stat().st_size, "schema_signature": schema_signature(candidate),
                "counts_after": table_counts(candidate), **integrity(candidate)})
    rep["migration"] = res
    rep["candidate_final"] = fingerprint(candidate)
    rep["migration_deterministic"] = (res["schema_signature"] == dry_res["schema_signature"]
                                      and res["counts_after"] == dry_res["counts_after"])
    rep["new_tables"] = sorted(set(res["counts_after"]) - set(rep["source"]["counts"]))
    rep["row_changes_in_existing_tables"] = {t: [rep["source"]["counts"][t], res["counts_after"].get(t)]
                                             for t in rep["source"]["counts"] if rep["source"]["counts"][t] != res["counts_after"].get(t)}
    rep["migration_dry_run_pass"] = bool(dry_res["up_to_date"] and dry_res["integrity_check"] == "ok"
                                         and dry_res["foreign_key_violations"] == 0 and rep["migration_deterministic"]
                                         and res["up_to_date"] and res["integrity_check"] == "ok")

    # sauvegarde → restauration → vérification
    bak, restored = workdir / "candidate.backup.db", workdir / "candidate.restored.db"
    for f in (bak, restored):
        if f.exists():
            f.unlink()
    backup_to(candidate, bak)
    shutil.copy2(bak, restored)
    drill = {"backup": fingerprint(bak), "restored": fingerprint(restored)}
    drill["schema_identical"] = schema_signature(restored) == res["schema_signature"]
    drill["counts_identical"] = table_counts(restored) == res["counts_after"]
    drill.update(integrity(restored))
    drill["ready_compatibility"] = ready_compatible(restored)
    drill["restored_db_valid"] = bool(drill["schema_identical"] and drill["counts_identical"] and drill["integrity_check"] == "ok"
                                      and drill["foreign_key_violations"] == 0 and drill["ready_compatibility"]["migrations_up_to_date"]
                                      and drill["ready_compatibility"]["db_reachable"])
    rep["backup_restore_drill"] = drill

    # retour arrière de la migration : la sauvegarde pré-migration restaurée == la source, octet pour octet
    rb = workdir / "candidate.rollback.db"
    if rb.exists():
        rb.unlink()
    shutil.copy2(pre, rb)
    rep["rollback_drill"] = {"restored": fingerprint(rb), "identical_to_source": sha256(rb) == rep["source"]["sha256"],
                             "rc2_tables_absent": not (set(rep["new_tables"]) & set(table_counts(rb)))}

    rep["source_unchanged"] = fingerprint(source)["sha256"] == rep["source"]["sha256"]
    return rep


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", required=True)
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--report", required=True)
    a = ap.parse_args()
    rep = build(Path(a.source), Path(a.candidate), Path(a.workdir))
    Path(a.report).write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: rep[k] for k in ("copy_identical_to_source", "migration_deterministic", "migration_dry_run_pass",
                                          "source_unchanged")}, ensure_ascii=False))


if __name__ == "__main__":
    main()
