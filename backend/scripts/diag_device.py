#!/usr/bin/env python3
"""
NAICA — Diagnostic du pipeline collecte -> analyse -> score, pour UN équipement.

Répond à la question « j'ai corrigé l'équipement, pourquoi le score ne bouge pas ? »
en montrant, étape par étape, où la chaîne s'interrompt :

  1. fiche en base (protocole, utilisateur, joignabilité)
  2. identifiants réellement utilisés par la collecte (résolution inventaire + coffre)
  3. configurations collectées (la dernière est-elle récente ? contient-elle la correction ?)
  4. celle que l'analyse relit réellement
  5. scores enregistrés
  6. non-conformités actives
  7. derniers travaux d'édition

Lecture seule : n'écrit rien, ne se connecte à aucun équipement.

    python scripts/diag_device.py CM0401PoE08
    python scripts/diag_device.py CM0401PoE08 --grep "enable secret" --grep "access-class"
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from naica.database import db, init_db


def _line(t: str = "") -> None:
    print(t)


def main() -> int:
    ap = argparse.ArgumentParser(description="Diagnostic collecte/analyse/score d'un équipement.")
    ap.add_argument("hostname")
    ap.add_argument("--grep", action="append", default=[],
                    help="Motif à rechercher dans la dernière config (répétable).")
    ap.add_argument("--configs", type=int, default=5, help="Nombre de configs à lister.")
    args = ap.parse_args()

    init_db()
    host = args.hostname

    dev = db.get_device_by_hostname(host)
    if not dev:
        print(f"Équipement introuvable en base : {host}")
        return 1

    _line("=" * 78)
    _line(f"DIAGNOSTIC — {host}")
    _line("=" * 78)

    # 1. Fiche en base
    _line("\n[1] Fiche en base")
    for k in ("id", "ip", "site", "role", "protocol", "username", "is_reachable",
              "last_seen", "model", "ios_version"):
        _line(f"    {k:<16} {dev.get(k)}")
    if not dev.get("username"):
        _line("    /!\\ username VIDE -> la collecte utilisera le défaut 'admin'.")
    if not dev.get("is_reachable"):
        _line("    /!\\ équipement marqué HORS LIGNE -> la dernière collecte a échoué.")

    # 2. Identifiants réellement utilisés par la collecte
    _line("\n[2] Ce que la collecte utilisera réellement (inventaire + base + coffre)")
    try:
        from config.loader import get_device
        d = get_device(host)
        _line(f"    ip               {d.get('ip')}")
        _line(f"    protocol         {d.get('protocol')}")
        _line(f"    username         {d.get('username') or '(vide -> admin)'}")
        _line(f"    mot de passe     {'défini' if d.get('password') else 'ABSENT'}")
        _line(f"    enable           {'défini' if d.get('enable_password') else 'absent'}")
        _line(f"    via rebond       {bool(d.get('jump_host'))}")
    except Exception as e:
        _line(f"    ERREUR de résolution : {e}")

    # 3. Configurations collectées
    _line(f"\n[3] {args.configs} dernières configurations collectées")
    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT id, collected_at, checksum, LENGTH(running_config) AS n "
            "FROM configs WHERE device_id=? ORDER BY id DESC LIMIT ?",
            (dev["id"], args.configs),
        ).fetchall()
    if not rows:
        _line("    AUCUNE configuration -> l'analyse ignore cet équipement (pas de score possible).")
    for r in rows:
        _line(f"    id={r['id']:<7} {r['collected_at']}   {r['checksum'][:12]}…  {r['n']} caractères")
    if len(rows) >= 2 and rows[0]["checksum"] == rows[1]["checksum"]:
        _line("    (les deux dernières sont identiques : aucun changement détecté)")

    # 4. Celle que l'analyse relit
    _line("\n[4] Configuration relue par l'analyse")
    latest = db.get_latest_config(dev["id"])
    if not latest:
        _line("    aucune")
    else:
        _line(f"    id={latest['id']}  collectée le {latest['collected_at']}")
        if rows and latest["id"] != rows[0]["id"]:
            _line(f"    /!\\ INCOHÉRENCE : la plus récente est id={rows[0]['id']} "
                  f"mais l'analyse relit id={latest['id']}")
        rc = latest.get("running_config") or ""
        motifs = args.grep or ["enable secret", "service password-encryption",
                               "access-class", "bpduguard", "transport input"]
        _line("    Lignes correspondantes dans cette configuration :")
        for m in motifs:
            hits = [l.strip() for l in rc.splitlines() if m.lower() in l.lower()][:3]
            if hits:
                for h in hits:
                    _line(f"      | {h}")
            else:
                _line(f"      | (aucune ligne contenant « {m} »)")

    # 5. Scores
    _line("\n[5] 5 derniers scores enregistrés")
    with db.get_conn() as conn:
        srows = conn.execute(
            "SELECT scored_at, score FROM compliance_scores WHERE device_id=? "
            "ORDER BY id DESC LIMIT 5", (dev["id"],),
        ).fetchall()
    if not srows:
        _line("    aucun score -> l'analyse n'a jamais abouti pour cet équipement.")
    for r in srows:
        _line(f"    {r['scored_at']}   {r['score']}/100")

    # 6. Non-conformités actives
    _line("\n[6] Non-conformités actives")
    findings = db.list_active_findings(device_id=dev["id"])
    if not findings:
        _line("    aucune")
    else:
        from collections import Counter
        pen = {"CRITIQUE": 15, "HAUTE": 8, "MOYENNE": 3}
        total = 0
        for f in findings:
            w = pen.get((f.get("severity") or "").upper(), 0)
            total += w
            _line(f"    -{w:<3} {f.get('rule_id'):<22} [{f.get('severity')}] {f.get('rule_name')}")
        _line(f"    -> pénalité totale {total} -> score attendu {max(0, 100 - total)}/100")
        _line(f"       ({dict(Counter(f.get('severity') for f in findings))})")

    # 6bis. LE contrôle décisif : rejouer le moteur sur la config stockée et comparer
    _line("\n[6bis] Verdict du moteur REJOUÉ maintenant sur la configuration ci-dessus")
    if latest and (latest.get("running_config") or "").strip():
        from naica.analyze.cis_engine import RULES, RULE_FUNCS
        stored = {f.get("rule_id") for f in findings}
        now_nc, ecarts = set(), []
        for rule_id, func in RULE_FUNCS.items():
            try:
                compliant, justification, _ = func(latest["running_config"])
            except Exception as e:
                compliant, justification = False, f"erreur règle : {e}"
            if not compliant:
                now_nc.add(rule_id)
            etat = "conforme" if compliant else "NON conforme"
            marque = " "
            if not compliant and rule_id not in stored:
                marque, _ = "+", ecarts.append(f"{rule_id} devrait être NC mais ne l'est pas en base")
            if compliant and rule_id in stored:
                marque, _ = "-", ecarts.append(f"{rule_id} est CORRIGÉE mais reste comptée en base")
            _line(f"    {marque} {rule_id:<22} {etat:<13} {justification[:52]}")

        pen = {"CRITIQUE": 15, "HAUTE": 8, "MOYENNE": 3}
        score_reel = max(0, 100 - sum(pen.get(RULES[r]["severity"], 0) for r in now_nc))
        _line(f"\n    Score que donnerait une analyse relancée : {score_reel}/100")
        if ecarts:
            _line("    /!\\ ÉCART entre le moteur et ce qui est enregistré :")
            for e in ecarts:
                _line(f"        - {e}")
            _line("        => l'analyse n'a PAS été rejouée depuis la dernière collecte.")
            _line("        => relancez une collecte ciblée : le score passera à "
                  f"{score_reel}/100.")
        else:
            _line("    Aucun écart : le score enregistré reflète bien la configuration stockée.")
            _line("    Si l'équipement a été corrigé depuis, c'est que la CONFIG n'a pas été")
            _line("    re-collectée (voir [1] joignabilité et [3] date de la dernière config).")
    else:
        _line("    (pas de configuration à analyser)")

    # 7. Travaux d'édition
    _line("\n[7] 5 derniers travaux d'édition")
    with db.get_conn() as conn:
        jrows = conn.execute(
            "SELECT id, status, created_at, finished_at, error FROM edit_jobs "
            "WHERE hostname=? ORDER BY id DESC LIMIT 5", (host,),
        ).fetchall()
    if not jrows:
        _line("    aucun")
    for r in jrows:
        _line(f"    job {r['id']:<5} {r['status']:<12} {r['created_at']}  {(r['error'] or '')[:60]}")

    # Conclusion
    _line("\n" + "-" * 78)
    _line("LECTURE DU RÉSULTAT")
    if not dev.get("username"):
        _line("  -> Renseignez l'utilisateur SSH sur la fiche (Parc > crayon), sinon la")
        _line("     collecte tente 'cisco' et l'authentification échoue.")
    if not dev.get("is_reachable"):
        _line("  -> Équipement hors ligne : tant que la collecte échoue, aucune nouvelle")
        _line("     configuration n'arrive et le score reste figé sur l'ancienne analyse.")
    if rows and latest and latest["id"] == rows[0]["id"]:
        _line("  -> L'analyse relit bien la configuration la plus récente.")
    _line("  -> Si la config la plus récente contient déjà vos corrections mais que le")
    _line("     score n'a pas bougé, relancez une collecte ciblée sur cet équipement :")
    _line(f"     l'analyse est rejouée juste après (page Collectes, cible = {host}).")
    _line("-" * 78)
    return 0


if __name__ == "__main__":
    sys.exit(main())
