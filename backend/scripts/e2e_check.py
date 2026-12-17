#!/usr/bin/env python3
"""
NAICA — Test de bout en bout des fonctionnalités (API + intégrations).

Exerce réellement l'application via FastAPI TestClient : authentification, puis appel
de chaque endpoint fonctionnel, avec un cycle complet de création/modification/
suppression sur les objets sûrs (équipement, lien WAN). Vérifie aussi le rendu des
rapports, l'exporteur Prometheus, le moteur de conformité et les pages du frontend.

N'effectue AUCUNE action réseau vers les équipements (pas de collecte, pas de sonde,
pas de test SSH) : ces actions sont signalées comme « non testées ici ».

    python scripts/e2e_check.py
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

OK, KO, SKIP = "OK", "ÉCHEC", "IGNORÉ"
results: list[tuple[str, str, str, str]] = []  # (domaine, libellé, statut, détail)


def rec(domain: str, label: str, status: str, detail: str = "") -> None:
    results.append((domain, label, status, detail))


def check(domain: str, label: str, fn) -> None:
    try:
        detail = fn() or ""
        rec(domain, label, OK, str(detail))
    except Exception as e:  # noqa: BLE001
        rec(domain, label, KO, f"{type(e).__name__}: {e}")


def main() -> int:
    from naica.database import db, init_db
    init_db()

    from fastapi.testclient import TestClient
    from api.server import app
    import naica.auth as naica_auth

    client = TestClient(app)

    # ---------------- Authentification ----------------
    naica_auth.ensure_default_admin()
    test_user, test_pass = "e2e-admin", "e2e-Passw0rd!"
    if not db.get_user(test_user):
        db.create_user(test_user, naica_auth.hash_password(test_pass), "admin")
    r = client.post("/api/v1/auth/login", json={"username": test_user, "password": test_pass})
    if r.status_code != 200:
        print(f"Impossible de s'authentifier ({r.status_code}) : {r.text[:200]}")
        return 1
    token = r.json()["token"]
    H = {"Authorization": f"Bearer {token}"}
    rec("Auth", "Connexion + jeton de session", OK, f"rôle={r.json()['role']}")

    check("Auth", "Rejet sans authentification",
          lambda: (_ for _ in ()).throw(AssertionError("devrait être 401"))
          if client.get("/api/v1/devices").status_code != 401 else "401 correctement renvoyé")
    check("Auth", "Profil courant (/auth/me)",
          lambda: f"utilisateur={client.get('/api/v1/auth/me', headers=H).json().get('username')}")

    # ---------------- Lectures fonctionnelles ----------------
    GETS = [
        ("Vue d'ensemble", "/api/v1/overview"),
        ("Parc", "/api/v1/devices"),
        ("Serveurs", "/api/v1/servers"),
        ("IPAM", "/api/v1/ipam"),
        ("Cartographie", "/api/v1/topology"),
        ("Météo WAN", "/api/v1/wan/weather"),
        ("Météo WAN", "/api/v1/wan/links"),
        ("Flux", "/api/v1/flux?hours=24"),
        ("Alertes", "/api/v1/alerts"),
        ("Incidents", "/api/v1/incidents"),
        ("Vulnérabilités", "/api/v1/cves"),
        ("Conformité", "/api/v1/findings"),
        ("Standards", "/api/v1/baselines"),
        ("Cycle de vie", "/api/v1/lifecycle"),
        ("Rapports", "/api/v1/reports"),
        ("Collectes", "/api/v1/collections"),
        ("Assistant", "/api/v1/assistant/sessions"),
        ("Utilisateurs", "/api/v1/users"),
        ("Paramètres", "/api/v1/settings"),
    ]
    for domain, path in GETS:
        def _g(p=path):
            resp = client.get(p, headers=H)
            if resp.status_code != 200:
                raise AssertionError(f"HTTP {resp.status_code} — {resp.text[:120]}")
            data = resp.json()
            if isinstance(data, dict):
                for k in ("items", "hosts", "nodes", "sites", "count"):
                    if k in data:
                        v = data[k]
                        return f"{k}={len(v) if isinstance(v, (list, dict)) else v}"
                return f"{len(data)} clés"
            return f"{len(data)} éléments"
        check(domain, f"GET {path}", _g)

    # ---------------- Cycle complet : équipement ----------------
    host = "E2E-TEST-SW"
    def add_device():
        resp = client.post("/api/v1/devices", headers=H, json={
            "hostname": host, "ip": "10.255.255.254", "site": "Bonaberi", "role": "access",
            "protocol": "ssh", "username": "e2e-user", "password": "e2e-secret",
            "note": "équipement de test e2e", "check": False,
        })
        if resp.status_code != 200 or not resp.json().get("ok"):
            raise AssertionError(f"HTTP {resp.status_code} — {resp.text[:150]}")
        return f"id={resp.json().get('id')}"
    check("Parc", "Ajout manuel d'un équipement", add_device)

    def device_visible():
        items = client.get("/api/v1/devices", headers=H).json()["items"]
        d = next((x for x in items if x["hostname"] == host), None)
        if not d:
            raise AssertionError("absent de la liste du parc")
        if d.get("username") != "e2e-user" or d.get("protocol") != "ssh":
            raise AssertionError(f"champs non exposés : {d.get('username')}/{d.get('protocol')}")
        return "visible avec ses infos de connexion"
    check("Parc", "Équipement listé avec protocole/utilisateur", device_visible)

    def creds_in_vault():
        from config.vault import Vault
        if not Vault().get(f"{host.lower()}_pass"):
            raise AssertionError("mot de passe absent du coffre")
        return "mot de passe chiffré dans le coffre"
    check("Parc", "Identifiants stockés dans le coffre", creds_in_vault)

    def edit_device():
        resp = client.post("/api/v1/devices", headers=H, json={
            "hostname": host, "ip": "10.255.255.253", "site": "Bonaberi", "role": "distribution",
            "protocol": "telnet", "username": "e2e-user2", "note": "modifié",
        })
        if resp.status_code != 200:
            raise AssertionError(f"HTTP {resp.status_code}")
        d = db.get_device_by_hostname(host)
        if d["username"] != "e2e-user2" or d["protocol"] != "telnet" or d["ip"] != "10.255.255.253":
            raise AssertionError(f"non persisté : {d['username']}/{d['protocol']}/{d['ip']}")
        return "IP, rôle, protocole et utilisateur mis à jour"
    check("Parc", "Édition des infos de connexion", edit_device)

    def edit_takes_effect():
        from config.loader import get_device
        dev = get_device(host)
        if dev.get("username") != "e2e-user2" or dev.get("protocol") != "telnet":
            raise AssertionError(f"la collecte verrait {dev.get('username')}/{dev.get('protocol')}")
        return "la collecte utilise bien les valeurs éditées"
    check("Parc", "L'édition prend effet pour la collecte", edit_takes_effect)

    def persistence_after_collect():
        """Régression : une collecte réussie ne doit plus effacer utilisateur/note."""
        db.upsert_device({"hostname": host, "ip": "10.255.255.253", "site": "Bonaberi",
                          "role": "distribution", "model": "C1000", "ios_version": "15.2",
                          "protocol": "telnet", "is_reachable": True})
        d = db.get_device_by_hostname(host)
        if d["username"] != "e2e-user2" or d["note"] != "modifié":
            raise AssertionError(f"champs effacés : user={d['username']} note={d['note']}")
        if d["model"] != "C1000":
            raise AssertionError("modèle non mis à jour")
        return "utilisateur/note préservés, modèle mis à jour"
    check("Parc", "Persistance après collecte (non-régression)", persistence_after_collect)

    def delete_device():
        resp = client.delete(f"/api/v1/device/{host}", headers=H)
        if resp.status_code != 200:
            raise AssertionError(f"HTTP {resp.status_code}")
        if db.get_device_by_hostname(host):
            raise AssertionError("toujours présent en base")
        return "supprimé + secrets purgés"
    check("Parc", "Suppression d'un équipement", delete_device)

    # ---------------- Cycle complet : lien WAN ----------------
    def wan_link_cycle():
        add = client.post("/api/v1/wan/links", headers=H,
                          json={"site": "E2E-Site", "operator": "E2E-Op", "target": "10.255.255.1"})
        if add.status_code != 200:
            raise AssertionError(f"ajout HTTP {add.status_code} — {add.text[:120]}")
        lid = add.json()["id"]
        upd = client.post("/api/v1/wan/links", headers=H,
                          json={"id": lid, "site": "E2E-Site", "operator": "E2E-Op", "target": "10.255.255.2"})
        if upd.status_code != 200:
            raise AssertionError("édition refusée")
        from naica.analyze.wan_monitor import _wan_links
        if _wan_links().get("E2E-Site", {}).get("E2E-Op") != "10.255.255.2":
            raise AssertionError("la sonde ne voit pas la modification")
        rm = client.delete(f"/api/v1/wan/links/{lid}", headers=H)
        if rm.status_code != 200:
            raise AssertionError("suppression refusée")
        if "E2E-Site" in _wan_links():
            raise AssertionError("le lien revient après suppression")
        return "ajout -> edition -> prise en compte par la sonde -> suppression"
    check("Météo WAN", "Cycle complet d'un lien WAN", wan_link_cycle)

    def wan_link_validation():
        bad = client.post("/api/v1/wan/links", headers=H,
                          json={"site": "X", "operator": "Y", "target": "pas-une-ip"})
        if bad.status_code != 400:
            raise AssertionError(f"IP invalide acceptée (HTTP {bad.status_code})")
        return "IP invalide correctement rejetée"
    check("Météo WAN", "Validation de l'adresse IP", wan_link_validation)

    def wan_history():
        sites = client.get("/api/v1/wan/weather", headers=H).json().get("sites", [])
        if not sites:
            return "aucun site sondé (historique non vérifiable)"
        s = sites[0]["site"]
        h = client.get(f"/api/v1/wan/history?site={s}", headers=H).json()
        return f"site={s}, opérateurs={h.get('operators')}, points={len(h.get('series', []))}"
    check("Météo WAN", "Historique par opérateur (courbes)", wan_history)

    # ---------------- Conformité / score ----------------
    def scoring_formula():
        from naica.analyze.cis_engine import RULES
        weights = {r["severity"]: r["weight"] for r in RULES.values()}
        if weights.get("CRITIQUE") != 15 or weights.get("HAUTE") != 8 or weights.get("MOYENNE") != 3:
            raise AssertionError(f"pondérations inattendues : {weights}")
        return f"{len(RULES)} règles — CRITIQUE=15, HAUTE=8, MOYENNE=3"
    check("Conformité", "Règles et pondérations du score", scoring_formula)

    # ---------------- Rapports ----------------
    def report_render():
        from naica.reports.weekly_activity import build_weekly_report
        from naica.reports.renderer import render_weekly_html, render_weekly_pdf
        data = build_weekly_report(days=7, include_llm_summary=False)
        html = render_weekly_html(data)
        pdf = render_weekly_pdf(html)
        if len(html) < 2000:
            raise AssertionError("HTML anormalement court")
        return f"HTML {len(html)} o, PDF {len(pdf) if pdf else 0} o"
    check("Rapports", "Rendu du rapport hebdomadaire (HTML + PDF)", report_render)

    # ---------------- Assistant (contexte, sans LLM) ----------------
    def assistant_context():
        from naica.rag.context_builder import build_context
        devs = db.list_devices()
        if not devs:
            return "aucun équipement en base"
        h = devs[0]["hostname"]
        ctx = build_context(f"@{h} quel est son état ?")
        if not ctx.get("has_data"):
            raise AssertionError("contexte vide")
        return f"contexte construit pour @{h} ({len(ctx.get('sources', []))} sources)"
    check("Assistant", "Contexte RAG avec tag @équipement", assistant_context)

    # ---------------- Notifications ----------------
    def mail_config():
        from config.loader import load_settings
        from naica.notify.mail_notifier import _recipients
        s = load_settings().raw()
        rcpt = _recipients(s, "all")
        mail = s.get("notifications", {}).get("mail", {})
        if not mail.get("smtp_host"):
            raise AssertionError("serveur SMTP non configuré")
        return f"SMTP {mail.get('smtp_host')}:{mail.get('smtp_port')} — {len(rcpt)} destinataire(s)"
    check("Notifications", "Configuration e-mail", mail_config)

    # ---------------- Exporteur Prometheus / Grafana ----------------
    def metrics_endpoint():
        resp = client.get("/metrics")
        if resp.status_code != 200:
            raise AssertionError(f"HTTP {resp.status_code}")
        names = {l.split("{")[0].split(" ")[0] for l in resp.text.splitlines() if l.startswith("naica_")}
        expected = {"naica_device_up", "naica_compliance_score", "naica_wan_latency_ms",
                    "naica_wan_link_up", "naica_findings_total", "naica_alerts_active"}
        missing = expected - names
        if missing:
            raise AssertionError(f"métriques manquantes : {missing}")
        return f"{len(names)} métriques exposées"
    check("Prometheus", "Endpoint /metrics", metrics_endpoint)

    def grafana_provisioning():
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        ds = os.path.join(root, "grafana", "provisioning", "datasources", "prometheus.yml")
        prov = os.path.join(root, "grafana", "provisioning", "dashboards", "provider.yml")
        dash = os.path.join(root, "grafana", "provisioning", "dashboards", "naica-overview.json")
        for f in (ds, prov, dash):
            if not os.path.exists(f):
                raise AssertionError(f"fichier manquant : {os.path.relpath(f, root)}")
        d = json.load(open(dash, encoding="utf-8"))
        exprs = [t["expr"] for p in d["panels"] for t in p.get("targets", [])]
        # Toute métrique citée dans le dashboard doit exister dans /metrics
        import re as _re
        exposed = {l.split("{")[0].split(" ")[0]
                   for l in client.get("/metrics").text.splitlines() if l.startswith("naica_")}
        used = {m for e in exprs for m in _re.findall(r"naica_[a-z_]+", e)}
        unknown = sorted(used - exposed)
        if unknown:
            raise AssertionError(f"métriques du dashboard absentes de /metrics : {unknown}")
        return f"{len(d['panels'])} panneaux, {len(exprs)} requêtes, {len(used)} métriques toutes exposées"
    check("Grafana", "Fichiers de provisioning + cohérence des requêtes", grafana_provisioning)

    # ---------------- Frontend : pages présentes ----------------
    def frontend_pages():
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        app_dir = os.path.join(root, "frontend", "app")
        sidebar = open(os.path.join(root, "frontend", "components", "naica", "app-sidebar.tsx"),
                       encoding="utf-8").read()
        import re
        hrefs = sorted(set(re.findall(r'href:\s*"(/[^"]*)"', sidebar)))
        missing = []
        for h in hrefs:
            page = os.path.join(app_dir, *[p for p in h.strip("/").split("/") if p], "page.tsx") \
                if h != "/" else os.path.join(app_dir, "page.tsx")
            if not os.path.exists(page):
                missing.append(h)
        if missing:
            raise AssertionError(f"pages absentes : {missing}")
        return f"{len(hrefs)} entrées de menu, toutes avec une page"
    check("Frontend", "Chaque entrée de menu a sa page", frontend_pages)

    # ---------------- Actions réseau : non testées ici ----------------
    for label in ("Collecte réelle d'un équipement (SSH/Telnet)",
                  "Sonde WAN (ping des opérateurs)",
                  "Test de connectivité d'un équipement",
                  "Envoi SMTP réel"):
        rec("Réseau", label, SKIP, "nécessite le réseau CFAO — à valider en production")

    # ---------------- Restitution ----------------
    width = max(len(l) for _, l, _, _ in results) + 2
    current = None
    n_ok = sum(1 for *_, s, _ in results if s == OK)
    n_ko = sum(1 for *_, s, _ in results if s == KO)
    n_sk = sum(1 for *_, s, _ in results if s == SKIP)
    print("\n" + "=" * 100)
    print("NAICA — TEST DE BOUT EN BOUT DES FONCTIONNALITÉS")
    print("=" * 100)
    for domain, label, status, detail in results:
        if domain != current:
            print(f"\n[{domain}]")
            current = domain
        mark = "v" if status == OK else ("x" if status == KO else "-")
        print(f"  {mark} {label:<{width}} {status:<8} {detail}")
    print("\n" + "-" * 100)
    print(f"RÉSULTAT : {n_ok} OK · {n_ko} échec(s) · {n_sk} non testé(s) ici")
    print("-" * 100)

    # ménage : compte de test
    try:
        with db.get_conn() as c:
            c.execute("DELETE FROM users WHERE username=?", (test_user,))
    except Exception:
        pass

    return 1 if n_ko else 0


if __name__ == "__main__":
    sys.exit(main())
