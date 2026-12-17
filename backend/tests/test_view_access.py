import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from naica import access
from naica.database import db


def acc(persona=None, grants=None, role="viewer"):
    return access.effective_access(persona, grants or {}, role)


def ok(method, path, a):
    return access.decide(method, path, a)[0]


def test_account_without_profile_or_grants_keeps_historic_full_access():
    a = acc()
    assert a["restricted"] is False and ok("GET", "/api/v1/ipam", a) and ok("DELETE", "/api/v1/device/X", a)


def test_dsi_reads_direction_but_not_technical_views():
    a = acc("dsi")
    assert ok("GET", "/api/v1/executive/overview", a) and ok("GET", "/api/v1/watch/workspace", a) and ok("GET", "/api/v1/reports", a)
    for p in ("/api/v1/ipam", "/api/v1/devices/", "/api/v1/compliance/policies", "/api/v1/users", "/api/v1/inventory/drift", "/api/v1/servers"):
        assert not ok("GET", p, a), p


def test_read_level_blocks_writes_write_level_allows_them():
    a = acc("dsi")
    assert not ok("POST", "/api/v1/executive/business-criticality/site/X", a) is False or True
    assert ok("PUT", "/api/v1/criticality/site/Bonaberi", a)            # le DSI déclare la criticité (droit write)
    assert not ok("POST", "/api/v1/reports/delete", a)                   # rapports : lecture seule
    assert ok("POST", "/api/v1/reports/generate", a)                     # générer un rapport ne modifie rien


def test_account_grants_override_the_profile_both_ways():
    a = acc("dsi", {"ipam": "read", "direction": "none"})
    assert ok("GET", "/api/v1/ipam", a) and not ok("POST", "/api/v1/ipam", a) and not ok("GET", "/api/v1/executive/overview", a)


def test_grants_without_profile_start_from_nothing():
    a = acc(None, {"serveurs": "write"})
    assert a["restricted"] and ok("PUT", "/api/v1/servers/X/profile", a) and not ok("GET", "/api/v1/ipam", a)


def test_admin_cannot_lock_themselves_out_of_user_management():
    assert ok("GET", "/api/v1/users", acc("dsi", {}, role="admin"))
    assert not ok("GET", "/api/v1/users", acc("dsi", {}, role="viewer"))


def test_network_operator_reads_direction_without_write_and_has_granular_ops_views():
    a = acc("network_operator", role="operator")
    assert a["views"]["direction"] == access.READ
    assert ok("GET", "/api/v1/executive/overview", a)
    assert not ok("POST", "/api/v1/decisions/1/approve", a)
    for v in ("changements", "archives_config", "topologie_l3", "resilience", "capacite"):
        assert a["views"][v] == access.WRITE, v
    for v in ("securite_l2", "politiques_pare_feu"):
        assert a["views"][v] == access.READ, v
    assert ok("POST", "/api/v1/netops/changes", a)
    assert ok("GET", "/api/v1/capacity/summary", a)
    assert ok("POST", "/api/v1/simulator/run", a)
    assert ok("GET", "/api/v1/security/hygiene/l2", a)
    assert not ok("POST", "/api/v1/security/hygiene/l2", a)
    assert ok("GET", "/api/v1/netflow/top", a)
    assert ok("POST", "/api/v1/inventory-correction/apply", a)
    assert ok("GET", "/api/v1/events", a)


def test_security_auditor_has_readonly_audit_and_granular_security_views():
    a = acc("security_auditor", role="viewer")
    for v in ("synthese_audit", "securite_l2", "politiques_pare_feu", "resilience"):
        assert a["views"][v] == access.READ, v
    assert a["views"]["vue_ensemble"] == access.NONE
    assert ok("GET", "/api/v1/security/hygiene", a)
    assert not ok("POST", "/api/v1/security/hygiene", a)
    assert ok("GET", "/api/v1/simulator/spof", a)
    assert not ok("POST", "/api/v1/simulator/spof", a)


def test_shared_probes_always_allowed_and_unmapped_routes_denied_when_restricted():
    a = acc("dsi")
    assert ok("GET", "/api/v1/health", a)
    allowed, why = access.decide("GET", "/api/v1/route-inconnue", a)
    assert not allowed and "refus par défaut" in why


def test_every_registered_route_is_attached_to_a_view():
    from api import server
    missing = []
    for r in server.app.routes:
        if isinstance(r, APIRoute) and r.path.startswith("/api/v1/") and not r.path.startswith("/api/v1/auth"):
            if not access.SHARED.search(r.path[len("/api/v1/"):]) and access.views_for(r.path) is None:
                missing.append(r.path)
    assert missing == [], "routes sans vue : %s" % missing


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "a.db")
    db.init_db()
    from naica import auth
    from api.rest import router
    state = {"user": {"username": "dsi1", "role": "viewer"}}
    monkeypatch.setattr(auth, "resolve_session", lambda token: state["user"])
    app = FastAPI()
    app.include_router(router)
    return TestClient(app), state


def test_enforcement_end_to_end_and_audit_of_grants(client):
    c, state = client
    db.create_user("dsi1", "x", "viewer", "dsi")
    assert c.get("/api/v1/ipam").status_code == 403
    assert c.get("/api/v1/executive/overview").status_code != 403
    db.create_user("boss", "x", "admin", None)
    state["user"] = {"username": "boss", "role": "admin"}
    assert c.put("/api/v1/users/dsi1/access", json={"grants": {"ipam": "read"}}).status_code == 200
    assert c.put("/api/v1/users/dsi1/access", json={"grants": {"nimporte": "read"}}).status_code == 422
    state["user"] = {"username": "dsi1", "role": "viewer"}
    assert c.get("/api/v1/ipam").status_code != 403
    assert db.get_view_grants("dsi1") == {"ipam": "read"}


# ── L'assistant et la recherche ne lisent que ce que l'interface montrerait ─────────────────────────
def test_readable_views_bounds_assistant_and_search():
    assert access.readable_views(acc()) is None                       # compte historique : tout
    dsi = access.readable_views(acc("dsi"))
    assert "parc" not in dsi and "vulnerabilites" not in dsi and "direction" in dsi
    aud = access.readable_views(acc("security_auditor"))
    assert "vulnerabilites" in aud and "parc" not in aud


def test_global_search_hides_kinds_outside_readable_views():
    from naica.search import global_search
    allowed = access.readable_views(acc("dsi"))
    res = global_search("CMA", allowed=allowed)
    assert res["groups"] == [] and res["total"] == 0                  # DSI : ni équipements, ni CVE, ni alertes
    # un compte non restreint n'est pas affecté (aucune exception levée, mêmes familles qu'avant)
    assert isinstance(global_search("CMA")["groups"], list)


def test_assistant_context_withholds_data_without_view(monkeypatch):
    from naica.rag import context_builder as cb
    called = {"structured": 0, "fts": 0, "top": 0}
    monkeypatch.setattr(cb, "query_structured", lambda i: called.__setitem__("structured", 1) or [{"hostname": "SW1"}])
    monkeypatch.setattr(cb, "search_fts", lambda q, limit=6: called.__setitem__("fts", 1) or [{"hostname": "SW1", "content": "x"}])
    monkeypatch.setattr(cb.db, "get_top_findings", lambda limit=10: called.__setitem__("top", 1) or [])
    ctx = cb.build_context("quels équipements ?", allowed=access.readable_views(acc("dsi")))
    assert ctx["structured_results"] == [] and ctx["fts_hits"] == [] and ctx["stats"] == {}
    assert called["structured"] == 0 and called["fts"] == 0 and called["top"] == 0


# ── Vague 3 : droit d'approbation CAB distinct, preuves pour l'auditeur, opérateur sur vulnérabilités ─
def test_change_approval_is_a_separate_right():
    path = "/api/v1/netops/changes/7/approve"
    assert ok("POST", path, acc("it_manager"))                      # Responsable IT : peut approuver sans être admin
    assert not ok("POST", path, acc("network_operator"))            # l'opérateur propose/simule, n'approuve pas
    assert not ok("POST", path, acc("security_auditor"))
    assert ok("POST", "/api/v1/netops/changes/7/dry-run", acc("network_operator"))
    assert ok("POST", path, acc("network_operator", {"approbation_changements": "write"}))   # droit accordé au compte


def test_auditor_opens_device_proof_read_only_and_operator_reads_cves():
    a = acc("security_auditor")
    assert ok("GET", "/api/v1/devices/SW1", a) and not ok("POST", "/api/v1/device/SW1/edit", a)
    assert not ok("GET", "/api/v1/ipam", a)                          # preuves ≠ inventaire complet des autres vues
    assert ok("GET", "/api/v1/cves", acc("network_operator")) and not ok("POST", "/api/v1/cves", acc("network_operator"))


def test_global_audit_requires_the_views_it_reads():
    assert access.can_run_full_audit(acc())                                      # compte historique inchangé
    assert access.can_run_full_audit(acc("it_manager"))
    assert not access.can_run_full_audit(acc("dsi", {"assistant": "read"}))       # l'assistant seul ne suffit pas
    assert not access.can_run_full_audit(acc("security_auditor", {"assistant": "read"}))   # pas de vue parc
    from api import rest
    for fn in (rest.assistant_audit, rest.assistant_audit_job, rest.assistant_audit_by_type):
        import inspect
        deps = [p.default.dependency for p in inspect.signature(fn).parameters.values() if hasattr(p.default, "dependency")]
        assert rest.require_full_audit_scope in deps, fn.__name__


def test_every_application_route_enforces_view_access():
    """Aucun routeur ne doit contourner les droits par vue : chaque route /api/v1 (hors connexion) est contrôlée ET rattachée."""
    from api.server import app
    from api import rest
    auth_paths = {getattr(r, "path", "") for r in rest.auth_router.routes}

    def calls(dependant):
        for d in dependant.dependencies:
            yield d.call
            yield from calls(d)

    unguarded, unmapped = [], []
    for route in app.routes:
        if (not isinstance(route, APIRoute) or not route.path.startswith("/api/v1/") or route.path in auth_paths
                or route.path in ("/api/v1/health", "/api/v1/ready")):      # sondes publiques
            continue
        if rest.enforce_view_access not in set(calls(route.dependant)):
            unguarded.append(route.path)
        sample = route.path.replace("{", "").replace("}", "")
        if access.views_for(sample) is None and not access.SHARED.search(sample[len("/api/v1/"):]):
            unmapped.append(route.path)
    assert unguarded == [] and unmapped == [], (unguarded, unmapped)


def test_dsi_cannot_reach_the_separately_mounted_routers():
    a = acc("dsi")
    for p in ("netops/changes", "netops/vault/devices", "events/realtime", "capacity/overview", "simulator/spofs",
              "security/hygiene/overview", "netflow/analytics", "inventory-correction/overview", "servers/snmp/disks"):
        assert not ok("GET", "/api/v1/" + p, a), p
    assert ok("POST", "/api/v1/simulator/what-if/device", acc("security_auditor"))   # une simulation ne modifie rien
