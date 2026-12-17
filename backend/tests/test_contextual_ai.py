"""
Tests de validation de l'IA contextuelle et des frontières de gouvernance (RC2 Phase 1 / Section 30).

Règles testées :
  1. L'IA n'altère jamais les états d'autorité (priorité, sévérité, certitude, statut).
  2. Les explications sont générées avec succès en mode déterministe hors ligne (sans dépendance LLM).
  3. Les faits fournis sont intègres, transparents et vérifiables.
  4. Les suggestions de vérification sont issues d'une liste fermée de commandes show/diagnose en lecture seule.
"""

import pytest
from naica.operational.explain import (
    build_alert_facts,
    deterministic_alert_explanation,
    explain_alert,
    build_incident_facts,
    deterministic_incident_summary,
    explain_incident,
    get_recommended_verifications,
    VERIFICATION_ALLOWLIST,
)


def test_alert_facts_structure():
    alert = {
        "id": "alt-test-001",
        "title": "Telnet activé",
        "site": "YAOUNDE",
        "device_hostname": "CMACAYDENET1",
        "device_role": "access",
        "finding_type": "telnet_vty",
        "target": "line vty 0 4",
        "source_severity": "HAUTE",
        "operational_priority": "HAUTE",
        "priority_score": 68.0,
        "site_trust": "AUTHORITATIVE",
        "evidence_state": "confirmed",
        "evidence_freshness": "fresh",
        "eligibility_reason": "critical_management_exposure",
        "blast_radius": {
            "scope_type": "multi_device",
            "confidence": 0.9,
            "observed_impact": {"devices": ["CMACAYDENET1"]},
        },
    }

    facts = build_alert_facts(alert)
    assert facts["id"] == "alt-test-001"
    assert facts["device_hostname"] == "CMACAYDENET1"
    assert facts["blast_radius"]["scope_type"] == "multi_device"

    text = deterministic_alert_explanation(facts)
    assert "CMACAYDENET1" in text
    assert "YAOUNDE" in text
    assert "HAUTE" in text

    # Vérification endpoint / fonction explain_alert
    out = explain_alert(alert, use_llm=False)
    assert out["source"] == "deterministic"
    assert out["ai_generated"] is False
    assert "HAUTE" in out["deterministic_header"]
    assert len(out["recommended_verifications"]) > 0
    assert "show running-config | section line vty" in out["recommended_verifications"]


def test_verification_allowlist_is_read_only():
    """Garantit qu'aucune commande de configuration/écriture n'existe dans la liste de vérification."""
    forbidden = ("configure", "config t", "write", "reload", "set ", "delete ", "shutdown")
    for f_type, commands in VERIFICATION_ALLOWLIST.items():
        for cmd in commands:
            cmd_lower = cmd.lower()
            for forb in forbidden:
                assert not cmd_lower.startswith(forb), f"Commande d'écriture interdite : {cmd} pour {f_type}"


def test_incident_facts_and_explanation():
    incident = {
        "id": "inc-test-001",
        "incident_number": 42,
        "site": "BEACH",
        "title": "Isolement commutateur d'accès",
        "kind": "reachability",
        "status": "OPEN",
        "severity": "CRITICAL",
        "priority_score": 88.0,
        "primary_device": "CMACADLNET4",
        "correlation_state": "confirmed",
        "correlation_confidence": 0.95,
        "root_cause": "CMACADLNET4",
        "root_cause_state": "confirmed",
        "created_at": "2026-10-18 10:00:00",
        "alerts": ["alt-1", "alt-2"],
        "scope": {"scope_type": "site_wide"},
        "timeline": [{"event": "down"}],
    }

    facts = build_incident_facts(incident)
    assert facts["alert_count"] == 2
    assert facts["primary_device"] == "CMACADLNET4"

    text = deterministic_incident_summary(facts)
    assert "BEACH" in text
    assert "CMACADLNET4" in text
    assert "Corrélation confirmée" in text

    out = explain_incident(incident, use_llm=False)
    assert out["source"] == "deterministic"
    assert out["ai_generated"] is False
    assert "CRITICAL" in out["deterministic_header"]
    assert out["facts_provided"]["alert_count"] == 2


def _incident_dict():
    return {
        "id": "inc-llm-001", "incident_number": 77, "site": "BEACH", "title": "Isolement de site", "kind": "reachability",
        "status": "OPEN", "severity": "CRITICAL", "priority_score": 80.0, "primary_device": "CMACADLNET4",
        "correlation_state": "candidate", "correlation_confidence": 0.5, "root_cause": None, "root_cause_state": "unproven",
        "created_at": "2026-10-18 10:00:00", "alerts": ["alt-1"], "scope": {"scope_type": "site_wide"}, "timeline": [],
    }


class _Client:
    def __init__(self, text="Résumé IA de test", boom=None):
        self.text, self.boom, self.calls = text, boom, 0

    def chat(self, **kw):
        self.calls += 1
        if self.boom:
            raise self.boom
        return {"message": {"content": self.text}}


def test_incident_llm_path_with_mocked_client_is_labeled_and_fallback_is_visible(monkeypatch):
    """Chemin IA exécuté avec un faux client (aucun fournisseur réel) : étiquette, mode, repli visible, aucune mutation."""
    from naica.ai_meta import AI_DISCLAIMER
    from naica.operational import explain
    inc = _incident_dict()
    before = dict(inc)
    fake = _Client()
    monkeypatch.setattr(explain, "is_enabled", lambda: True)
    monkeypatch.setattr(explain, "get_client", lambda *a, **k: fake)
    out = explain.explain_incident(inc, use_llm=True)
    assert fake.calls == 1 and out["source"] == "llm" and out["ai_generated"] is True
    assert out["ai_label"] == AI_DISCLAIMER and out["provider_mode"] in ("local", "remote")
    assert out["grounding_state"] != "GROUNDED"
    assert inc == before                                    # l'IA ne modifie pas l'incident
    monkeypatch.setattr(explain, "get_client", lambda *a, **k: _Client(boom=TimeoutError("lent")))
    fb = explain.explain_incident(inc, use_llm=True)
    assert fb["source"] == "deterministic" and fb["ai_fallback"] is True and "TimeoutError" in fb["ai_fallback_reason"]
    assert fb["text"]                                       # le repli déterministe fournit toujours un texte
