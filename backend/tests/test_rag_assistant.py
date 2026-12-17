"""
Tests pour l'assistant RAG NAICA — parsing, requêtes structurées, grounding.
"""

import json
from pathlib import Path

import pytest

from naica.database import db
from naica.rag.context_builder import parse_question, build_context, format_deterministic_answer, query_structured
from naica.rag.indexer import rebuild_index
from naica.rag.chat_service import ask_assistant

FIXTURES = Path(__file__).parent / "fixtures"


def _load_fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _init_db():
    db.init_db()


def test_parse_beach_telnet_score_question():
    intent = parse_question("Quels équipements à Beach ont Telnet actif et un score < 40 ?")
    assert intent.site == "Beach"
    assert intent.score_op == "<"
    assert intent.score_value == 40
    assert intent.telnet_vty is True
    assert intent.rule_id == "CIS-1.5.2"


def test_structured_query_beach_telnet_low_score():
    """Insère des données de test et vérifie la requête structurée (sans Ollama)."""
    dev1 = db.upsert_device({
        "hostname": "RAG_TEST_BEACH1", "ip": "10.68.30.10",
        "site": "Beach", "role": "core", "protocol": "telnet",
    })
    dev2 = db.upsert_device({
        "hostname": "RAG_TEST_BEACH2", "ip": "10.68.30.11",
        "site": "Beach", "role": "access", "protocol": "telnet",
    })
    dev3 = db.upsert_device({
        "hostname": "RAG_TEST_BEACH3", "ip": "10.68.30.12",
        "site": "Beach", "role": "access", "protocol": "telnet",
    })

    db.insert_compliance_score(dev1, "Beach", 28, findings_crit=3, findings_high=2, findings_med=1)
    db.insert_compliance_score(dev2, "Beach", 82, findings_crit=0, findings_high=0, findings_med=1)
    db.insert_compliance_score(dev3, "Beach", 75, findings_crit=0, findings_high=0, findings_med=0)

    db.insert_finding(dev1, None, "CIS-1.5.2", "No Telnet on VTY",
                      "Telnet autorisé sur VTY", "CRITIQUE", "transport input ssh")
    db.insert_finding(dev2, None, "CIS-1.5.2", "No Telnet on VTY",
                      "Telnet autorisé sur VTY", "CRITIQUE", "transport input ssh")

    intent = parse_question("Quels équipements à Beach ont Telnet actif et un score < 40 ?")
    results = query_structured(intent)

    hostnames = {r["hostname"] for r in results}
    assert "RAG_TEST_BEACH1" in hostnames
    assert "RAG_TEST_BEACH2" not in hostnames
    assert "RAG_TEST_BEACH3" not in hostnames
    assert results[0]["score"] < 40


def test_build_context_has_sources():
    db.upsert_device({"hostname": "RAG_CTX_TEST", "ip": "10.0.0.1", "site": "Beach", "role": "core"})
    ctx = build_context("Inventaire Beach")
    assert ctx["has_data"] is True
    assert any(s.get("hostname") == "RAG_CTX_TEST" for s in ctx["sources"])


def test_deterministic_answer_no_hallucination():
    ctx = build_context("équipements sur Mars")
    answer = format_deterministic_answer(ctx)
    if not ctx["has_data"]:
        assert "Aucune donnée NAICA" in answer


def test_fts_index_and_search():
    dev_id = db.upsert_device({"hostname": "RAG_FTS_HOST", "ip": "10.0.0.2", "site": "Yaounde", "role": "core"})
    db.insert_finding(
        dev_id, None, "CIS-1.5.2", "No Telnet on VTY",
        "Telnet autorisé sur VTY", "CRITIQUE", "transport input ssh",
    )
    count = rebuild_index()
    assert count > 0
    hits = db.rag_search("RAG_FTS_HOST Telnet", limit=5)
    assert any("RAG_FTS_HOST" in (h.get("hostname") or "") for h in hits)


def test_ask_assistant_deterministic_mode():
    db.upsert_device({"hostname": "RAG_CHAT_HOST", "ip": "10.0.0.3", "site": "Bonaberi", "role": "poe"})
    result = ask_assistant(
        "Quels équipements à Bonaberi ?",
        force_deterministic=True,
        username="test",
    )
    assert result["grounded"] is True
    assert result["llm_used"] is False
    assert "session_id" in result
    assert "RAG_CHAT_HOST" in result["answer"] or any(
        s.get("hostname") == "RAG_CHAT_HOST" for s in result.get("sources", [])
    )

    msgs = db.get_chat_messages(result["session_id"])
    assert len(msgs) >= 2
    assert msgs[0]["role"] == "user"
    assert msgs[1]["role"] == "assistant"