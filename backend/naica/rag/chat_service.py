"""
Service de chat NAICA — Ollama strictement alimenté par le contexte RAG local.
"""

from __future__ import annotations

import json
import uuid
import threading
from typing import Any, Dict, List, Optional

from config.loader import load_settings
from naica.rag.context_builder import build_context, format_deterministic_answer
from naica.rag.indexer import rebuild_index
from naica.ai_meta import ai_metadata

try:
    import ollama
except ImportError:
    ollama = None

CHAT_SYSTEM_PROMPT = """Tu es l'assistant NAICA, expert réseau et sécurité (Cisco, ANSSI, CIS),
pour le parc CFAO Mobility Cameroun. Tu reçois un bloc CONTEXTE NAICA (données réelles issues
de la base) incluant un « Catalogue de remédiation » (règle → commande + référence).

Comment répondre :
- FAITS SUR LE PARC (équipements, IP, scores, findings, CVE, sites, comptes) : uniquement
  d'après le CONTEXTE. N'invente JAMAIS un nom d'équipement, une IP, un score ou un finding.
- EXPLICATIONS, CAUSES, « COMMENT CORRIGER », BONNES PRATIQUES : appuie-toi sur le catalogue
  de remédiation ET sur ton expertise. Donne des **commandes concrètes** (en bloc) et la
  référence normative quand elle est fournie.
- Si une donnée précise du parc manque dans le contexte, dis-le, puis propose la démarche
  (où regarder dans NAICA, quelle commande de vérification) — ne te contente pas d'un refus.
- Cite les équipements réels entre crochets, ex. [CMASODLANET1].
- Réponds en français, structuré et opérationnel (listes courtes, commandes en bloc). Sois utile.
- L'IA complète le moteur déterministe CIS ; elle ne remplace jamais ses verdicts de conformité."""


_AI_META_KEYS = ("ai_generated", "grounding_state", "grounded", "ai_label", "sources_label",
                 "ai_fallback", "ai_fallback_reason", "model", "provider_mode", "generated_at")


def _ollama_enabled() -> bool:
    try:
        from naica.llm_client import is_enabled
        assistant_cfg = load_settings().raw().get("assistant", {})
        return is_enabled() and bool(assistant_cfg.get("use_llm", True))
    except Exception:
        return False


def _get_client():
    if not _ollama_enabled():
        return None
    # Fabrique centrale : local ou Ollama Cloud/Turbo (URL + clé API du coffre).
    # Timeout : si le service ne répond pas, on échoue proprement vers la réponse
    # déterministe au lieu de bloquer un worker.
    from naica.llm_client import get_client
    timeout = int(load_settings().raw().get("assistant", {}).get("timeout_seconds", 60))
    return get_client(timeout=timeout)


def _validate_grounding(answer: str, sources: List[Dict[str, Any]]) -> str:
    """Point d'extension d'un futur vérificateur de citations. AUJOURD'HUI il ne valide rien :
    le contexte est seulement *fourni au modèle*. Par conséquent une réponse LLM est marquée
    GROUNDING_NOT_VERIFIED (voir naica.ai_meta), jamais « ancrée »."""
    return answer


def ask_assistant(
    question: str,
    *,
    session_id: Optional[int] = None,
    username: Optional[str] = None,
    force_deterministic: bool = False,
    allowed: Any = None,
) -> Dict[str, Any]:
    """
    Pose une question à l'assistant NAICA.
    Retourne answer, sources, session_id et les métadonnées d'honnêteté IA :
    `ai_generated`, `grounding_state` (DETERMINISTIC | GROUNDING_NOT_VERIFIED | UNGROUNDED…),
    `grounded` (vrai uniquement pour DETERMINISTIC/GROUNDED), `ai_label`, `sources_label`.
    """
    from naica.database import db

    ctx = build_context(question) if allowed is None else build_context(question, allowed=allowed)
    sources = ctx.get("sources") or []
    deterministic = format_deterministic_answer(ctx)

    assistant_cfg = load_settings().raw().get("assistant", {})
    strict_mode = assistant_cfg.get("strict_grounding", True)

    if not ctx.get("has_data"):
        result = {
            "answer": deterministic,
            "sources": [],
            "llm_used": False,
            "context_preview": ctx.get("context_text", ""),
            **ai_metadata(llm_used=False, has_context=False),
        }
    elif force_deterministic or not _ollama_enabled():
        result = {
            "answer": deterministic,
            "sources": sources,
            "llm_used": False,
            "context_preview": ctx.get("context_text", ""),
            **ai_metadata(llm_used=False),
        }
    else:
        cfg = load_settings().raw().get("ollama", {})
        model = cfg.get("model", "qwen2.5-coder:7b")
        client = _get_client()
        answer = deterministic
        llm_ok = False
        fallback_reason = "client IA indisponible" if client is None else None

        if client:
            user_prompt = (
                f"CONTEXTE NAICA (données réelles du parc — source des FAITS) :\n"
                f"```\n{ctx['context_text']}\n```\n\n"
                f"QUESTION : {question}\n\n"
                f"Réponds de façon utile : les faits du parc viennent du contexte (cite les "
                f"équipements réels) ; pour « comment corriger » ou les bonnes pratiques, "
                f"utilise le catalogue de remédiation et ton expertise, avec des commandes concrètes."
            )
            try:
                resp = client.chat(
                    model=model,
                    messages=[
                        {"role": "system", "content": CHAT_SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    options={
                        "temperature": cfg.get("temperature", 0.1),
                        "num_predict": assistant_cfg.get("max_tokens", 1200),
                    },
                )
                llm_answer = resp.get("message", {}).get("content", "").strip()
                if llm_answer:
                    answer = llm_answer
                    llm_ok = True
                    if strict_mode:
                        answer = _validate_grounding(answer, sources)
                else:
                    fallback_reason = "réponse IA vide"
            except Exception as e:
                print(f"[RAG] Ollama chat failed (fallback déterministe): {e}")
                answer = deterministic
                fallback_reason = f"échec de l'appel IA ({type(e).__name__})"

        result = {
            "answer": answer,
            "sources": sources,
            "llm_used": llm_ok,
            "context_preview": ctx.get("context_text", ""),
            # Un repli déterministe reste visible (ai_fallback) mais n'interrompt pas l'utilisateur.
            **ai_metadata(llm_used=llm_ok, has_context=True, fallback=not llm_ok,
                          fallback_reason=fallback_reason),
        }

    # Persistance session
    if session_id is None:
        session_id = db.create_chat_session(username=username, title=question[:80])
    db.add_chat_message(session_id, "user", question)
    db.add_chat_message(
        session_id, "assistant", result["answer"],
        sources_json=json.dumps(sources, ensure_ascii=False),
        ai_meta_json=json.dumps({k: result.get(k) for k in _AI_META_KEYS}, ensure_ascii=False),
    )
    result["session_id"] = session_id
    return result


def ensure_index() -> int:
    """Indexe si vide."""
    from naica.database import db
    if db.rag_document_count() == 0:
        return rebuild_index()
    return db.rag_document_count()


# --- Exécution asynchrone du chat (évite le timeout ~30s du proxy front) ---
# Le LLM peut mettre 40-60s (surtout avec un équipement taggé @ = contexte enrichi).
# On répond immédiatement avec un job_id ; le front interroge /assistant/job/{id}.
_chat_jobs: Dict[str, Dict[str, Any]] = {}
_chat_lock = threading.Lock()


def start_chat(
    question: str,
    *,
    session_id: Optional[int] = None,
    username: Optional[str] = None,
    force_deterministic: bool = False,
    allowed: Any = None,
) -> str:
    """Lance une question à l'assistant en arrière-plan. Retourne un job_id."""
    job_id = uuid.uuid4().hex[:12]
    with _chat_lock:
        if len(_chat_jobs) > 40:  # borne mémoire
            for k in list(_chat_jobs)[:-40]:
                _chat_jobs.pop(k, None)
        _chat_jobs[job_id] = {"status": "running", "result": None}

    def _run():
        try:
            res = ask_assistant(
                question, session_id=session_id, username=username,
                force_deterministic=force_deterministic, allowed=allowed,
            )
            with _chat_lock:
                _chat_jobs[job_id] = {"status": "done", "result": res}
        except Exception as e:
            import traceback
            traceback.print_exc()
            with _chat_lock:
                _chat_jobs[job_id] = {"status": "error", "result": {
                    "answer": f"Erreur lors de la génération : {e}",
                    "sources": [], "llm_used": False, "session_id": session_id,
                    **ai_metadata(llm_used=False, has_context=False), "grounded": False}}

    threading.Thread(target=_run, daemon=True).start()
    return job_id


def get_chat_job(job_id: str) -> Optional[Dict[str, Any]]:
    with _chat_lock:
        return _chat_jobs.get(job_id)