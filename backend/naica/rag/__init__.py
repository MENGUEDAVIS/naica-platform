"""
NAICA RAG Assistant — chat ancré sur la base locale.
L'IA reformule uniquement des faits extraits de SQLite ; jamais d'invention.
"""

from naica.rag.chat_service import ask_assistant, rebuild_index

__all__ = ["ask_assistant", "rebuild_index"]