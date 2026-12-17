"""
Configuration pytest commune — isole les tests de la base de production.

Tous les tests s'exécutent sur une base SQLite temporaire : ils n'écrivent jamais
dans `data/naica.db` (ce qui, auparavant, injectait des équipements fictifs comme
FIXTURE_* / RAG_TEST_* dans l'inventaire réel).
"""

import os
import shutil
import tempfile
from pathlib import Path

import pytest

from naica.database import db


@pytest.fixture(autouse=True, scope="session")
def _isolated_test_db():
    tmpdir = tempfile.mkdtemp(prefix="naica_tests_")
    original = db.DB_PATH
    db.DB_PATH = Path(tmpdir) / "test_naica.db"
    db.init_db()
    try:
        yield
    finally:
        db.DB_PATH = original
        shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.fixture(autouse=True)
def _no_background_live_wan_probe(monkeypatch):
    """Garde-fou : AUCUN test ne doit lancer de sonde WAN réelle.

    `wan_monitor.latest_weather()` (appelée notamment par `build_metrics()` et `/wan/weather`) déclenche
    `probe_async()` quand la base est vide : un thread envoie alors de vrais pings ICMP vers les liens déclarés
    et écrit dans la base COURANTE, y compris après que le test a restauré le chemin de base. Incident réel du
    19/10/2026 : 14 relevés `ping` écrits dans la base de référence. Un test qui veut exercer la sonde doit
    moquer le transport lui-même (le monkeypatch du test passe après celui-ci et prévaut).
    """
    from naica.analyze import wan_monitor
    monkeypatch.setattr(wan_monitor, "probe_async", lambda *a, **k: {"started": False, "reason": "bloqué en test"}, raising=False)
