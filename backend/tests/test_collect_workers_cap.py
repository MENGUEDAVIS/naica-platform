"""La collecte lancée dans le processus de l'API ne doit pas le figer."""
from naica.collect.config_collector import resolve_collect_workers
from naica.runtime import collection_active, set_collection_active


def test_api_process_caps_parallel_ssh_at_two(monkeypatch):
    monkeypatch.delenv("NAICA_COLLECT_WORKERS", raising=False)
    assert resolve_collect_workers(8) == 2
    assert resolve_collect_workers(1) == 1


def test_env_can_raise_the_cap_for_a_standalone_script(monkeypatch):
    monkeypatch.setenv("NAICA_COLLECT_WORKERS", "6")
    assert resolve_collect_workers(8) == 6
    assert resolve_collect_workers(4) == 4


def test_invalid_env_keeps_the_api_cap(monkeypatch):
    monkeypatch.setenv("NAICA_COLLECT_WORKERS", "beaucoup")
    assert resolve_collect_workers(8) == 2


def test_collection_flag_pauses_and_resumes():
    set_collection_active(False)
    assert collection_active() is False
    set_collection_active(True)
    assert collection_active() is True
    set_collection_active(False)
    assert collection_active() is False
