"""Basic CVE engine tests (no network calls in unit test)."""
from naica.analyze.cve_engine import _fetch_advisories


def test_cve_fetch_graceful_when_no_creds(monkeypatch):
    # Should not crash
    res = _fetch_advisories("12.2(25)SEE1", token="", min_cvss=7.0)
    assert isinstance(res, list)


# --- Non-régression : famille de système interrogée chez Cisco -----------------
# Cisco expose un catalogue d'avis distinct par OSType. Interroger « ios » avec une
# version IOS-XE ne renvoie aucun avis : les Catalyst 9200/9300 paraissaient alors
# exempts de vulnérabilité (fausse absence de CVE).

def test_ostype_iosxe_pour_version_pointee():
    from naica.analyze.cve_engine import _os_type
    assert _os_type("17.9.8") == "iosxe"      # C9200L
    assert _os_type("16.12.5a") == "iosxe"


def test_ostype_ios_pour_version_parenthesee():
    from naica.analyze.cve_engine import _os_type
    assert _os_type("15.2(7)E4") == "ios"     # Catalyst 2960
    assert _os_type("12.2(55)SE7") == "ios"
