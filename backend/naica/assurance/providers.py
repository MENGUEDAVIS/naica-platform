"""
Architecture de fournisseurs (cycle de vie, vulnérabilités, conseils de mise à niveau).

Contrat commun : chaque fournisseur déclare `ProviderInfo` (fournisseurs couverts, type de source, fraîcheur,
limites de débit) ; il ne lève JAMAIS vers l'appelant — une panne devient `ProviderResult(error=…)`. Les
résultats passent par `cached_call` : stale-while-revalidate (une panne ne supprime pas la dernière valeur valide,
elle la marque `stale`). Priorité des sources : API officielle > export client > table curée avec provenance >
repli contrôlé > inconnu.

Aucun scraping Internet : les seuls accès réseau sont l'API Cisco (OAuth) quand les identifiants existent.
"""

import json
import re
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from naica.assurance import store
from naica.assurance.lifecycle_model import heuristic_hints
from naica.assurance.model import (
    AdvisoryRecord, LifecycleRecord, Milestone, MILESTONES, SourceEvidence, empty_milestones,
)

DATA_DIR = Path(__file__).parent / "data"


# ---------------------------------------------------------------------------------------------
# Déclarations
# ---------------------------------------------------------------------------------------------

@dataclass
class ProviderInfo:
    id: str
    name: str
    source_type: str                    # official_api | customer_export | curated_table | heuristic | fallback
    vendors: Tuple[str, ...]
    os_families: Tuple[str, ...]
    kind: str                           # lifecycle | vulnerability | upgrade
    ttl_s: int = 7 * 86400
    rate_limit_per_min: Optional[int] = None
    description: str = ""
    enabled: bool = True


@dataclass
class ProviderResult:
    records: List[Any] = field(default_factory=list)
    source: Optional[SourceEvidence] = None
    stale: bool = False
    error: Optional[str] = None


class RateLimiter:
    """Fenêtre glissante d'une minute. `acquire()` False = limite atteinte (l'appelant sert la valeur en cache)."""

    def __init__(self, per_min: Optional[int]):
        self.per_min = per_min
        self._hits: List[float] = []
        self._lock = threading.Lock()

    def acquire(self) -> bool:
        if not self.per_min:
            return True
        now = time.time()
        with self._lock:
            self._hits = [t for t in self._hits if now - t < 60]
            if len(self._hits) >= self.per_min:
                return False
            self._hits.append(now)
            return True


class _Base(ABC):
    info: ProviderInfo

    def __init__(self) -> None:
        self.info = replace(type(self).info)          # copie d'instance : désactiver un fournisseur n'affecte pas la classe
        self.limiter = RateLimiter(self.info.rate_limit_per_min)

    def covers(self, vendor: str, os_family: Optional[str]) -> bool:
        return (self.info.enabled and (vendor or "").lower() in self.info.vendors
                and (not os_family or os_family in self.info.os_families or "*" in self.info.os_families))

    def describe(self) -> Dict[str, Any]:
        i = self.info
        return {"id": i.id, "name": i.name, "kind": i.kind, "source_type": i.source_type, "vendors": list(i.vendors),
                "os_families": list(i.os_families), "ttl_s": i.ttl_s, "rate_limit_per_min": i.rate_limit_per_min,
                "enabled": i.enabled, "description": i.description}


class LifecycleProvider(_Base):
    @abstractmethod
    def lifecycle(self, product: Dict[str, Any], release: Dict[str, Any]) -> ProviderResult: ...


class VulnerabilityProvider(_Base):
    @abstractmethod
    def advisories(self, release: Dict[str, Any], product: Optional[Dict[str, Any]] = None,
                   features: Optional[Dict[str, Any]] = None) -> ProviderResult: ...


class UpgradeAdvisoryProvider(_Base):
    @abstractmethod
    def advise(self, product: Dict[str, Any], release: Dict[str, Any]) -> ProviderResult: ...


# ---------------------------------------------------------------------------------------------
# Cache stale-while-revalidate
# ---------------------------------------------------------------------------------------------

_inflight: set = set()
_inflight_lock = threading.Lock()


def _age_s(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        return (datetime.now() - datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S")).total_seconds()
    except ValueError:
        return None


def cached_call(provider: _Base, key: str, fetch: Callable[[], Any], allow_network: bool = False,
                background_refresh: bool = False, force_refresh: bool = False) -> Dict[str, Any]:
    """{payload, stale, error, retrieved_at, from_cache}.
      - valeur fraîche en cache -> servie telle quelle ;
      - valeur périmée + background_refresh -> servie immédiatement, rafraîchie en tâche de fond (SWR) ;
      - valeur périmée + allow_network=False -> servie `stale` sans appel ;
      - appel en échec -> la dernière valeur valide est servie `stale` avec l'erreur ; aucune valeur -> payload None.
    Un fournisseur désactivé ou limité en débit se comporte comme un échec (jamais comme « aucune donnée »)."""
    pid = provider.info.id
    row = store.cache_get(pid, key)
    has = bool(row and row.get("payload") is not None)
    age = _age_s(row.get("retrieved_at")) if row else None
    fresh = has and age is not None and age < (row.get("ttl_s") or provider.info.ttl_s)
    if fresh and not (force_refresh and allow_network):
        return {"payload": row["payload"], "stale": False, "error": None, "retrieved_at": row["retrieved_at"], "from_cache": True}

    def refresh() -> Tuple[bool, Optional[str]]:
        if not provider.info.enabled:
            return False, "provider_disabled"
        if not provider.limiter.acquire():
            return False, "rate_limited"
        try:
            payload = fetch()
        except Exception as e:     # un fournisseur ne remonte jamais d'exception
            return False, f"{type(e).__name__}: {e}"
        store.cache_put(pid, key, payload, provider.info.ttl_s)
        return True, None

    if has and background_refresh and allow_network:
        tag = (pid, key)
        with _inflight_lock:
            start = tag not in _inflight
            _inflight.add(tag)
        if start:
            def run():
                try:
                    ok, err = refresh()
                    if not ok:
                        store.cache_mark_error(pid, key, err or "error")
                finally:
                    with _inflight_lock:
                        _inflight.discard(tag)
            threading.Thread(target=run, daemon=True, name=f"swr-{pid}").start()
        return {"payload": row["payload"], "stale": True, "error": None, "retrieved_at": row["retrieved_at"], "from_cache": True,
                "revalidating": True}

    if not allow_network:
        return {"payload": row["payload"] if has else None, "stale": has, "error": "network_disabled",
                "retrieved_at": row.get("retrieved_at") if row else None, "from_cache": has}
    ok, err = refresh()
    if ok:
        fresh_row = store.cache_get(pid, key)
        return {"payload": fresh_row["payload"], "stale": False, "error": None, "retrieved_at": fresh_row["retrieved_at"], "from_cache": False}
    store.cache_mark_error(pid, key, err or "error")
    return {"payload": row["payload"] if has else None, "stale": has, "error": err,
            "retrieved_at": row.get("retrieved_at") if row else None, "from_cache": has}


# ---------------------------------------------------------------------------------------------
# Cycle de vie — table curée Cisco (provenance par entrée)
# ---------------------------------------------------------------------------------------------

def _load_json(name: str) -> Dict[str, Any]:
    try:
        return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))
    except Exception:
        return {}


def _record_from_dates(subject_kind: str, subject: str, scope: str, provider: str, dates: Dict[str, Optional[str]],
                       state: str, source: str, retrieved_at: Optional[str], confidence: Optional[float],
                       source_url: Optional[str], note: Optional[str] = None) -> LifecycleRecord:
    ms = empty_milestones()
    for name in MILESTONES:
        d = dates.get(name)
        if d:
            ms[name] = Milestone(name=name, date=str(d)[:10], state=state, source=source, retrieved_at=retrieved_at,
                                 confidence=confidence, source_url=source_url, note=note)
    return LifecycleRecord(subject_kind=subject_kind, subject=subject, scope=scope, provider=provider, milestones=ms)


def release_key(release: Dict[str, Any]) -> Optional[str]:
    fam = (release.get("os_family") or {}).get("value") if isinstance(release.get("os_family"), dict) else release.get("os_family")
    train = release.get("train") or (release.get("version") or {}).get("train")
    return f"{fam} {train}" if fam and train else None


class CiscoCuratedLifecycleProvider(LifecycleProvider):
    info = ProviderInfo(id="cisco_curated", name="Table curée Cisco (provenance par entrée)", source_type="curated_table",
                        vendors=("cisco",), os_families=("ios", "iosxe"), kind="lifecycle", ttl_s=3600,
                        description="data/cisco_lifecycle_curated.json — une clé absente signifie INCONNU.")

    def __init__(self, data: Optional[Dict[str, Any]] = None) -> None:
        super().__init__()
        self._data = data

    def _doc(self) -> Dict[str, Any]:
        return self._data if self._data is not None else _load_json("cisco_lifecycle_curated.json")

    def lifecycle(self, product: Dict[str, Any], release: Dict[str, Any]) -> ProviderResult:
        doc = self._doc()
        src = SourceEvidence(source_id="cisco_curated", provider="cisco_curated", kind="file",
                             uri="data/cisco_lifecycle_curated.json", retrieved_at=store.now(), version=doc.get("schema"))
        records: List[LifecycleRecord] = []
        rkey = release_key(release)
        if rkey:
            for e in doc.get("software_trains", []):
                if e.get("key") == rkey:
                    records.append(_record_from_dates("release", rkey, "train", "cisco_curated", e["dates"], "confirmed",
                                                      f"curated:{e['key']}", e.get("retrieved_at"), e.get("confidence", 0.7),
                                                      e.get("source_url"), e.get("note")))
        pid = ((product.get("exact_pid") or {}).get("value") or "").upper().rstrip("=")
        if pid:
            for e in doc.get("hardware", []):
                if (e.get("key") or "").upper() == pid:
                    records.append(_record_from_dates("product", pid, "exact", "cisco_curated", e["dates"], "confirmed",
                                                      f"curated:{e['key']}", e.get("retrieved_at"), e.get("confidence", 0.8), e.get("source_url")))
        return ProviderResult(records=records, source=src)


class CustomerExportLifecycleProvider(LifecycleProvider):
    """Entrées importées (export du portail Cisco / contrat) stockées en base avec provenance. PID exact -> confirmed ;
    famille -> inferred (une date de famille appliquée à un produit précis n'est pas une date de ce produit)."""
    info = ProviderInfo(id="customer_export", name="Export client (portail / contrat)", source_type="customer_export",
                        vendors=("cisco",), os_families=("*",), kind="lifecycle", ttl_s=600,
                        description="Import manuel via /api/v1/sources/lifecycle-import (CSV/JSON), provenance par ligne.")

    def lifecycle(self, product: Dict[str, Any], release: Dict[str, Any]) -> ProviderResult:
        src = SourceEvidence(source_id="customer_export", provider="customer_export", kind="file", retrieved_at=store.now())
        recs: List[LifecycleRecord] = []
        pid = ((product.get("exact_pid") or {}).get("value") or "").upper().rstrip("=")
        fam = (product.get("product_family") or {}).get("value")
        rkey = release_key(release)
        for kind, key, scope in (("product", pid, "exact"), ("product", fam, "family"), ("release", rkey, "train")):
            if not key:
                continue
            for e in store.list_lifecycle_entries(scope_kind="family" if scope == "family" else kind, key=key):
                conf = e.get("confidence") or (0.85 if scope != "family" else 0.6)
                state = "confirmed" if scope != "family" else "inferred"
                recs.append(_record_from_dates(kind, key, scope, "customer_export", e["dates"], state,
                                               f"export:{e['source_label']}", e["retrieved_at"], conf, e.get("source_url")))
        return ProviderResult(records=recs, source=src)


def parse_eox_response(payload: Dict[str, Any], pid: str) -> List[LifecycleRecord]:
    """Réponse EoX v5 de Cisco (`EOXRecord[]`). Champs {value, format}. Dates absentes -> jalon non renseigné."""
    out: List[LifecycleRecord] = []
    fields = {"end_of_sale": "EndOfSaleDate", "end_of_software_maintenance": "EndOfSWMaintenanceReleases",
              "end_of_security_support": "EndOfSecurityVulSupportDate", "last_date_of_support": "LastDateOfSupport"}
    for rec in payload.get("EOXRecord", []) or []:
        if rec.get("EOXError"):
            continue
        dates = {}
        for name, f in fields.items():
            v = (rec.get(f) or {}).get("value") if isinstance(rec.get(f), dict) else None
            dates[name] = v if v and re.match(r"^\d{4}-\d{2}-\d{2}$", v) else None
        out.append(_record_from_dates("product", pid, "exact", "cisco_eox", dates, "confirmed", "cisco_eox_api",
                                      store.now(), 0.95, rec.get("LinkToProductBulletinURL")))
    return out


class CiscoEoXLifecycleProvider(LifecycleProvider):
    """API officielle EoX (OAuth2). Désactivée sans identifiants ; le compte actuel reçoit 403 « Developer Inactive » :
    la panne est enregistrée comme erreur de fournisseur, le dernier résultat valide est conservé (stale)."""
    info = ProviderInfo(id="cisco_eox", name="Cisco EoX API", source_type="official_api", vendors=("cisco",),
                        os_families=("*",), kind="lifecycle", ttl_s=7 * 86400, rate_limit_per_min=30,
                        description="https://apix.cisco.com/supporttools/eox/rest/5/EOXByProductID — requiert un contrat/compte actif.")
    URL = "https://apix.cisco.com/supporttools/eox/rest/5/EOXByProductID/1/{pid}"

    def __init__(self, settings: Optional[Dict[str, Any]] = None, http: Optional[Callable[..., Any]] = None) -> None:
        super().__init__()
        self._settings, self._http = settings, http
        self.info.enabled = bool(self._creds()[0])

    def _creds(self) -> Tuple[str, str]:
        if self._settings is not None:
            return self._settings.get("client_id", ""), self._settings.get("client_secret", "")
        try:
            from config.loader import load_settings
            s = load_settings()
            if not s.get("cisco_eox.enabled", False):
                return "", ""
            return s.get("cisco_psirt.client_id", ""), s.get("cisco_psirt.client_secret", "")
        except Exception:
            return "", ""

    def _fetch(self, pid: str) -> Dict[str, Any]:
        import requests
        from naica.analyze.cve_engine import _get_token
        cid, sec = self._creds()
        token = _get_token(cid, sec)
        if not token:
            raise RuntimeError("EOX_NO_TOKEN")
        http = self._http or requests.get
        resp = http(self.URL.format(pid=pid), headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}, timeout=20)
        if resp.status_code == 403:
            raise RuntimeError("EOX_FORBIDDEN (compte sans accès EoX actif)")
        resp.raise_for_status()
        return resp.json()

    def get_cached(self, product: Dict[str, Any], release: Dict[str, Any]) -> ProviderResult:
        return self._result(product, allow_network=False)

    def refresh(self, product: Dict[str, Any], release: Dict[str, Any]) -> ProviderResult:
        """Explicit acquisition; reads must use get_cached/lifecycle instead."""
        return self._result(product, allow_network=True)

    def lifecycle(self, product: Dict[str, Any], release: Dict[str, Any]) -> ProviderResult:
        return self.get_cached(product, release)

    def _result(self, product: Dict[str, Any], *, allow_network: bool) -> ProviderResult:
        pid = ((product.get("exact_pid") or {}).get("value") or "")
        if not pid or (product.get("exact_pid") or {}).get("state") != "confirmed":
            return ProviderResult(source=SourceEvidence("cisco_eox", "cisco_eox", "api", status="disabled",
                                                        error="PID exact confirmé requis"), error="PID exact confirmé requis")
        res = cached_call(self, pid, lambda: self._fetch(pid), allow_network=allow_network,
                          force_refresh=allow_network)
        src = SourceEvidence("cisco_eox", "cisco_eox", "api", status="stale" if res["stale"] else ("ok" if res["payload"] else "error"),
                             uri=self.URL.format(pid=pid), retrieved_at=res["retrieved_at"], error=res["error"])
        recs = parse_eox_response(res["payload"], pid) if res["payload"] else []
        for r in recs:
            r.stale = res["stale"]
            for milestone in r.milestones.values():
                if milestone.date:
                    milestone.retrieved_at = res["retrieved_at"]
        return ProviderResult(records=recs, source=src, stale=res["stale"], error=res["error"])


# ---------------------------------------------------------------------------------------------
# Vulnérabilités — Cisco PSIRT (openVuln v2)
# ---------------------------------------------------------------------------------------------

_ENABLEMENT = re.compile(r"(is|are|been|be)\s+(enabled|configured|running)|enabled\b|configured with|when .{0,60}(enabled|configured)|"
                         r"only if|if (the )?[A-Za-z ]{0,40}(is|are)\b", re.I)

# (feature, motif dans le titre/résumé) — règles de texte NAICA : état « inferred », jamais un fait constructeur
FEATURE_TEXT_RULES: List[Tuple[str, str]] = [
    ("http_server", r"\bHTTP(S)? Server\b|\bWeb UI\b|web[- ]based (management|user interface)|\bHTTP/HTTPS\b"),
    ("snmp", r"\bSNMP\b"),
    ("smart_install", r"Smart Install"),
    ("ssh", r"\bSSH (server|subsystem)\b"),
    ("telnet", r"\bTelnet (server|service)\b"),
    ("dhcp_server", r"\bDHCP(v4|v6)? (server|relay|snooping)\b"),
    ("ikev2_ipsec", r"IKEv2|IPsec|ISAKMP"),
    ("sip", r"\bSIP\b"),
]


def derive_required_features(title: str, summary: str) -> List[Dict[str, Any]]:
    """Exigences de fonction déduites du TEXTE de l'avis (source `advisory_text_rule`, état `inferred`).
    strength = explicit (phrase d'activation dans la même phrase) | weak (simple mention)."""
    text = f"{title}. {re.sub(r'<[^>]+>', ' ', summary or '')}"
    sentences = re.split(r"(?<=[.!?])\s+", text)
    found: Dict[str, Dict[str, Any]] = {}
    for feature, rx in FEATURE_TEXT_RULES:
        for s in sentences:
            if re.search(rx, s, re.I):
                strong = bool(_ENABLEMENT.search(s))
                cur = found.get(feature)
                if cur is None or (strong and cur["strength"] == "weak"):
                    found[feature] = {"feature": feature, "source": "advisory_text_rule", "state": "inferred",
                                      "strength": "explicit" if strong else "weak", "evidence": s.strip()[:200]}
    return list(found.values())


def parse_psirt_advisory(adv: Dict[str, Any], os_family: str, curated: Optional[Dict[str, Any]] = None) -> AdvisoryRecord:
    """Avis openVuln v2 -> AdvisoryRecord (contexte complet conservé : CVE multiples, releases corrigées, fonctions…)."""
    def _f(v: Any) -> Optional[float]:
        try:
            return float(v)
        except (TypeError, ValueError):
            return None

    def _l(v: Any) -> List[str]:
        if v is None:
            return []
        if isinstance(v, str):
            return [x.strip() for x in re.split(r"[,;\n]", v) if x.strip()]
        return [str(x) for x in v]

    aid = adv.get("advisoryId") or adv.get("advisory_id") or "UNKNOWN"
    title = (adv.get("advisoryTitle") or adv.get("summary") or "")[:500]
    summary = adv.get("summary") or ""
    cur = (curated or {}).get(aid, {})
    feats = derive_required_features(title, summary)
    if cur.get("required_features"):       # table curée : prioritaire sur le texte
        feats = [{"feature": f, "source": "curated", "state": "declared", "strength": "hard",
                  "evidence": cur.get("source_url") or "table curée"} for f in cur["required_features"]]
    first_fixed = _l(adv.get("firstFixed"))
    return AdvisoryRecord(
        advisory_id=aid, title=title, cve_ids=_l(adv.get("cves")) or [], cvss=_f(adv.get("cvssBaseScore")),
        vendor_severity=adv.get("sir"), published_at=adv.get("firstPublished"), updated_at=adv.get("lastUpdated"),
        url=adv.get("publicationUrl") or adv.get("url"), os_family=os_family,
        affected_releases=_l(adv.get("iosRelease"))[:400], first_fixed=first_fixed, fixed_releases=first_fixed,
        affected_platforms=cur.get("affected_platforms") or [], required_features=feats,
        workarounds=(adv.get("workarounds") or None), summary=re.sub(r"<[^>]+>", " ", summary)[:1500],
        source={"provider": "cisco_psirt", "kind": "api", "retrieved_at": store.now()},
        feature_independent=bool(cur.get("feature_independent")))


class CiscoPSIRTProvider(VulnerabilityProvider):
    info = ProviderInfo(id="cisco_psirt", name="Cisco PSIRT openVuln", source_type="official_api", vendors=("cisco",),
                        os_families=("ios", "iosxe"), kind="vulnerability", ttl_s=24 * 3600, rate_limit_per_min=30,
                        description="OSType/{ios|iosxe}?version= — famille d'OS issue de `show version` (jamais de la forme de la version).")
    URL = "https://apix.cisco.com/security/advisories/v2/OSType/{ostype}"

    def __init__(self, creds: Optional[Dict[str, str]] = None, http: Optional[Callable[..., Any]] = None) -> None:
        super().__init__()
        self._creds_override, self._http = creds, http

    def _creds(self) -> Tuple[str, str]:
        if self._creds_override is not None:
            return self._creds_override.get("client_id", ""), self._creds_override.get("client_secret", "")
        try:
            from config.loader import load_settings
            s = load_settings()
            return s.get("cisco_psirt.client_id", ""), s.get("cisco_psirt.client_secret", "")
        except Exception:
            return "", ""

    def _fetch(self, ostype: str, version: str) -> Dict[str, Any]:
        import requests
        from naica.analyze.cve_engine import _get_token
        cid, sec = self._creds()
        token = _get_token(cid, sec)
        if not token:
            from naica.analyze.cve_engine import _last_token_failure
            raise RuntimeError(f"PSIRT_NO_TOKEN:{_last_token_failure.get('code') or 'auth_error'}")
        http = self._http or requests.get
        resp = http(self.URL.format(ostype=ostype), headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                    params={"version": version}, timeout=25)
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or not isinstance(data.get("advisories", []), list):
            raise ValueError("invalid_payload")
        return data

    def advisories(self, release: Dict[str, Any], product: Optional[Dict[str, Any]] = None,
                   features: Optional[Dict[str, Any]] = None, allow_network: bool = False) -> ProviderResult:
        os_family = (release.get("os_family") or {}).get("value") if isinstance(release.get("os_family"), dict) else release.get("os_family")
        raw = release.get("version_raw")
        if os_family not in ("ios", "iosxe") or not raw:
            return ProviderResult(source=SourceEvidence("cisco_psirt", "cisco_psirt", "api", status="disabled",
                                                        error="famille d'OS ou version inconnue : aucune requête (pas de devinette)"),
                                  error="famille d'OS ou version inconnue")
        key = f"{os_family}:{raw}"
        res = cached_call(self, key, lambda: self._fetch(os_family, raw), allow_network=allow_network)
        curated = _load_json("cisco_advisory_features.json").get("advisories", {})
        recs = [parse_psirt_advisory(a, os_family, curated) for a in ((res["payload"] or {}).get("advisories") or [])]
        status = "stale" if res["stale"] else ("ok" if res["payload"] is not None else "error")
        return ProviderResult(records=recs, stale=res["stale"], error=res["error"],
                              source=SourceEvidence("cisco_psirt", "cisco_psirt", "api", status=status, uri=self.URL.format(ostype=os_family),
                                                    retrieved_at=res["retrieved_at"], error=res["error"]))


# ---------------------------------------------------------------------------------------------
# Conseils de mise à niveau — table curée (releases recommandées, compatibilité matérielle)
# ---------------------------------------------------------------------------------------------

class CuratedUpgradeAdvisoryProvider(UpgradeAdvisoryProvider):
    info = ProviderInfo(id="cisco_upgrade_curated", name="Releases recommandées / compatibilité (table curée)", source_type="curated_table",
                        vendors=("cisco",), os_families=("ios", "iosxe"), kind="upgrade", ttl_s=3600,
                        description="data/cisco_recommended_releases.json — vide par défaut ; « dernière version » n'y est jamais une recommandation.")

    def __init__(self, data: Optional[Dict[str, Any]] = None) -> None:
        super().__init__()
        self._data = data

    def advise(self, product: Dict[str, Any], release: Dict[str, Any]) -> ProviderResult:
        doc = self._data if self._data is not None else _load_json("cisco_recommended_releases.json")
        fam = (product.get("product_family") or {}).get("value")
        os_family = (release.get("os_family") or {}).get("value") if isinstance(release.get("os_family"), dict) else None
        recs = [r for r in doc.get("recommended", []) if r.get("family") == fam and r.get("os_family") == os_family]
        compat = doc.get("hardware_compatibility", [])
        return ProviderResult(records=[{"recommended": recs, "compatibility": compat}],
                              source=SourceEvidence("cisco_upgrade_curated", "cisco_upgrade_curated", "file", retrieved_at=store.now(),
                                                    version=doc.get("schema")))


# ---------------------------------------------------------------------------------------------
# Registre
# ---------------------------------------------------------------------------------------------

class Registry:
    def __init__(self) -> None:
        self.lifecycle: List[LifecycleProvider] = []
        self.vulnerability: List[VulnerabilityProvider] = []
        self.upgrade: List[UpgradeAdvisoryProvider] = []

    def providers(self) -> List[_Base]:
        return [*self.lifecycle, *self.vulnerability, *self.upgrade]

    def for_lifecycle(self, vendor: str, os_family: Optional[str]) -> List[LifecycleProvider]:
        from naica.assurance.lifecycle_model import SOURCE_PRIORITY
        return sorted((p for p in self.lifecycle if p.covers(vendor, os_family)),
                      key=lambda p: SOURCE_PRIORITY.get(p.info.source_type, 5))

    def source_types(self) -> Dict[str, str]:
        return {p.info.id: p.info.source_type for p in self.providers()}


_REGISTRY: Optional[Registry] = None


def default_registry(rebuild: bool = False) -> Registry:
    global _REGISTRY
    if _REGISTRY is None or rebuild:
        r = Registry()
        r.lifecycle = [CiscoEoXLifecycleProvider(), CustomerExportLifecycleProvider(), CiscoCuratedLifecycleProvider()]
        r.vulnerability = [CiscoPSIRTProvider()]
        r.upgrade = [CuratedUpgradeAdvisoryProvider()]
        _REGISTRY = r
    return _REGISTRY


def resolve_lifecycle(identity: Dict[str, Any], registry: Optional[Registry] = None) -> Dict[str, Any]:
    """Cycle de vie du MATÉRIEL (par PID) et du LOGICIEL (par train) pour une identité, sources fusionnées par priorité.
    Retourne {hardware, software, sources[], errors[]}. Une absence de source donne `None`, jamais une date."""
    from naica.assurance.lifecycle_model import merge_records
    reg = registry or default_registry()
    product = identity.get("product") or {}
    sw = identity.get("software") or {}
    os_family = (sw.get("os_family") or {}).get("value")
    vendor = identity.get("vendor", "cisco")
    hw_recs: List[LifecycleRecord] = []
    sw_recs: List[LifecycleRecord] = []
    sources, errors = [], []
    for p in reg.for_lifecycle(vendor, os_family):
        try:
            res = p.lifecycle(product, sw)
        except Exception as e:                                     # un fournisseur ne fait jamais échouer l'ensemble
            errors.append({"provider": p.info.id, "error": f"{type(e).__name__}: {e}"})
            continue
        if res.source:
            sources.append(res.source.to_dict())
        if res.error:
            errors.append({"provider": p.info.id, "error": res.error, "stale": res.stale})
        for r in res.records:
            (hw_recs if r.subject_kind == "product" else sw_recs).append(r)
    st = reg.source_types()
    hw = merge_records(hw_recs, st)
    swr = merge_records(sw_recs, st)
    hints = heuristic_hints(os_family, sw.get("version") or {})
    if swr is None and hints:
        swr = LifecycleRecord(subject_kind="release", subject=release_key(sw) or "?", scope="train", provider="naica_heuristic",
                              milestones=empty_milestones(), hints=hints)
    elif swr is not None:
        swr.hints = hints if not any(m.date for m in swr.milestones.values()) else []
    return {"hardware": hw, "software": swr, "sources": sources, "errors": errors}
