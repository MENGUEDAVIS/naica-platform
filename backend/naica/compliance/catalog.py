"""
Catalogue de politiques versionné : chargement + validation stricte des fichiers YAML de `catalog/`.

Un catalogue invalide (évaluateur inconnu, contrôle ISO inexistant, mapping « vérifié » sans
identifiant, texte normatif manifestement recopié…) échoue au chargement : on ne publie jamais de
métadonnées incohérentes.
"""

from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from naica.compliance import model as M

CATALOG_DIR = Path(__file__).parent / "catalog"
MAX_FREE_TEXT = 400          # garde-fou : une interprétation NAICA est courte (pas de recopie de norme)


class CatalogError(ValueError):
    pass


def _read(name: str) -> dict:
    return yaml.safe_load((CATALOG_DIR / name).read_text(encoding="utf-8")) or {}


def _short(text: str, where: str) -> str:
    if len(text or "") > MAX_FREE_TEXT:
        raise CatalogError(f"{where}: texte > {MAX_FREE_TEXT} caractères (le catalogue ne stocke pas de texte normatif)")
    return text or ""


class Catalog:
    def __init__(self, frameworks: Dict[str, M.Framework], families: Dict[str, M.Family],
                 policies: Dict[str, M.Policy], version: int):
        self.frameworks, self.families, self.policies, self.version = frameworks, families, policies, version
        self._legacy = {lid: p.id for p in policies.values() for lid in p.legacy_ids}

    def policy(self, policy_id: str) -> Optional[M.Policy]:
        return self.policies.get(policy_id)

    def by_legacy_id(self, legacy_id: str) -> Optional[M.Policy]:
        pid = self._legacy.get(legacy_id)
        return self.policies.get(pid) if pid else None

    def active_policies(self) -> List[M.Policy]:
        return [p for p in self.policies.values() if p.status == "active"]

    def policies_for_framework(self, framework_id: str) -> List[M.Policy]:
        return [p for p in self.policies.values() if any(m.framework == framework_id for m in p.framework_mappings)]

    def internal_only(self) -> List[M.Policy]:
        """Politiques sans aucun mapping vers un référentiel faisant autorité."""
        return [p for p in self.policies.values() if not p.framework_mappings]


def _load() -> Catalog:
    from naica.compliance.evaluators import EVALUATORS

    fw_raw = _read("frameworks.yaml")
    frameworks: Dict[str, M.Framework] = {}
    for f in fw_raw.get("frameworks", []):
        fw = M.Framework(id=f["id"], name=f["name"], publisher=f["publisher"], source_type=f["source_type"],
                         url=f["url"], license_note=_short(f.get("license_note", ""), f["id"]),
                         retrieved_at=fw_raw.get("retrieved_at"))
        for c in f.get("controls") or []:
            fw.controls[c["identifier"]] = M.Control(
                framework=f["id"], identifier=c["identifier"], short_title=_short(c["short_title"], c["identifier"]),
                interpretation=_short(c["interpretation"], c["identifier"]), verified=bool(c.get("verified", False)),
                licensed_content_ref=c.get("licensed_content_ref"))
        frameworks[fw.id] = fw

    families = {f["id"]: M.Family(**f) for f in _read("families.yaml").get("families", [])}

    pol_raw = _read("policies.yaml")
    policies: Dict[str, M.Policy] = {}
    for p in pol_raw.get("policies", []):
        pid = p["id"]
        if pid in policies:
            raise CatalogError(f"{pid}: identifiant dupliqué")
        if p["severity"] not in M.SEVERITIES:
            raise CatalogError(f"{pid}: sévérité invalide {p['severity']}")
        if p.get("status", "active") not in M.POLICY_STATUSES:
            raise CatalogError(f"{pid}: statut invalide")
        if p["family"] not in families:
            raise CatalogError(f"{pid}: famille inconnue {p['family']}")
        if p["evaluator"] not in EVALUATORS:
            raise CatalogError(f"{pid}: évaluateur inconnu « {p['evaluator']} » (seuls les évaluateurs nommés de confiance sont permis)")
        if EVALUATORS[p["evaluator"]].version != str(p["evaluator_version"]):
            raise CatalogError(f"{pid}: evaluator_version {p['evaluator_version']} ≠ code ({EVALUATORS[p['evaluator']].version})")
        mappings = []
        for m in p.get("framework_mappings") or []:
            fw = frameworks.get(m["framework"])
            if fw is None:
                raise CatalogError(f"{pid}: référentiel inconnu {m['framework']}")
            if m["relationship"] not in M.RELATIONSHIPS or m["confidence"] not in M.CONFIDENCES \
                    or m["review_status"] not in M.REVIEW_STATUSES:
                raise CatalogError(f"{pid}: mapping invalide {m}")
            cid = m.get("control_id")
            if cid is not None and cid not in fw.controls:
                raise CatalogError(f"{pid}: contrôle {cid} absent du référentiel {fw.id}")
            if cid is None:
                if not m.get("topic"):
                    raise CatalogError(f"{pid}: mapping sans control_id doit porter un « topic »")
                if m["review_status"] == "verified":
                    raise CatalogError(f"{pid}: un mapping par thème (sans identifiant) ne peut pas être « verified »")
            mappings.append(M.FrameworkMapping(framework=m["framework"], control_id=cid, relationship=m["relationship"],
                                               confidence=m["confidence"], review_status=m["review_status"],
                                               topic=m.get("topic"), note=_short(m.get("note", ""), pid) or None))
        refs = []
        for r in p.get("references") or []:
            if r["kind"] not in M.REFERENCE_KINDS or not str(r["url"]).startswith("https://"):
                raise CatalogError(f"{pid}: référence invalide {r}")
            refs.append(M.Reference(kind=r["kind"], label=r["label"], url=r["url"], source_type=r.get("source_type", "vendor"),
                                    retrieved_at=pol_raw.get("retrieved_at") or fw_raw.get("retrieved_at")))
        a = p.get("applicability") or {}
        policies[pid] = M.Policy(
            id=pid, title=_short(p["title"], pid), description=_short(p["description"], pid),
            security_objective=_short(p["security_objective"], pid), rationale=_short(p["rationale"], pid),
            severity=p["severity"], family=p["family"], framework_mappings=mappings,
            applicability=M.Applicability(vendors=list(a.get("vendors") or []), platforms=list(a.get("platforms") or []),
                                          roles=list(a.get("roles") or []), capabilities=list(a.get("capabilities") or [])),
            evidence_requirements=[M.EvidenceRequirement(kind=e["kind"], required=e.get("required", True),
                                                         max_age_hours=e.get("max_age_hours"))
                                   for e in p.get("evidence_requirements") or []],
            evaluator=p["evaluator"], evaluator_version=str(p["evaluator_version"]),
            remediation_strategy=dict(p.get("remediation_strategy") or {}), references=refs,
            version=int(p["version"]), status=p.get("status", "active"), legacy_ids=list(p.get("legacy_ids") or []))
    return Catalog(frameworks, families, policies, int(pol_raw.get("version", 1)))


@lru_cache(maxsize=1)
def get_catalog() -> Catalog:
    return _load()


def reload_catalog() -> Catalog:
    get_catalog.cache_clear()
    return get_catalog()
