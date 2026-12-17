"""Synthèse des exports FortiGate de juin 2026 (repli si l'API du jour échoue)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from naica.analyze.fortigate import analyze_json

ROOT = Path(__file__).resolve().parent.parent / "forti"
files = {
    "Bonaberi": ROOT / "policyList-root-policy-standard-interface-pair_2026-06-08.json",
    "Yaounde": ROOT / "yaounde policyList-root-policy-standard-interface-pair_2026-06-08 (1).json",
    "Bafoussam": ROOT / "bafoussam policyList-root-policy-standard-interface-pair_2026-06-08 (1).json",
    "Garoua": ROOT / "garoua policyList-root-policy-standard-interface-pair_2026-06-08 (1).json",
    "Ngaoundere": ROOT / "ngaoundere policyList-root-policy-standard-interface-pair_2026-06-08 (1).json",
}

out = {}
for site, p in files.items():
    if not p.exists():
        print("MISSING", site, p.name)
        continue
    policies = json.loads(p.read_text(encoding="utf-8"))
    r = analyze_json(policies)
    c = r["counts"]
    out[site] = {"n": len(policies), **c, "findings": len(r.get("findings") or [])}
    print(f"{site:12} pol={len(policies):4} all_all={c.get('all_to_all')} no_utm={c.get('no_inspection')} "
          f"temp={c.get('temporary')} svc_all={c.get('service_any')} findings={len(r.get('findings') or [])}")

dest = Path(__file__).resolve().parent.parent / "data" / "audit" / "fortigate_juin2026.json"
dest.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
print("wrote", dest)
