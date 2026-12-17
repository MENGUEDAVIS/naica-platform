import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from naica.database import init_db
from naica.analyze.lifecycle import build_renewal_plan
init_db()
plan = build_renewal_plan()
out = Path(__file__).resolve().parent.parent / "data" / "audit" / "cycle_de_vie_preview.json"
out.write_text(json.dumps(plan, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
s = plan["summary"]
print("summary", s)
print("top 12:")
for i in plan["items"][:12]:
    print(f"  {i['risk_index']:3} {i['priority'][:22]:22} {i['site']:12} {i['hostname']:20} {i['ios_version']} {i['software_status']}")
