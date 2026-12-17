import json
from collections import Counter, defaultdict
from pathlib import Path

p = Path(__file__).resolve().parent.parent / "data" / "audit" / "snapshot_dsi.json"
s = json.loads(p.read_text(encoding="utf-8"))

print("=== PAR SITE/ROLE ===")
for r in s["by_site_role"]:
    print(f"  {r['site']:12} {r['role']:12} n={r['n']:2} ok={r['ok']}")

print("\n=== FINDINGS PAR SEVERITE ===")
for r in s.get("findings_by_sev") or []:
    print(" ", r)

print("\n=== ECARTS SYSTEMIQUES ===")
for r in s.get("findings_by_rule") or []:
    print(f"  {r['rule_id']:18} {r['severity']:10} n={r['n']:3}  {r['rule_name']}")

print("\n=== FINDINGS PAR SITE ===")
for r in s.get("findings_by_site") or []:
    print(" ", r)

print(f"\n=== SCORE MOYEN {s.get('avg_score')} ===")
scores = s.get("latest_scores") or []
by_site = defaultdict(list)
eol = []
ios = Counter()
models = Counter()
reach = Counter()
for d in s["devices"]:
    ios[d.get("ios_version") or "inconnu"] += 1
    models[d.get("model") or "inconnu"] += 1
    reach[bool(d.get("is_reachable"))] += 1
print("reachable", dict(reach))
print("IOS:")
for k, v in ios.most_common():
    print(f"  {k}: {v}")
print("MODELES:")
for k, v in models.most_common():
    print(f"  {k}: {v}")

print("\n=== SCORES (pire d'abord) ===")
for r in scores[:25]:
    print(f"  {r['score']:3}  {r['site']:12} {r['role']:12} {r['hostname']}")
    by_site[r["site"]].append(r["score"])
print("...")
print("scores par site (moyenne):")
for site, vals in sorted(by_site.items()):
    print(f"  {site:12} n={len(vals):2} moy={sum(vals)/len(vals):5.1f} min={min(vals)} max={max(vals)}")

print("\n=== CVE ===")
print("count", s.get("cve_count"))
print("by_sev", s.get("cve_by_sev"))
print("by_version:")
for r in (s.get("cve_by_version") or [])[:15]:
    print(" ", r)
print("top_cve:")
for r in (s.get("top_cve") or [])[:12]:
    print(" ", r)

print("\n=== HORS LIGNE / LAST SEEN ===")
for d in s["devices"]:
    if not d.get("is_reachable"):
        print(f"  {d['site']:12} {d['hostname']:20} {d['ip']:16} last={d.get('last_seen')} proto={d.get('protocol')} note={d.get('note')}")

print("\n=== LAST CONFIGS (20 plus recentes) ===")
for r in (s.get("last_configs") or [])[:20]:
    print(f"  {r['collected_at']}  {r['site']:12} {r['hostname']:20} {r['bytes']} o")
