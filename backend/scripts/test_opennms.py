import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from naica.collect.existing_apis import fetch_opennms_nodes, fetch_opennms_alarms, fetch_opennms_outages

print("=== NODES ===")
nodes = fetch_opennms_nodes()
print(f"{len(nodes)} noeud(s)")
for n in nodes[:5]:
    print(" ", n)

print("\n=== ALARMS ===")
alarms = fetch_opennms_alarms(10)
print(f"{len(alarms)} alarme(s)")
for a in alarms[:3]:
    print(" ", a.get("logMessage", a.get("reductionKey", ""))[:80])

print("\n=== OUTAGES (courants) ===")
outages = fetch_opennms_outages(current_only=True)
print(f"{len(outages)} panne(s) en cours")
for o in outages[:5]:
    print(" ", o.get("nodeLabel"), o.get("ipAddress"), o.get("serviceLostDate"))
