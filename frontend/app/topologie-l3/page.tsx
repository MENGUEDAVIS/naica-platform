"use client";

import { AppShell } from "@/components/naica/app-shell";
import { L3TopologyIntel } from "@/components/naica/l3-topology-intel";
import { useSiteFilter } from "@/components/naica/site-context";

function TopologieL3Body() {
  const { selectedSite } = useSiteFilter();
  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <L3TopologyIntel selectedSite={selectedSite} />
    </div>
  );
}

export default function TopologieL3Page() {
  return (
    <AppShell
      title="Topologie L3 & BGP"
      subtitle="Adjacences BGP/OSPF, domaines VRF/VDOM, rattachement physique des next-hops et sécurité inter-VLAN"
    >
      <TopologieL3Body />
    </AppShell>
  );
}
