"use client";

import { AppShell } from "@/components/naica/app-shell";
import { CapacitySla } from "@/components/naica/capacity-sla";

export default function CapacitePage() {
  return (
    <AppShell
      title="Capacité & SLA opérateurs"
      subtitle="Prévision de saturation (ports, PoE, DHCP) et conformité contractuelle opérateurs"
    >
      <div className="h-full w-full overflow-y-auto p-4">
        <CapacitySla />
      </div>
    </AppShell>
  );
}
