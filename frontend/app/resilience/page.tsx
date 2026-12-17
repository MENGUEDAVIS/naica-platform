"use client";

import { AppShell } from "@/components/naica/app-shell";
import { ImpactSimulator } from "@/components/naica/impact-simulator";

export default function ResiliencePage() {
  return (
    <AppShell
      title="Résilience"
      subtitle="Simulation d'impact et points de défaillance uniques (SPOF)"
    >
      <div className="h-full w-full overflow-y-auto p-4">
        <ImpactSimulator />
      </div>
    </AppShell>
  );
}
