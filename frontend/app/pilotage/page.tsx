"use client";

import { AppShell } from "@/components/naica/app-shell";
import { PilotageItContent } from "@/components/naica/pilotage-it";

export default function PilotagePage() {
  return (
    <AppShell title="Pilotage Responsable IT" subtitle="Que traiter en priorité ? Chaque indicateur descend jusqu'aux équipements concernés">
      <div className="h-full overflow-y-auto p-4">
        <div className="mx-auto max-w-7xl">
          <PilotageItContent />
        </div>
      </div>
    </AppShell>
  );
}
