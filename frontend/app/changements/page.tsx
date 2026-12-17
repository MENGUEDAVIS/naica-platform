"use client";

import { AppShell } from "@/components/naica/app-shell";
import { NetopsVault } from "@/components/naica/netops-vault";

export default function ChangementsPage() {
  return (
    <AppShell
      title="Demandes de changement"
      subtitle="Simulation avant exécution, double validation et plan de retour arrière"
    >
      <div className="h-full w-full overflow-y-auto p-4">
        <NetopsVault defaultTab="cab" hideTabs />
      </div>
    </AppShell>
  );
}
