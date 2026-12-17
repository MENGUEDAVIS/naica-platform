"use client";

import { AppShell } from "@/components/naica/app-shell";
import { NetopsVault } from "@/components/naica/netops-vault";

export default function ArchivesConfigPage() {
  return (
    <AppShell
      title="Archive des configurations"
      subtitle="Historique des versions, comparaison et export de restauration matériel"
    >
      <div className="h-full w-full overflow-y-auto p-4">
        <NetopsVault defaultTab="vault" hideTabs />
      </div>
    </AppShell>
  );
}
