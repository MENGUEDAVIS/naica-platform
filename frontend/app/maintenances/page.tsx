"use client";

import { AppShell } from "@/components/naica/app-shell";
import { MaintenancesContent } from "@/components/naica/maintenances";

export default function MaintenancesPage() {
  return (
    <AppShell title="Maintenances opérateurs" subtitle="Maintenances annoncées, saisies à la main">
      <MaintenancesContent />
    </AppShell>
  );
}
