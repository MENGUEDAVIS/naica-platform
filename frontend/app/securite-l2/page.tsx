"use client";

import { AppShell } from "@/components/naica/app-shell";
import { SecurityHygiene } from "@/components/naica/security-hygiene";
import { useSiteFilter } from "@/components/naica/site-context";

function SecuriteL2Body() {
  const { selectedSite } = useSiteFilter();
  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <SecurityHygiene selectedSite={selectedSite} mode="l2" />
    </div>
  );
}

export default function SecuriteL2Page() {
  return (
    <AppShell
      title="Sécurité des ports (L2)"
      subtitle="Port-Security, BPDU Guard, DHCP Snooping, Storm-Control et 802.1X sur les switchs"
    >
      <SecuriteL2Body />
    </AppShell>
  );
}
