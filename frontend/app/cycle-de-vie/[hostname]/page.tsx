import { AppShell } from "@/components/naica/app-shell";
import { EquipmentLifecycleDetailContent } from "@/components/naica/cycle-de-vie";

export default async function CycleDeVieDevicePage({
  params,
}: {
  params: Promise<{ hostname: string }>;
}) {
  const { hostname } = await params;
  const decoded = decodeURIComponent(hostname);
  return (
    <AppShell title={decoded} subtitle="Fiche complète de cycle de vie et état en direct">
      <EquipmentLifecycleDetailContent hostname={decoded} />
    </AppShell>
  );
}
