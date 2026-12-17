import { AppShell } from "@/components/naica/app-shell";
import { SitesContent } from "@/components/naica/sites";

export default function SitesPage() {
  return (
    <AppShell title="Cartographie" subtitle="État des sites du réseau CFAO Mobility">
      <SitesContent />
    </AppShell>
  );
}
