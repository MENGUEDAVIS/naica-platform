import { AppShell } from "@/components/naica/app-shell";
import { WanContent } from "@/components/naica/wan";

export default function WanPage() {
  return (
    <AppShell title="Météo WAN" subtitle="Supervision active des liens inter-sites (latence, gigue, perte)">
      <WanContent />
    </AppShell>
  );
}
