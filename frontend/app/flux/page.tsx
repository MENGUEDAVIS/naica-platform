import { AppShell } from "@/components/naica/app-shell";
import { FluxContent } from "@/components/naica/flux";

export default function FluxPage() {
  return (
    <AppShell title="Flux / Bande passante" subtitle="Analyse NetFlow : qui consomme, quel service, quel site — croisé avec l'IPAM">
      <FluxContent />
    </AppShell>
  );
}
