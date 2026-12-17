import { AppShell } from "@/components/naica/app-shell";
import { CycleDeVieContent } from "@/components/naica/cycle-de-vie";

export default function CycleDeViePage() {
  return (
    <AppShell title="Cycle de vie" subtitle="Plan de renouvellement du parc">
      <CycleDeVieContent />
    </AppShell>
  );
}
