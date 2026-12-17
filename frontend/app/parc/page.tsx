import { AppShell } from "@/components/naica/app-shell";
import { ParcContent } from "@/components/naica/parc";

export default function ParcPage() {
  return (
    <AppShell title="Parc / Inventaire" subtitle="Équipements réseau supervisés">
      <ParcContent />
    </AppShell>
  );
}
