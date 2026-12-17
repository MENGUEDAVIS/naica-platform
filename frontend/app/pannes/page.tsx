import { AppShell } from "@/components/naica/app-shell";
import { PannesContent } from "@/components/naica/pannes";

export default function PannesPage() {
  return (
    <AppShell title="Pannes & isolement" subtitle="Localisation de la cause, points uniques de défaillance et historique d'état par site">
      <PannesContent />
    </AppShell>
  );
}
