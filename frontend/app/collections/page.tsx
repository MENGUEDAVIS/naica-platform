import { AppShell } from "@/components/naica/app-shell";
import { CollectionsContent } from "@/components/naica/collections";
export default function CollectionsPage() {
  return (
    <AppShell title="Collectes" subtitle="Déclenchement et journal en direct">
      <CollectionsContent />
    </AppShell>
  );
}
