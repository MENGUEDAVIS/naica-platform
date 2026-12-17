import { AppShell } from "@/components/naica/app-shell";
import { StandardsContent } from "@/components/naica/standards";

export default function StandardsPage() {
  return (
    <AppShell title="Standards par type" subtitle="Configurations de durcissement par type d'équipement + écart au standard">
      <StandardsContent />
    </AppShell>
  );
}
