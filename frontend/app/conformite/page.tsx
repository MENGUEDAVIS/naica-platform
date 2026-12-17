import { AppShell } from "@/components/naica/app-shell";
import { ConformiteContent } from "@/components/naica/conformite";

export default function ConformitePage() {
  return (
    <AppShell title="Conformité" subtitle="Familles de contrôles, politiques NAICA, preuves et traitements">
      <ConformiteContent />
    </AppShell>
  );
}
