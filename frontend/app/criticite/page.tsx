import { AppShell } from "@/components/naica/app-shell";
import { CriticiteContent } from "@/components/naica/criticite";

export default function CriticitePage() {
  return (
    <AppShell title="Criticité métier" subtitle="Importance métier déclarée des sites et des équipements — jamais déduite du rôle technique">
      <CriticiteContent />
    </AppShell>
  );
}
