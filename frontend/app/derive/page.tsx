import { AppShell } from "@/components/naica/app-shell";
import { DeriveContent } from "@/components/naica/derive";

export default function DerivePage() {
  return (
    <AppShell title="Dérive d'inventaire" subtitle="Écarts entre l'inventaire et ce que le réseau montre — les propositions sont appliquées par un humain">
      <DeriveContent />
    </AppShell>
  );
}
