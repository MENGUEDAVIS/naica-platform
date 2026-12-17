import { AppShell } from "@/components/naica/app-shell";
import { VeilleContent } from "@/components/naica/veille";

export default function VeillePage() {
  return (
    <AppShell title="Veille externe" subtitle="Bulletins constructeurs et menaces confrontés au parc : applicabilité, pertinence, santé d'ingestion">
      <VeilleContent />
    </AppShell>
  );
}
