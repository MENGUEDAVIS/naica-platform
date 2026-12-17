import { AppShell } from "@/components/naica/app-shell";
import { AssistantContent } from "@/components/naica/assistant";

export default function AssistantPage() {
  return (
    <AppShell title="Assistant IA" subtitle="Réponses ancrées sur la base NAICA">
      <AssistantContent />
    </AppShell>
  );
}
