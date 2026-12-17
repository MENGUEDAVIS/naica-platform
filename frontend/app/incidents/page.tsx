import { AppShell } from "@/components/naica/app-shell";
import { IncidentsContent } from "@/components/naica/incidents";

export default function IncidentsPage() {
  return (
    <AppShell title="Incidents" subtitle="Corrélation par site (isolé / cœur / accès)">
      <IncidentsContent />
    </AppShell>
  );
}
