import { AppShell } from "@/components/naica/app-shell";
import { ServersContent } from "@/components/naica/servers";
export default function ServeursPage() {
  return (
    <AppShell title="Serveurs" subtitle="Supervision des serveurs (CPU, mémoire, disponibilité)">
      <ServersContent />
    </AppShell>
  );
}
