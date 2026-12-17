import { AppShell } from "@/components/naica/app-shell";
import { AlertsContent } from "@/components/naica/alerts";
export default function AlertesPage() {
  return (
    <AppShell title="Alertes" subtitle="Événements critiques et acquittement">
      <AlertsContent />
    </AppShell>
  );
}
