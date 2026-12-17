import { AppShell } from "@/components/naica/app-shell";
import { ReportsContent } from "@/components/naica/reports";

export default function ReportsPage() {
  return (
    <AppShell title="Rapports" subtitle="Synthèses, analyses IA et météo des liens WAN">
      <ReportsContent />
    </AppShell>
  );
}
