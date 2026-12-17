import { AppShell } from "@/components/naica/app-shell";
import { ExecutiveContent } from "@/components/naica/executive";

export default function DirectionPage() {
  return (
    <AppShell title="Pilotage DSI" subtitle="Décisions, risques et trajectoires de l'infrastructure">
      <ExecutiveContent />
    </AppShell>
  );
}
