import { AppShell } from "@/components/naica/app-shell";
import { IncidentDetail } from "@/components/naica/incident-detail";

export default async function IncidentDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <AppShell title="Incident" subtitle={decodeURIComponent(id)}>
      <IncidentDetail id={decodeURIComponent(id)} />
    </AppShell>
  );
}
