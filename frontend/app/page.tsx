import { AppShell } from "@/components/naica/app-shell";
import { WorkQueueContent } from "@/components/naica/work-queue";
import { PersonaRedirect } from "@/components/naica/executive";

export default function OverviewPage() {
  return (
    <AppShell title="À traiter" subtitle="Ce qui demande une action maintenant">
      <PersonaRedirect />
      <div className="h-full overflow-y-auto">
        <div className="mx-auto max-w-7xl space-y-6 p-4">
          <WorkQueueContent />
        </div>
      </div>
    </AppShell>
  );
}
