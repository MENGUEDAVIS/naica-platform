import { AppShell } from "@/components/naica/app-shell";
import { FortigateContent } from "@/components/naica/fortigate";
export default function FortigatePage() {
  return (
    <AppShell title="FortiGate" subtitle="Analyse des politiques de pare-feu">
      <FortigateContent />
    </AppShell>
  );
}
