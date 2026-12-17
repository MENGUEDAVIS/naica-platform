import { AppShell } from "@/components/naica/app-shell";
import { VulnerabilitesContent } from "@/components/naica/vulnerabilites";

export default function VulnerabilitesPage() {
  return (
    <AppShell title="Vulnérabilités" subtitle="CVE croisées avec la base Cisco PSIRT">
      <VulnerabilitesContent />
    </AppShell>
  );
}
