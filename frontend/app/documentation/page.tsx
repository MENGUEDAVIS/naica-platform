import { AppShell } from "@/components/naica/app-shell";
import { DocumentationContent } from "@/components/naica/documentation";

export default function DocumentationPage() {
  return (
    <AppShell title="Guide d'utilisation" subtitle="Documentation de bout en bout de chaque fonctionnalité de NAICA">
      <DocumentationContent />
    </AppShell>
  );
}
