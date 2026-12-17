import { AppShell } from "@/components/naica/app-shell";
import { SettingsContent } from "@/components/naica/settings";
export default function ParametresPage() {
  return (
    <AppShell title="Paramètres" subtitle="Configuration de la plateforme">
      <SettingsContent />
    </AppShell>
  );
}
