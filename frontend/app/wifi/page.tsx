import { AppShell } from "@/components/naica/app-shell";
import { WifiContent } from "@/components/naica/wifi";

export const metadata = {
  title: "Wi-Fi & Bornes d'Accès",
};

export default function WifiPage() {
  return (
    <AppShell title="Infrastructure Wi-Fi & PoE">
      <WifiContent />
    </AppShell>
  );
}
