import { AppShell } from "@/components/naica/app-shell";
import { CouvertureContent } from "@/components/naica/couverture";

export default function CouverturePage() {
  return (
    <AppShell title="Couverture & validation" subtitle="Ce que NAICA sait du réseau, ce qu'il ignore, et le diagnostic des sessions de découverte lecture seule">
      <CouvertureContent />
    </AppShell>
  );
}
