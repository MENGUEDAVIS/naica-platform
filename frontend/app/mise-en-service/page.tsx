"use client";

import { AppShell } from "@/components/naica/app-shell";
import { CommissioningContent } from "@/components/naica/commissioning";

export default function CommissioningPage() {
  return (
    <AppShell title="Mise en service" subtitle="Sites, opérateurs, identifiants, première collecte et lacunes">
      <CommissioningContent />
    </AppShell>
  );
}
