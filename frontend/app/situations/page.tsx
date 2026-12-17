"use client";

import { AppShell } from "@/components/naica/app-shell";
import { SituationsContent } from "@/components/naica/situations";

export default function SituationsPage() {
  return (
    <AppShell title="Situations" subtitle="Observations, contexte, évaluation et action proposée par site">
      <SituationsContent />
    </AppShell>
  );
}
