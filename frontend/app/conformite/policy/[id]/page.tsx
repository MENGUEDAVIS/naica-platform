"use client";

import { useParams } from "next/navigation";
import { AppShell } from "@/components/naica/app-shell";
import { PolicyDetailContent } from "@/components/naica/compliance/policy-detail";

export default function PolicyPage() {
  const params = useParams();
  const id = decodeURIComponent(String(params.id ?? ""));
  return (
    <AppShell title={id || "Politique"} subtitle="Politique de conformité NAICA : objectif, preuves, mappings, traitements">
      <PolicyDetailContent id={id} />
    </AppShell>
  );
}
