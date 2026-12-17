"use client";

import { useParams } from "next/navigation";
import { AppShell } from "@/components/naica/app-shell";
import { SiteDetailContent } from "@/components/naica/site-detail";

export default function SiteDetailPage() {
  const params = useParams();
  const site = decodeURIComponent(String(params.site ?? ""));
  return (
    <AppShell title={site || "Site"} subtitle="Topologie observée, VLAN et sous-réseaux">
      <SiteDetailContent site={site} />
    </AppShell>
  );
}
