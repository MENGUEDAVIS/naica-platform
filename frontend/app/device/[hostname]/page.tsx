"use client";

import dynamic from "next/dynamic";
import { useParams } from "next/navigation";
import { AppShell } from "@/components/naica/app-shell";

const DeviceDetailContent = dynamic(
  () =>
    import("@/components/naica/device-detail").then((m) => m.DeviceDetailContent),
  {
    ssr: false,
    loading: () => (
      <div className="p-6 text-sm text-muted-foreground">Chargement de la fiche equipement...</div>
    ),
  }
);

export default function DevicePage() {
  const params = useParams();
  const hostname = decodeURIComponent(String(params.hostname ?? ""));

  if (!hostname) {
    return (
      <div className="flex min-h-svh items-center justify-center text-sm text-muted-foreground">
        Equipement non specifie.
      </div>
    );
  }

  return (
    <AppShell title={hostname} subtitle="Detail de l'equipement">
      <DeviceDetailContent hostname={hostname} />
    </AppShell>
  );
}