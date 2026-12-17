"use client";

import Link from "next/link";
import { Button } from "@/components/ui/button";

export default function DeviceError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-4 p-6 text-center">
      <h1 className="text-lg font-semibold">Erreur page equipement</h1>
      <p className="max-w-md text-sm text-muted-foreground">
        {error.message || "Le rendu de la fiche equipement a echoue."}
      </p>
      <div className="flex gap-2">
        <Button variant="outline" onClick={() => reset()}>
          Reessayer
        </Button>
        <Button asChild>
          <Link href="/parc">Retour au parc</Link>
        </Button>
      </div>
    </div>
  );
}