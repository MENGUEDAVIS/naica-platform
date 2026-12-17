"use client";

import { useEffect } from "react";
import Link from "next/link";
import { classifyError } from "@/lib/errors";

/** Filet de sécurité : une erreur d'affichage (donnée partielle ou inattendue) ne doit jamais produire un écran générique muet. */
export default function GlobalError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  useEffect(() => {
    console.error("[NAICA] erreur d'affichage", error);
  }, [error]);
  const v = classifyError(error);
  const rendering = v.kind === "unknown";
  return (
    <div className="flex min-h-svh items-center justify-center p-6">
      <div role="alert" className="w-full max-w-md space-y-3 rounded-xl border border-red-500/30 bg-red-500/10 p-6 text-sm">
        <h1 className="text-base font-semibold">{rendering ? "Cette page n'a pas pu s'afficher" : v.title}</h1>
        <p className="text-xs text-muted-foreground">
          {rendering
            ? "Une donnée inattendue ou incomplète a empêché l'affichage. Rien n'a été modifié. Réessayez ; si le problème persiste, signalez la page et l'heure à un administrateur."
            : v.message}
        </p>
        {error.digest && <p className="font-mono text-[11px] text-muted-foreground">Référence : {error.digest}</p>}
        <div className="flex gap-2">
          <button type="button" onClick={reset} className="rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted">
            Réessayer
          </button>
          <Link href="/" className="rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted">
            Retour à l&apos;accueil
          </Link>
        </div>
      </div>
    </div>
  );
}
