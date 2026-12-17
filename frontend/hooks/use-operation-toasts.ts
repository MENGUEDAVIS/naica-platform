"use client";

import { useEffect, useRef } from "react";
import { apiGet, getAccess } from "@/lib/api";
import { canSee } from "@/lib/access";
import { toast } from "@/lib/toast";

/** Notifie a l'ecran quand une collecte background se termine. */
export function useCollectionToasts() {
  const wasRunning = useRef(false);

  useEffect(() => {
    if (!canSee(getAccess(), "/collections")) return;
    const id = window.setInterval(async () => {
      try {
        const r = await apiGet<{ running: boolean; log: string[] }>("/api/v1/collections/log", {
          fresh: true,
        });
        if (wasRunning.current && !r.running) {
          const last = (r.log ?? []).filter((l) => l.includes("Terminé") || l.includes("ERREUR")).pop();
          if (last?.includes("ERREUR")) {
            toast.error("Collecte terminee avec erreur", last);
          } else {
            toast.success("Collecte terminee", last ?? "Analyse et index RAG mis a jour.");
          }
        }
        wasRunning.current = r.running;
      } catch {
        /* ignore */
      }
    }, 2000);
    return () => window.clearInterval(id);
  }, []);
}