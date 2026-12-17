"use client";

import { useEffect, useRef } from "react";
import { apiGet, getAccess } from "@/lib/api";
import { canSee } from "@/lib/access";
import { toast } from "@/lib/toast";

const IDLE_INTERVAL_MS = 10_000;
const ACTIVE_INTERVAL_MS = 2_500;

/** Notifie à l'écran quand une collecte background se termine (pause onglet caché, sans chevauchement). */
export function useCollectionToasts() {
  const wasRunning = useRef(false);

  useEffect(() => {
    if (!canSee(getAccess(), "/collections")) return;
    let alive = true;
    let inFlight = false;
    let timer: number | null = null;

    const schedule = (delayMs: number) => {
      if (!alive) return;
      timer = window.setTimeout(tick, delayMs);
    };

    const tick = async () => {
      if (!alive) return;
      if (document.visibilityState === "hidden" || inFlight) {
        schedule(IDLE_INTERVAL_MS);
        return;
      }
      inFlight = true;
      let nextDelay = IDLE_INTERVAL_MS;
      try {
        const r = await apiGet<{ running: boolean; log: string[] }>("/api/v1/collections/log", {
          fresh: true,
        });
        if (!alive) return;
        if (wasRunning.current && !r.running) {
          const last = (r.log ?? []).filter((l) => l.includes("Terminé") || l.includes("ERREUR")).pop();
          if (last?.includes("ERREUR")) {
            toast.error("Collecte terminée avec erreur", last);
          } else {
            toast.success("Collecte terminée", last ?? "Analyse et index RAG mis à jour.");
          }
        }
        wasRunning.current = Boolean(r.running);
        nextDelay = r.running ? ACTIVE_INTERVAL_MS : IDLE_INTERVAL_MS;
      } catch {
        /* ignore */
      } finally {
        inFlight = false;
        schedule(nextDelay);
      }
    };

    schedule(IDLE_INTERVAL_MS);
    return () => {
      alive = false;
      if (timer !== null) window.clearTimeout(timer);
    };
  }, []);
}
