"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { X, ChevronLeft, ChevronRight, BookOpen } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Modal } from "./modal";
import { getRole, getUsername } from "@/lib/api";
import { glossaryEntry, glossaryHref } from "@/lib/glossary";
import { onboardingSteps, onboardingStorageKey, shouldShowOnboarding } from "@/lib/onboarding";

export const OPEN_ONBOARDING_EVENT = "naica:open-onboarding";

function readSeen(username: string | null): string | null {
  try {
    return window.localStorage.getItem(onboardingStorageKey(username));
  } catch {
    return null; // stockage indisponible : l'introduction s'affiche une fois par session, sans bloquer
  }
}

function markSeen(username: string | null) {
  try {
    window.localStorage.setItem(onboardingStorageKey(username), "done");
  } catch {
    /* stockage indisponible : sans conséquence */
  }
}

/** Introduction de première connexion : courte, ignorable, rouvrable depuis le guide. */
export function Onboarding() {
  const [open, setOpen] = useState(false);
  const [index, setIndex] = useState(0);
  const [role, setRole] = useState<string | null>(null);

  useEffect(() => {
    const username = getUsername();
    // setState hors du corps synchrone de l'effet (rendu initial identique serveur / client)
    const t = window.setTimeout(() => {
      setRole(getRole());
      if (shouldShowOnboarding(readSeen(username))) setOpen(true);
    }, 0);
    const reopen = () => {
      setRole(getRole());
      setIndex(0);
      setOpen(true);
    };
    window.addEventListener(OPEN_ONBOARDING_EVENT, reopen);
    return () => {
      window.clearTimeout(t);
      window.removeEventListener(OPEN_ONBOARDING_EVENT, reopen);
    };
  }, []);

  if (!open) return null;

  const steps = onboardingSteps(role);
  const step = steps[Math.min(index, steps.length - 1)];
  const last = index >= steps.length - 1;

  function close() {
    markSeen(getUsername());
    setOpen(false);
  }

  return (
    <Modal onClose={close} labelledBy="onboarding-title" variant="center">
      <div className="w-full max-w-lg space-y-4 rounded-xl border border-border bg-card p-5 shadow-xl">
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
              Bienvenue dans NAICA · {index + 1}/{steps.length}
            </p>
            <h2 id="onboarding-title" className="mt-0.5 text-base font-semibold">{step.title}</h2>
          </div>
          <button type="button" onClick={close} aria-label="Fermer l'introduction" className="rounded-md border border-border p-1.5 text-muted-foreground hover:bg-muted">
            <X className="size-4" />
          </button>
        </div>

        <ul className="ml-4 list-disc space-y-1.5 text-sm leading-relaxed text-muted-foreground">
          {step.points.map((p, k) => <li key={k}>{p}</li>)}
        </ul>

        {step.glossary && (
          <p className="text-xs text-muted-foreground">
            Dans le glossaire :{" "}
            {step.glossary.map((id, i) => {
              const g = glossaryEntry(id);
              return g ? (
                <span key={id}>
                  {i > 0 && ", "}
                  <Link href={glossaryHref(id)} onClick={close} className="text-primary hover:underline">{g.term}</Link>
                </span>
              ) : null;
            })}
          </p>
        )}

        <div className="flex items-center justify-between gap-2 pt-1">
          <Button size="sm" variant="ghost" onClick={close}>Passer</Button>
          <div className="flex items-center gap-2">
            {index > 0 && (
              <Button size="sm" variant="outline" onClick={() => setIndex(index - 1)}>
                <ChevronLeft className="size-4" /> Précédent
              </Button>
            )}
            {last ? (
              <Link href="/documentation" onClick={close}>
                <Button size="sm"><BookOpen className="size-4" /> Ouvrir le guide</Button>
              </Link>
            ) : (
              <Button size="sm" onClick={() => setIndex(index + 1)}>
                Suivant <ChevronRight className="size-4" />
              </Button>
            )}
          </div>
        </div>
      </div>
    </Modal>
  );
}
