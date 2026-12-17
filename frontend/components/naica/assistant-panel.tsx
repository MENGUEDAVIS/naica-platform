"use client";

import { useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Bot, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import type { Access } from "@/lib/access";
import { canRunFullAudit } from "@/lib/access";
import { pageContext } from "@/lib/page-context";
import { useSiteFilter } from "./site-context";

const AssistantContent = dynamic(() => import("./assistant").then((m) => m.AssistantContent), {
  ssr: false,
  loading: () => <p className="p-4 text-sm text-muted-foreground">Chargement de l&apos;assistant…</p>,
});

const InvestigationPanel = dynamic(() => import("./investigation-panel").then((m) => m.InvestigationPanel), {
  ssr: false,
  loading: () => <p className="p-4 text-sm text-muted-foreground">Chargement de l&apos;investigation…</p>,
});

function defaultInvestigationTarget(pathname: string, selectedSite: string | null): string {
  const [, section, id] = (pathname || "/").split("/");
  if ((section === "device" || section === "sites") && id) {
    try {
      return decodeURIComponent(id);
    } catch {
      return id;
    }
  }
  return selectedSite ?? "";
}

/** Assistant en panneau latéral, ouvert depuis n'importe quel écran avec le contexte de la page. */
export function AssistantPanel({ access }: { access: Access | null }) {
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<"assistant" | "investigation">("assistant");
  const pathname = usePathname();
  const { selectedSite } = useSiteFilter();
  const context = pageContext(pathname, selectedSite);
  const initialTarget = defaultInvestigationTarget(pathname, selectedSite);
  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button variant="outline" size="sm" className="gap-1.5 text-xs" aria-label="Ouvrir l'assistant">
          <Bot className="size-3.5" aria-hidden="true" /> Assistant
        </Button>
      </SheetTrigger>
      <SheetContent side="right" className="w-full gap-0 p-0 sm:max-w-lg">
        <div className="space-y-2.5 border-b border-border p-4 pr-10">
          <div>
            <SheetTitle className="text-sm">
              {mode === "assistant" ? "Assistant IA" : "Investigation guidée"}
            </SheetTitle>
            <SheetDescription className="text-xs">
              {context ? `Contexte : ${context.label}. ` : ""}Les réponses se limitent aux vues autorisées de votre compte.{" "}
              {mode === "assistant" && (
                <Link href="/assistant" className="underline" onClick={() => setOpen(false)}>Historique complet</Link>
              )}
            </SheetDescription>
          </div>
          <div className="grid grid-cols-2 gap-1 rounded-md bg-muted p-1" role="tablist" aria-label="Mode du panneau">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "assistant"}
              onClick={() => setMode("assistant")}
              className={`flex items-center justify-center gap-1.5 rounded px-2 py-1 text-xs font-medium transition-colors ${
                mode === "assistant"
                  ? "bg-background text-foreground shadow-xs"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              <Bot className="size-3.5" aria-hidden="true" />
              Question rapide
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "investigation"}
              onClick={() => setMode("investigation")}
              className={`flex items-center justify-center gap-1.5 rounded px-2 py-1 text-xs font-medium transition-colors ${
                mode === "investigation"
                  ? "bg-background text-foreground shadow-xs"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              <Search className="size-3.5" aria-hidden="true" />
              Investigation guidée
            </button>
          </div>
        </div>
        <div className="min-h-0 flex-1">
          {mode === "assistant" ? (
            <AssistantContent compact initialInput={context?.prefix ?? ""} allowAudit={canRunFullAudit(access)} />
          ) : (
            <InvestigationPanel compact initialTarget={initialTarget} />
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
