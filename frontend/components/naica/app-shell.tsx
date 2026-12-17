"use client";

import { useEffect } from "react";
import { prefetchApi, apiGet, getPersona, getAccess } from "@/lib/api";
import { canSee } from "@/lib/access";
import { useCollectionToasts } from "@/hooks/use-operation-toasts";
import { AppSidebar } from "./app-sidebar";
import { PageHeader } from "./page-header";
import { SpaceSubnav } from "./space-subnav";
import { AuthGate } from "./auth-gate";
import { CommandPalette } from "./command-palette";
import { Onboarding } from "./onboarding";
import { SidebarProvider } from "@/components/ui/sidebar";
import { documentTitle } from "@/lib/navigation";
import { SiteFilterProvider } from "./site-context";

interface AppShellProps {
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}

export function AppShell({ title, subtitle, children }: AppShellProps) {
  useCollectionToasts();

  // Titre d'onglet par page (lecteurs d'écran, historique, onglets multiples).
  useEffect(() => {
    document.title = documentTitle(title, subtitle);
  }, [title, subtitle]);

  // Préchargement limité aux deux pages d'entrée les plus fréquentes (accueil et alertes). Les listes volumineuses
  // (parc, serveurs, sites) se chargent à l'ouverture de leur page : le cache évite le double appel.
  useEffect(() => {
    const access = getAccess();
    if (getPersona() === "dsi") {
      if (canSee(access, "/direction")) {
        prefetchApi("/api/v1/executive/overview", () => apiGet("/api/v1/executive/overview"));
      }
    } else {
      if (canSee(access, "/")) {
        prefetchApi("/api/v1/overview", () => apiGet("/api/v1/overview"));
      }
      if (canSee(access, "/alertes")) {
        prefetchApi("/api/v1/alerts", () => apiGet("/api/v1/alerts"));
      }
    }
  }, []);

  return (
    <AuthGate>
    <SiteFilterProvider>
    <a
      href="#contenu-principal"
      className="sr-only z-80 rounded-md bg-primary px-3 py-2 text-sm text-primary-foreground focus:not-sr-only focus:fixed focus:left-2 focus:top-2"
    >
      Aller au contenu principal
    </a>
    <CommandPalette />
    <Onboarding />
    <SidebarProvider className="bg-sidebar">
      <AppSidebar />
      <div className="h-svh w-full overflow-hidden lg:p-2">
        <div className="flex h-full w-full flex-col overflow-hidden bg-background lg:rounded-lg lg:border lg:border-border/80">
          <PageHeader title={title} subtitle={subtitle} />
          <SpaceSubnav />
          <main id="contenu-principal" tabIndex={-1} className="min-h-0 flex-1 outline-none">
            {children}
          </main>
        </div>
      </div>
    </SidebarProvider>
    </SiteFilterProvider>
    </AuthGate>
  );
}
