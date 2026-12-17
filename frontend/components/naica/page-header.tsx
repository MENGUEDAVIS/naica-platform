"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { ArrowLeft, ChevronRight, LogOut, Search } from "lucide-react";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { ThemeToggle } from "@/components/theme-toggle";
import { Separator } from "@/components/ui/separator";
import { Button } from "@/components/ui/button";
import { getUsername, getRole, getAccess, logout } from "@/lib/api";
import { canSee } from "@/lib/access";
import { AssistantPanel } from "./assistant-panel";
import { breadcrumbsFor, parentHref, shouldUseHistoryBack } from "@/lib/navigation";
import { GlobalSiteSelector } from "./site-context";

interface PageHeaderProps {
  title: string;
  subtitle?: string;
}

export function PageHeader({ title, subtitle }: PageHeaderProps) {
  const [user, setUser] = useState<string | null>(null);
  const [role, setRole] = useState<string | null>(null);
  const [access, setAccess] = useState<ReturnType<typeof getAccess>>(null);
  const pathname = usePathname();
  const router = useRouter();
  const crumbs = breadcrumbsFor(pathname);
  const isDetail = crumbs.length >= 3;

  useEffect(() => {
    setUser(getUsername());
    setRole(getRole());
    setAccess(getAccess());
  }, []);

  function goBack() {
    if (shouldUseHistoryBack(document.referrer, window.location.origin, window.history.length)) router.back();
    else router.push(parentHref(pathname));
  }

  return (
    <header className="flex min-h-12 w-full shrink-0 flex-wrap items-center gap-x-2.5 gap-y-1 border-b border-border bg-background px-4 py-1.5">
      <SidebarTrigger className="-ml-1 size-7 text-muted-foreground hover:text-foreground" aria-label="Afficher ou masquer le menu" />
      <Separator orientation="vertical" className="h-4 bg-border/80" />
      {isDetail && (
        <Button
          variant="ghost"
          size="sm"
          onClick={goBack}
          className="-ml-1 h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
          aria-label="Retour à la page précédente"
        >
          <ArrowLeft className="size-3.5" aria-hidden="true" /> Retour
        </Button>
      )}
      <div className="min-w-0 flex-1 leading-tight">
        {crumbs.length > 0 && (
          <nav aria-label="Fil d'Ariane" className="mb-0.5">
            <ol className="flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
              {crumbs.map((c, i) => (
                <li key={`${c.label}-${i}`} className="flex items-center gap-1">
                  {i > 0 && <ChevronRight className="size-3 text-muted-foreground/60" aria-hidden="true" />}
                  {c.href && canSee(access, c.href) ? (
                    <Link href={c.href} className="transition-colors hover:text-foreground">{c.label}</Link>
                  ) : (
                    <span aria-current="page" className="max-w-[40ch] truncate text-foreground">{c.label}</span>
                  )}
                </li>
              ))}
            </ol>
          </nav>
        )}
        <div className="flex min-w-0 items-baseline gap-2">
          <h1 className="truncate text-[14px] font-semibold tracking-[-0.01em] text-foreground">{title}</h1>
          {subtitle && (
            <>
              <span aria-hidden="true" className="hidden text-xs text-muted-foreground/40 md:inline">/</span>
              <p className="hidden truncate text-xs text-muted-foreground md:inline">{subtitle}</p>
            </>
          )}
        </div>
      </div>
      <div className="ml-auto flex shrink-0 items-center gap-1.5">
        <GlobalSiteSelector />
        {canSee(access, "/assistant") && pathname !== "/assistant" && <AssistantPanel access={access} />}
        <button
          onClick={() => window.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true }))}
          className="hidden h-7 items-center gap-2 rounded-md border border-border/80 bg-muted/40 px-2 text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground md:inline-flex"
          title="Recherche rapide"
          aria-label="Ouvrir la recherche rapide (Ctrl+K)"
        >
          <Search className="size-3.5" aria-hidden="true" />
          <span>Rechercher</span>
          <kbd className="rounded border border-border/80 bg-background px-1 font-mono text-[10px] text-muted-foreground">⌘K</kbd>
        </button>
        {user && (
          <span className="hidden px-1 text-xs text-muted-foreground sm:inline">
            {user} · <span className="capitalize">{role}</span>
          </span>
        )}
        <ThemeToggle />
        <Button
          variant="ghost"
          size="icon-sm"
          className="size-7 text-muted-foreground hover:text-foreground"
          title="Se déconnecter"
          aria-label="Se déconnecter"
          onClick={async () => {
            await logout();
            window.location.href = "/login";
          }}
        >
          <LogOut className="size-3.5" aria-hidden="true" />
        </Button>
      </div>
    </header>
  );
}
