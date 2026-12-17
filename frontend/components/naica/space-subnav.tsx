"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { getAccess, getPersona, getRole } from "@/lib/api";
import { canSee } from "@/lib/access";
import { personaHome } from "@/lib/executive";
import { matchesSpaceItem, spaceForPath } from "@/lib/navigation";
import { cn } from "@/lib/utils";

const ADMIN_ONLY_HREFS = new Set(["/parametres", "/utilisateurs"]);

/**
 * Barre de sous-navigation contextuelle d'un espace métier.
 * Rendue sous PageHeader pour tous les profils sauf DSI (qui dispose de ses propres onglets dans /direction).
 */
export function SpaceSubnav() {
  const pathname = usePathname();
  const [ready, setReady] = useState(false);
  const [persona, setPersona] = useState<string | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [access, setAccess] = useState<ReturnType<typeof getAccess>>(null);

  useEffect(() => {
    setPersona(getPersona());
    setIsAdmin(getRole() === "admin");
    setAccess(getAccess());
    setReady(true);
  }, []);

  if (!ready || persona === "dsi") return null;

  const space = spaceForPath(pathname);
  if (!space) return null;

  const visibleItems = space.items.filter(
    (item) => canSee(access, item.href) && (isAdmin || !ADMIN_ONLY_HREFS.has(item.href))
  );
  if (visibleItems.length === 0) return null;

  const redirectsFromRoot = personaHome(persona) !== "/";

  return (
    <nav
      aria-label={`Sous-navigation ${space.label}`}
      className="shrink-0 border-b border-border bg-background px-4"
    >
      <div className="flex h-10 items-stretch gap-5 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
        <span className="mr-1 hidden shrink-0 items-center text-[11px] font-medium uppercase tracking-wider text-muted-foreground/70 sm:inline-flex">
          {space.label}
        </span>
        {visibleItems.map((item) => {
          const active = matchesSpaceItem(pathname, item);
          const href = item.href === "/" && redirectsFromRoot ? "/?view=tech" : item.href;
          return (
            <Link
              key={item.href}
              href={href}
              aria-current={active ? "page" : undefined}
              className={cn(
                "relative inline-flex shrink-0 items-center whitespace-nowrap text-xs font-medium transition-colors",
                active
                  ? "text-foreground"
                  : "text-muted-foreground hover:text-foreground"
              )}
            >
              {item.label}
              {active && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-0 bottom-0 h-[2px] bg-primary"
                />
              )}
            </Link>
          );
        })}
      </div>
    </nav>
  );
}
