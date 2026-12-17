"use client";

import { useEffect, useId, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  Bell,
  BookOpen,
  FileText,
  Gauge,
  Home,
  LayoutDashboard,
  LayoutGrid,
  ListChecks,
  Map,
  RefreshCw,
  Search,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import {
  Sidebar,
  SidebarContent,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { getAccess, getPersona, getRole } from "@/lib/api";
import { canSee, type Access } from "@/lib/access";
import { navFor, personaHome } from "@/lib/executive";
import {
  HELP_CATALOGUE_ITEMS,
  SPACES,
  matchesSpaceItem,
  normalizePath,
  spaceForPath,
  spaceLandingHref,
  type SpaceDef,
  type SpaceId,
} from "@/lib/navigation";
import { cn } from "@/lib/utils";
import { Modal } from "./modal";

const SPACE_ICON: Record<SpaceId, typeof LayoutDashboard> = {
  exploitation: Activity,
  infrastructure: Server,
  securite: ShieldCheck,
  pilotage: Gauge,
  administration: Settings,
};

function stripAccents(value: string): string {
  return value.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const pathname = usePathname();
  const [persona, setPersona] = useState<string | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [access, setAccess] = useState<Access | null>(null);
  const [activeHash, setActiveHash] = useState("");
  const [catalogueOpen, setCatalogueOpen] = useState(false);

  useEffect(() => {
    setPersona(getPersona());
    setIsAdmin(getRole() === "admin");
    setAccess(getAccess());
    const syncHash = () => setActiveHash(window.location.hash || "");
    const onDsiHash = (e: Event) => {
      const detail = (e as CustomEvent<string>).detail;
      setActiveHash(typeof detail === "string" ? detail : window.location.hash || "");
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);
    window.addEventListener("naica:dsi-hash", onDsiHash);
    return () => {
      window.removeEventListener("hashchange", syncHash);
      window.removeEventListener("naica:dsi-hash", onDsiHash);
    };
  }, []);

  const dsiNav = navFor(persona);
  const homeHref = personaHome(persona);
  const redirectsFromRoot = homeHref !== "/";
  const currentPath = normalizePath(pathname);
  const activeSpace = spaceForPath(currentPath);

  const dsiIconFor = (href: string) => {
    if (href === "/direction") return Gauge;
    if (href.includes("#decisions")) return ListChecks;
    if (href.includes("#risks")) return ShieldAlert;
    if (href.includes("#renewal")) return RefreshCw;
    if (href.includes("#sites")) return Map;
    if (href === "/criticite") return ShieldCheck;
    if (href === "/veille") return Bell;
    if (href === "/rapports") return FileText;
    return LayoutDashboard;
  };

  const isDsiActive = (href: string) => {
    const [base, hash] = href.split("#");
    if (hash) return currentPath === base && activeHash === `#${hash}`;
    if (base === "/direction") return currentPath === "/direction" && !activeHash;
    return currentPath === base || currentPath.startsWith(base + "/");
  };

  const handleDsiClick = (href: string, e?: React.MouseEvent) => {
    const [base, hash] = href.split("#");
    const nextHash = hash ? `#${hash}` : "";
    setActiveHash(nextHash);
    if (base === "/direction" && currentPath === "/direction") {
      e?.preventDefault();
      window.history.replaceState(null, "", href);
      window.dispatchEvent(new CustomEvent("naica:dsi-hash", { detail: nextHash }));
    }
  };

  const primarySpaces = useMemo(
    () =>
      SPACES.filter((s) => !s.adminGroup)
        .map((space) => {
          const landing = spaceLandingHref(space, (href) => canSee(access, href));
          return landing ? { space, landing } : null;
        })
        .filter((entry): entry is { space: SpaceDef; landing: string } => entry !== null),
    [access]
  );

  const adminSpace = useMemo(() => {
    const space = SPACES.find((s) => s.adminGroup);
    if (!space) return null;
    const adminOnly = new Set(["/parametres", "/utilisateurs"]);
    const landing = spaceLandingHref(
      space,
      (href) => canSee(access, href) && (isAdmin || !adminOnly.has(href))
    );
    return landing ? { space, landing } : null;
  }, [access, isAdmin]);

  const hasDsiTechnicalAccess = useMemo(() => {
    if (!dsiNav) return false;
    const dsiBases = new Set(dsiNav.main.map((m) => m.href.split("#")[0]));
    return SPACES.some((space) =>
      space.items.some((item) => !dsiBases.has(item.href) && canSee(access, item.href))
    );
  }, [access, dsiNav]);

  const isDocActive = currentPath === "/documentation" || currentPath.startsWith("/documentation/");
  const isHomeActive = currentPath === homeHref;

  const groupLabelClass =
    "h-7 px-2 text-[11px] font-medium uppercase tracking-wider text-muted-foreground/75";
  const navItemClass =
    "relative h-8 gap-2.5 rounded-md px-2.5 text-[13px] text-sidebar-foreground/80 transition-colors hover:bg-muted/60 hover:text-foreground data-[active=true]:bg-muted/80 data-[active=true]:font-medium data-[active=true]:text-foreground data-[active=true]:before:absolute data-[active=true]:before:left-0 data-[active=true]:before:top-1.5 data-[active=true]:before:bottom-1.5 data-[active=true]:before:w-[2px] data-[active=true]:before:rounded-full data-[active=true]:before:bg-primary [&>svg]:size-3.5 [&>svg]:opacity-75 data-[active=true]:[&>svg]:opacity-100";

  return (
    <>
      <Sidebar className="lg:border-r-0!" collapsible="offcanvas" role="navigation" aria-label="Navigation principale" {...props}>
        <SidebarHeader className="px-3 py-2.5">
          <div className="flex items-center gap-2.5 px-1">
            <div className="flex size-6 items-center justify-center rounded-md bg-primary text-[11px] font-semibold text-primary-foreground shadow-xs">
              N
            </div>
            <div className="leading-tight">
              <p className="text-[13px] font-semibold tracking-[-0.01em] text-foreground">NAICA</p>
              <p className="text-[11px] text-muted-foreground">Network Assurance</p>
            </div>
          </div>
        </SidebarHeader>

        <SidebarContent className="px-1.5">
          {dsiNav ? (
            <>
              <SidebarGroup className="py-1.5">
                <SidebarGroupLabel className={groupLabelClass}>Direction</SidebarGroupLabel>
                <SidebarGroupContent>
                  <SidebarMenu className="gap-0.5">
                    {dsiNav.main
                      .filter((item) => canSee(access, item.href))
                      .map((item) => {
                        const Icon = dsiIconFor(item.href);
                        return (
                          <SidebarMenuItem key={item.title}>
                            <SidebarMenuButton asChild isActive={isDsiActive(item.href)} className={navItemClass}>
                              <Link href={item.href} onClick={(e) => handleDsiClick(item.href, e)}>
                                <Icon className="size-3.5" aria-hidden="true" />
                                <span>{item.title}</span>
                              </Link>
                            </SidebarMenuButton>
                          </SidebarMenuItem>
                        );
                      })}
                    {dsiNav.technicalEntry && hasDsiTechnicalAccess && (
                      <SidebarMenuItem>
                        <SidebarMenuButton onClick={() => setCatalogueOpen(true)} className={navItemClass}>
                          <LayoutGrid className="size-3.5" aria-hidden="true" />
                          <span>{dsiNav.technicalEntry.title}</span>
                        </SidebarMenuButton>
                      </SidebarMenuItem>
                    )}
                  </SidebarMenu>
                </SidebarGroupContent>
              </SidebarGroup>

              <SidebarGroup className="mt-auto border-t border-sidebar-border/70 py-2">
                <SidebarGroupLabel className={groupLabelClass}>Aide</SidebarGroupLabel>
                <SidebarGroupContent>
                  <SidebarMenu className="gap-0.5">
                    <SidebarMenuItem>
                      <SidebarMenuButton asChild isActive={isDocActive} className={navItemClass}>
                        <Link href="/documentation">
                          <BookOpen className="size-3.5" aria-hidden="true" />
                          <span>Guide d&apos;utilisation</span>
                        </Link>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  </SidebarMenu>
                </SidebarGroupContent>
              </SidebarGroup>
            </>
          ) : (
            <>
              <SidebarGroup className="py-1.5">
                <SidebarGroupLabel className={groupLabelClass}>Espaces</SidebarGroupLabel>
                <SidebarGroupContent>
                  <SidebarMenu className="gap-0.5">
                    {canSee(access, homeHref) && (
                      <SidebarMenuItem>
                        <SidebarMenuButton asChild isActive={isHomeActive} className={navItemClass}>
                          <Link href={homeHref}>
                            <Home className="size-3.5" aria-hidden="true" />
                            <span>Accueil</span>
                          </Link>
                        </SidebarMenuButton>
                      </SidebarMenuItem>
                    )}
                    {primarySpaces.map(({ space, landing }) => {
                      const Icon = SPACE_ICON[space.id];
                      const targetHref = landing === "/" && redirectsFromRoot ? "/?view=tech" : landing;
                      const active = activeSpace?.id === space.id && !isHomeActive;
                      return (
                        <SidebarMenuItem key={space.id}>
                          <SidebarMenuButton asChild isActive={active} className={navItemClass}>
                            <Link href={targetHref}>
                              <Icon className="size-3.5" aria-hidden="true" />
                              <span>{space.label}</span>
                            </Link>
                          </SidebarMenuButton>
                        </SidebarMenuItem>
                      );
                    })}
                  </SidebarMenu>
                </SidebarGroupContent>
              </SidebarGroup>

              {adminSpace && (
                <SidebarGroup className="py-1.5">
                  <SidebarGroupLabel className={groupLabelClass}>Administration</SidebarGroupLabel>
                  <SidebarGroupContent>
                    <SidebarMenu className="gap-0.5">
                      <SidebarMenuItem>
                        <SidebarMenuButton asChild isActive={activeSpace?.id === "administration"} className={navItemClass}>
                          <Link href={adminSpace.landing}>
                            <Settings className="size-3.5" aria-hidden="true" />
                            <span>Administration</span>
                          </Link>
                        </SidebarMenuButton>
                      </SidebarMenuItem>
                    </SidebarMenu>
                  </SidebarGroupContent>
                </SidebarGroup>
              )}

              <SidebarGroup className="mt-auto border-t border-sidebar-border/70 py-2">
                <SidebarGroupLabel className={groupLabelClass}>Aide &amp; catalogue</SidebarGroupLabel>
                <SidebarGroupContent>
                  <SidebarMenu className="gap-0.5">
                    <SidebarMenuItem>
                      <SidebarMenuButton onClick={() => setCatalogueOpen(true)} className={navItemClass}>
                        <LayoutGrid className="size-3.5" aria-hidden="true" />
                        <span>Tous les espaces</span>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                    <SidebarMenuItem>
                      <SidebarMenuButton asChild isActive={isDocActive} className={navItemClass}>
                        <Link href="/documentation">
                          <BookOpen className="size-3.5" aria-hidden="true" />
                          <span>Guide d&apos;utilisation</span>
                        </Link>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  </SidebarMenu>
                </SidebarGroupContent>
              </SidebarGroup>
            </>
          )}
        </SidebarContent>
      </Sidebar>

      {catalogueOpen && (
        <AllSpacesCatalogueModal
          access={access}
          pathname={currentPath}
          redirectsFromRoot={redirectsFromRoot}
          onClose={() => setCatalogueOpen(false)}
        />
      )}
    </>
  );
}

interface AllSpacesCatalogueModalProps {
  access: Access | null;
  pathname: string;
  redirectsFromRoot: boolean;
  onClose: () => void;
}

function AllSpacesCatalogueModal({ access, pathname, redirectsFromRoot, onClose }: AllSpacesCatalogueModalProps) {
  const router = useRouter();
  const titleId = useId();
  const [query, setQuery] = useState("");

  const sections = useMemo(() => {
    const q = stripAccents(query.trim());
    const baseSections: Array<{
      id: string;
      label: string;
      description: string;
      icon: typeof LayoutDashboard;
      items: Array<{ label: string; href: string; active: boolean }>;
    }> = [];

    for (const space of SPACES) {
      const visible = space.items.filter((item) => canSee(access, item.href));
      if (visible.length === 0) continue;
      const spaceMatches = q.length > 0 && (stripAccents(space.label).includes(q) || stripAccents(space.description).includes(q));
      const matched = visible.filter(
        (item) => !q || spaceMatches || stripAccents(item.label).includes(q) || stripAccents(item.href).includes(q)
      );
      if (matched.length === 0) continue;
      baseSections.push({
        id: space.id,
        label: space.label,
        description: space.description,
        icon: SPACE_ICON[space.id],
        items: matched.map((item) => ({
          label: item.label,
          href: item.href === "/" && redirectsFromRoot ? "/?view=tech" : item.href,
          active: matchesSpaceItem(pathname, item),
        })),
      });
    }

    const helpVisible = HELP_CATALOGUE_ITEMS.filter((item) => canSee(access, item.href));
    const helpMatched = helpVisible.filter(
      (item) => !q || stripAccents("Aide & outils").includes(q) || stripAccents(item.label).includes(q) || stripAccents(item.href).includes(q)
    );
    if (helpMatched.length > 0) {
      baseSections.push({
        id: "aide",
        label: "Aide & outils",
        description: "Assistant IA et guide d'utilisation de la plateforme",
        icon: BookOpen,
        items: helpMatched.map((item) => ({
          label: item.label,
          href: item.href,
          active: matchesSpaceItem(pathname, item),
        })),
      });
    }

    return baseSections;
  }, [access, pathname, query, redirectsFromRoot]);

  const totalVisible = sections.reduce((sum, s) => sum + s.items.length, 0);

  function handleSearchKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter" && sections.length > 0 && sections[0].items.length > 0) {
      e.preventDefault();
      router.push(sections[0].items[0].href);
      onClose();
    }
  }

  return (
    <Modal onClose={onClose} labelledBy={titleId} variant="center">
      <div className="flex max-h-[82vh] w-full max-w-3xl flex-col overflow-hidden rounded-lg border border-border bg-background shadow-xl">
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <div className="flex items-center gap-2">
            <LayoutGrid className="size-4 text-primary" aria-hidden="true" />
            <h2 id={titleId} className="text-sm font-semibold">
              Tous les espaces
            </h2>
            <span className="rounded-full bg-muted px-2 py-0.5 text-[11px] text-muted-foreground">
              {totalVisible} vue{totalVisible > 1 ? "s" : ""}
            </span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer le catalogue des espaces"
            className="rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <X className="size-4" />
          </button>
        </div>

        <div className="border-b border-border px-4 py-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={handleSearchKeyDown}
              data-autofocus
              placeholder="Filtrer un espace ou un écran (ex. IPAM, pare-feu, WAN, rapports)..."
              aria-label="Filtrer les espaces et écrans"
              className="w-full rounded-md border border-border bg-muted/30 py-1.5 pl-8 pr-3 text-xs outline-none focus:border-primary focus:bg-background"
            />
          </div>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto p-4">
          {sections.length === 0 ? (
            <p className="py-8 text-center text-xs text-muted-foreground">
              Aucun espace ou écran ne correspond à « {query.trim()} ».
            </p>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {sections.map((section) => {
                const Icon = section.icon;
                return (
                  <section
                    key={section.id}
                    aria-label={section.label}
                    className="rounded-md border border-border bg-muted/15 p-3"
                  >
                    <div className="mb-2 flex items-center gap-1.5">
                      <Icon className="size-3.5 text-primary" aria-hidden="true" />
                      <h3 className="text-xs font-semibold">{section.label}</h3>
                    </div>
                    <ul className="space-y-0.5">
                      {section.items.map((item) => (
                        <li key={item.href}>
                          <Link
                            href={item.href}
                            onClick={onClose}
                            aria-current={item.active ? "page" : undefined}
                            className={cn(
                              "flex items-center justify-between rounded px-2 py-1 text-xs transition-colors",
                              item.active
                                ? "bg-primary/10 font-medium text-primary"
                                : "text-foreground/85 hover:bg-muted hover:text-foreground"
                            )}
                          >
                            <span>{item.label}</span>
                            {item.active && (
                              <span className="text-[10px] font-normal text-primary/80">Actif</span>
                            )}
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </section>
                );
              })}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-border bg-muted/20 px-4 py-2 text-[11px] text-muted-foreground">
          <span>Accès filtré selon votre profil et vos droits.</span>
          <span>Échap pour fermer</span>
        </div>
      </div>
    </Modal>
  );
}
