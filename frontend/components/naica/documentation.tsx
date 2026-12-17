"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  Info,
  PlayCircle,
  Search,
  Terminal,
  X,
  ZoomIn,
} from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import {
  PART_LABELS,
  SECTIONS,
  sectionText,
  type Block,
  type GuidePart,
  type Section,
} from "@/lib/guide";
import { GLOSSARY, searchGlossary } from "@/lib/glossary";
import { OPEN_ONBOARDING_EVENT } from "./onboarding";

type FilterTab = "all" | GuidePart | "glossary";

interface LightboxImage {
  src: string;
  alt: string;
  caption?: string;
}

const PARTS: GuidePart[] = ["usecases", "usage", "operator", "admin", "reference"];

const TABS: { id: FilterTab; label: string }[] = [
  { id: "all", label: "Tout" },
  { id: "usecases", label: PART_LABELS.usecases },
  { id: "usage", label: PART_LABELS.usage },
  { id: "operator", label: PART_LABELS.operator },
  { id: "admin", label: PART_LABELS.admin },
  { id: "reference", label: PART_LABELS.reference },
  { id: "glossary", label: "Glossaire" },
];

const ROLE_BADGE: Record<string, string> = {
  operator: "Opérateur",
  admin: "Administrateur",
};

function BlockView({
  b,
  onZoom,
}: {
  b: Block;
  onZoom: (img: LightboxImage) => void;
}) {
  switch (b.t) {
    case "p":
      return <p className="text-sm leading-relaxed text-muted-foreground">{b.text}</p>;
    case "list":
      return (
        <ul className="ml-4 list-disc space-y-1.5 text-sm leading-relaxed text-muted-foreground">
          {b.items.map((item, idx) => (
            <li key={idx}>{item}</li>
          ))}
        </ul>
      );
    case "steps":
      return (
        <ol className="ml-4 list-decimal space-y-1.5 text-sm leading-relaxed text-muted-foreground">
          {b.items.map((item, idx) => (
            <li key={idx} className="pl-1">
              {item}
            </li>
          ))}
        </ol>
      );
    case "note":
      return (
        <div className="flex items-start gap-2.5 rounded-lg border border-sky-500/25 bg-sky-500/5 px-3.5 py-2.5 text-sm">
          <Info className="mt-0.5 size-4 shrink-0 text-sky-500" />
          <span className="leading-relaxed text-muted-foreground">{b.text}</span>
        </div>
      );
    case "warn":
      return (
        <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/25 bg-amber-500/5 px-3.5 py-2.5 text-sm">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-500" />
          <span className="leading-relaxed text-muted-foreground">{b.text}</span>
        </div>
      );
    case "code":
      return (
        <pre className="overflow-x-auto rounded-lg border border-border bg-muted/40 px-3.5 py-3 text-xs leading-relaxed">
          <code className="font-mono text-foreground">{b.text}</code>
        </pre>
      );
    case "table":
      return (
        <div className="overflow-x-auto rounded-lg border border-border">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border bg-muted/30 text-left text-xs text-muted-foreground">
                {b.head.map((h, idx) => (
                  <th key={idx} className="px-3 py-2 font-medium">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {b.rows.map((row, rIdx) => (
                <tr key={rIdx} className="transition-colors hover:bg-muted/20">
                  {row.map((cell, cIdx) => (
                    <td
                      key={cIdx}
                      className={cn(
                        "px-3 py-2 align-top",
                        cIdx === 0 ? "font-medium text-foreground" : "text-muted-foreground",
                      )}
                    >
                      {cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case "image":
      return (
        <figure
          role="button"
          tabIndex={0}
          aria-label={`Agrandir la capture : ${b.caption ?? b.alt}`}
          onClick={() => onZoom({ src: b.src, alt: b.alt, caption: b.caption })}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              onZoom({ src: b.src, alt: b.alt, caption: b.caption });
            }
          }}
          className="group cursor-zoom-in overflow-hidden rounded-lg border border-border bg-card transition-colors hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <div className="relative bg-muted/20">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={b.src}
              alt={b.alt}
              loading="lazy"
              className="block h-auto w-full object-cover transition-transform duration-200 group-hover:scale-[1.005]"
            />
            <span
              aria-hidden="true"
              className="pointer-events-none absolute right-2.5 top-2.5 flex items-center gap-1 rounded-md border border-border/80 bg-background/90 px-2 py-1 text-[11px] font-medium text-foreground opacity-0 shadow-xs backdrop-blur-xs transition-opacity group-hover:opacity-100"
            >
              <ZoomIn className="size-3.5" />
              Agrandir
            </span>
          </div>
          {b.caption && (
            <figcaption className="flex items-center justify-between gap-2 border-t border-border/60 bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
              <span>{b.caption}</span>
              <ZoomIn className="size-3.5 shrink-0 text-muted-foreground/60 transition-colors group-hover:text-foreground" />
            </figcaption>
          )}
        </figure>
      );
  }
}

export function DocumentationContent() {
  const [q, setQ] = useState("");
  const [activeTab, setActiveTab] = useState<FilterTab>("all");
  const [activeId, setActiveId] = useState<string>(SECTIONS[0]?.id ?? "");
  const [lightbox, setLightbox] = useState<LightboxImage | null>(null);
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);

  const query = q.trim().toLowerCase();

  const matchedSections = useMemo(
    () => (query ? SECTIONS.filter((s) => sectionText(s).toLowerCase().includes(query)) : SECTIONS),
    [query],
  );

  const matchedGlossary = useMemo(() => searchGlossary(q), [q]);

  const visibleParts = useMemo<GuidePart[]>(() => {
    if (activeTab === "glossary") return [];
    if (activeTab === "all") return PARTS;
    return [activeTab];
  }, [activeTab]);

  const showGlossary =
    (activeTab === "all" || activeTab === "glossary") && matchedGlossary.length > 0;

  const byPart = useCallback(
    (p: GuidePart): Section[] => matchedSections.filter((s) => s.part === p),
    [matchedSections],
  );

  const tabCount = useCallback(
    (tab: FilterTab): number => {
      if (tab === "all") return matchedSections.length + (matchedGlossary.length > 0 ? 1 : 0);
      if (tab === "glossary") return matchedGlossary.length;
      return matchedSections.filter((s) => s.part === tab).length;
    },
    [matchedSections, matchedGlossary],
  );

  const visibleSectionIds = useMemo(() => {
    const ids: string[] = [];
    for (const p of visibleParts) {
      for (const s of byPart(p)) ids.push(s.id);
    }
    if (showGlossary) ids.push("glossaire");
    return ids;
  }, [visibleParts, byPart, showGlossary]);

  // Défilement vers les ancres (#glossaire-<terme> ou #<section-id>) à l'ouverture et au changement de hash.
  useEffect(() => {
    const scrollToHash = () => {
      const hash = window.location.hash.slice(1);
      if (!hash) return;
      if (hash.startsWith("glossaire")) {
        setActiveTab((prev) => (prev === "all" || prev === "glossary" ? prev : "all"));
      } else {
        const target = SECTIONS.find((s) => s.id === hash);
        if (target) {
          setActiveTab((prev) => (prev === "all" || prev === target.part ? prev : "all"));
        }
      }
      requestAnimationFrame(() => {
        const el = document.getElementById(hash);
        if (el) {
          el.scrollIntoView({ block: "start", behavior: "smooth" });
          setActiveId(hash.startsWith("glossaire-") ? "glossaire" : hash);
        }
      });
    };

    scrollToHash();
    window.addEventListener("hashchange", scrollToHash);
    return () => window.removeEventListener("hashchange", scrollToHash);
  }, []);

  // Mise en évidence dynamique de la section active dans le sommaire.
  useEffect(() => {
    const root = scrollContainerRef.current;
    if (!root || visibleSectionIds.length === 0) return;

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible[0]?.target.id) {
          setActiveId(visible[0].target.id);
        }
      },
      {
        root,
        rootMargin: "-10% 0px -75% 0px",
        threshold: 0,
      },
    );

    for (const id of visibleSectionIds) {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    }

    return () => observer.disconnect();
  }, [visibleSectionIds]);

  // Fermeture du Lightbox par la touche Échap.
  useEffect(() => {
    if (!lightbox) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setLightbox(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [lightbox]);

  const hasAnyResult =
    visibleParts.some((p) => byPart(p).length > 0) || showGlossary;

  return (
    <div ref={scrollContainerRef} className="h-full w-full overflow-y-auto">
      {/* En-tête pleine largeur façon Linear / Sentry */}
      <header className="border-b border-border bg-card/60">
        <div className="mx-auto max-w-6xl px-4 pt-5 sm:px-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <BookOpen className="size-4 text-muted-foreground" />
                <h1 className="text-lg font-semibold tracking-tight text-foreground">
                  Guide NAICA
                </h1>
              </div>
              <p className="mt-1 max-w-2xl text-sm text-muted-foreground">
                Cas d&apos;usage par profil, guide d&apos;utilisation illustré, procédures opérateur,
                administration, transparence de l&apos;IA, limites GLPI et glossaire.
              </p>
            </div>

            <Button
              size="sm"
              variant="outline"
              onClick={() => window.dispatchEvent(new Event(OPEN_ONBOARDING_EVENT))}
              className="shrink-0"
            >
              <PlayCircle className="size-4" />
              Revoir l&apos;introduction
            </Button>
          </div>

          {/* Barre de recherche */}
          <div className="relative mt-4 max-w-md">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Rechercher dans le guide, les cas d'usage et le glossaire…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="h-9 bg-background pl-9 pr-8 text-sm"
            />
            {q && (
              <button
                type="button"
                aria-label="Effacer la recherche"
                onClick={() => setQ("")}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
              >
                <X className="size-3.5" />
              </button>
            )}
          </div>

          {/* Onglets de filtre façon Sentry (soulignés à ras de la bordure) */}
          <nav
            aria-label="Filtrer la documentation par section"
            className="mt-4 -mb-px flex items-center gap-1 overflow-x-auto"
          >
            {TABS.map((tab) => {
              const isActive = activeTab === tab.id;
              const count = tabCount(tab.id);
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={cn(
                    "inline-flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2 text-xs transition-colors whitespace-nowrap",
                    isActive
                      ? "border-foreground font-medium text-foreground"
                      : "border-transparent text-muted-foreground hover:border-border hover:text-foreground",
                  )}
                >
                  <span>{tab.label}</span>
                  <span
                    className={cn(
                      "rounded-full px-1.5 py-0.5 text-[10px] tabular-nums",
                      isActive
                        ? "bg-foreground/10 text-foreground"
                        : "bg-muted text-muted-foreground",
                    )}
                  >
                    {count}
                  </span>
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Corps en deux colonnes : sommaire sticky à gauche + contenu lisible à droite */}
      <div className="mx-auto grid max-w-6xl grid-cols-1 gap-8 px-4 py-6 sm:px-6 lg:grid-cols-[240px_minmax(0,1fr)]">
        {/* Sommaire sticky (monochrome, sobre façon Linear) */}
        <aside className="sticky top-6 hidden h-fit max-h-[calc(100svh-8rem)] overflow-y-auto pr-2 lg:block">
          <p className="mb-3 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            Sommaire
          </p>
          <nav className="space-y-4">
            {visibleParts.map((p) => {
              const list = byPart(p);
              if (list.length === 0) return null;
              return (
                <div key={p} className="space-y-0.5">
                  <p className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground/80">
                    {PART_LABELS[p]}
                  </p>
                  {list.map((s) => {
                    const current = activeId === s.id;
                    return (
                      <a
                        key={s.id}
                        href={`#${s.id}`}
                        onClick={() => setActiveId(s.id)}
                        className={cn(
                          "block truncate rounded-md border-l-2 py-1 pl-2.5 pr-2 text-xs transition-colors",
                          current
                            ? "border-foreground bg-muted/60 font-medium text-foreground"
                            : "border-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground",
                        )}
                        title={s.title}
                      >
                        {s.title}
                      </a>
                    );
                  })}
                </div>
              );
            })}

            {showGlossary && (
              <div className="space-y-0.5">
                <p className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground/80">
                  Lexique
                </p>
                <a
                  href="#glossaire"
                  onClick={() => setActiveId("glossaire")}
                  className={cn(
                    "block rounded-md border-l-2 py-1 pl-2.5 pr-2 text-xs transition-colors",
                    activeId === "glossaire"
                      ? "border-foreground bg-muted/60 font-medium text-foreground"
                      : "border-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground",
                  )}
                >
                  Glossaire ({matchedGlossary.length})
                </a>
              </div>
            )}
          </nav>
        </aside>

        {/* Colonne de contenu principal */}
        <main className="min-w-0 max-w-4xl space-y-8">
          {visibleParts.map((p) => {
            const list = byPart(p);
            if (list.length === 0) return null;
            return (
              <div key={p} className="space-y-4">
                <div className="flex items-center gap-3 border-b border-border/70 pb-2">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                    {PART_LABELS[p]}
                  </h2>
                  <span className="text-[11px] tabular-nums text-muted-foreground/70">
                    {list.length} {list.length > 1 ? "sections" : "section"}
                  </span>
                </div>

                {list.map((s) => (
                  <section
                    key={s.id}
                    id={s.id}
                    className="scroll-mt-6 rounded-lg border border-border bg-card p-5"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-base font-semibold tracking-tight text-foreground">
                        {s.title}
                      </h3>
                      {s.minRole && s.minRole !== "viewer" && (
                        <span className="rounded border border-border bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                          {ROLE_BADGE[s.minRole]} requis
                        </span>
                      )}
                    </div>
                    {s.intro && (
                      <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">
                        {s.intro}
                      </p>
                    )}
                    <div className="mt-4 space-y-4">
                      {s.blocks.map((b, idx) => (
                        <BlockView key={idx} b={b} onZoom={setLightbox} />
                      ))}
                    </div>
                  </section>
                ))}
              </div>
            );
          })}

          {showGlossary && (
            <div className="space-y-4">
              <div className="flex items-center gap-3 border-b border-border/70 pb-2">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Glossaire
                </h2>
                <span className="text-[11px] tabular-nums text-muted-foreground/70">
                  {matchedGlossary.length}/{GLOSSARY.length} termes
                </span>
              </div>

              <section
                id="glossaire"
                className="scroll-mt-6 rounded-lg border border-border bg-card p-5"
              >
                <h3 className="text-base font-semibold tracking-tight text-foreground">
                  Glossaire opérationnel
                </h3>
                <p className="mt-1 text-sm text-muted-foreground">
                  Les mots clés de NAICA en français courant ({matchedGlossary.length}/{GLOSSARY.length}).
                </p>
                <dl className="mt-4 divide-y divide-border/60 rounded-lg border border-border/70">
                  {matchedGlossary.map((g) => (
                    <div
                      key={g.id}
                      id={`glossaire-${g.id}`}
                      className="scroll-mt-6 p-3.5 transition-colors hover:bg-muted/20"
                    >
                      <dt className="text-sm font-semibold text-foreground">{g.term}</dt>
                      <dd className="mt-1 text-sm leading-relaxed text-muted-foreground">
                        {g.definition}
                      </dd>
                      <dd className="mt-1.5 text-sm leading-relaxed">
                        <span className="font-medium text-foreground">Pour vous : </span>
                        <span className="text-muted-foreground">{g.why}</span>
                      </dd>
                      {g.see && g.see.length > 0 && (
                        <dd className="mt-1.5 text-xs text-muted-foreground">
                          Voir aussi :{" "}
                          {g.see.map((id, i) => {
                            const target = GLOSSARY.find((x) => x.id === id);
                            return target ? (
                              <span key={id}>
                                {i > 0 && ", "}
                                <a
                                  className="font-medium text-foreground underline decoration-border underline-offset-2 hover:decoration-foreground"
                                  href={`#glossaire-${id}`}
                                >
                                  {target.term}
                                </a>
                              </span>
                            ) : null;
                          })}
                        </dd>
                      )}
                    </div>
                  ))}
                </dl>
              </section>
            </div>
          )}

          {!hasAnyResult && (
            <div className="rounded-lg border border-border bg-card p-10 text-center">
              <p className="text-sm font-medium text-foreground">
                Aucun résultat pour « {q} »
              </p>
              <p className="mt-1 text-xs text-muted-foreground">
                Essayez un autre mot-clé ou basculez sur l&apos;onglet « Tout ».
              </p>
              {(q || activeTab !== "all") && (
                <div className="mt-3 flex items-center justify-center gap-2">
                  {q && (
                    <Button size="sm" variant="outline" onClick={() => setQ("")}>
                      Effacer la recherche
                    </Button>
                  )}
                  {activeTab !== "all" && (
                    <Button size="sm" variant="outline" onClick={() => setActiveTab("all")}>
                      Afficher tout le guide
                    </Button>
                  )}
                </div>
              )}
            </div>
          )}

          <div className="flex items-start gap-2.5 rounded-lg border border-border bg-muted/25 px-3.5 py-3 text-xs text-muted-foreground">
            <Terminal className="mt-0.5 size-4 shrink-0" />
            <span>
              Les opérations en ligne de commande (LLDP, NetFlow, sauvegarde) s&apos;exécutent sur le
              serveur — voir le guide de l&apos;administrateur.
            </span>
          </div>
        </main>
      </div>

      {/* Modale Lightbox plein écran pour les captures */}
      {lightbox && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={lightbox.caption ?? lightbox.alt}
          onClick={() => setLightbox(null)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-xs sm:p-8"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="relative flex max-h-[92vh] max-w-[94vw] flex-col overflow-hidden rounded-xl border border-border/80 bg-card shadow-2xl"
          >
            <div className="flex items-center justify-between gap-4 border-b border-border bg-muted/40 px-4 py-2.5">
              <p className="truncate text-xs font-medium text-foreground">
                {lightbox.caption ?? lightbox.alt}
              </p>
              <button
                type="button"
                aria-label="Fermer l'aperçu"
                onClick={() => setLightbox(null)}
                className="inline-flex items-center gap-1 rounded-md border border-border bg-background px-2 py-1 text-xs text-muted-foreground transition-colors hover:text-foreground"
              >
                <X className="size-3.5" />
                <span>Échap</span>
              </button>
            </div>
            <div className="overflow-auto bg-black/40 p-2 sm:p-4">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                src={lightbox.src}
                alt={lightbox.alt}
                className="mx-auto max-h-[78vh] w-auto max-w-full rounded border border-border/60 object-contain"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
