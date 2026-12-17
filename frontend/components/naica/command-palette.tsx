"use client";

import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { Search, CornerDownLeft } from "lucide-react";
import { apiGet, hasRole } from "@/lib/api";
import { classifyError } from "@/lib/errors";
import { listNavigation } from "@/lib/focus";
import { Modal } from "./modal";

interface PageItem {
  label: string;
  href: string;
  role?: "admin" | "operator";
}

const PAGES: PageItem[] = [
  { label: "À traiter", href: "/" },
  { label: "Situations", href: "/situations" },
  { label: "Pilotage Responsable IT", href: "/pilotage" },
  { label: "Incidents & pannes", href: "/incidents" },
  { label: "Analyse des pannes (cause racine)", href: "/pannes" },
  { label: "Alertes & Syslog", href: "/alertes" },
  { label: "Demandes de changement", href: "/changements" },
  { label: "Tracé de chemin", href: "/flux" },
  { label: "Sites", href: "/sites" },
  { label: "Équipements", href: "/parc" },
  { label: "Serveurs & Multi-NIC", href: "/serveurs" },
  { label: "Adressage IP & DHCP", href: "/ipam" },
  { label: "Wi-Fi & PoE", href: "/wifi" },
  { label: "Topologie L3 & BGP", href: "/topologie-l3" },
  { label: "Archive des configurations", href: "/archives-config" },
  { label: "Couverture & lacunes", href: "/couverture" },
  { label: "Synthèse audit", href: "/audit" },
  { label: "Liaisons WAN", href: "/wan" },
  { label: "Capacité & SLA opérateurs", href: "/capacite" },
  { label: "Résilience & SPOF", href: "/resilience" },
  { label: "Conformité CIS", href: "/conformite" },
  { label: "Configurations de référence", href: "/standards" },
  { label: "Politiques pare-feu", href: "/fortigate" },
  { label: "Sécurité des ports (L2)", href: "/securite-l2" },
  { label: "Vulnérabilités applicables", href: "/vulnerabilites" },
  { label: "Dérive", href: "/derive" },
  { label: "Bulletins de sécurité", href: "/veille" },
  { label: "Maintenances opérateurs", href: "/maintenances" },
  { label: "Mise en service", href: "/mise-en-service" },
  { label: "Synthèse Direction", href: "/direction" },
  { label: "Criticité métier", href: "/criticite" },
  { label: "Renouvellement & cycle de vie", href: "/cycle-de-vie" },
  { label: "Rapports", href: "/rapports" },
  { label: "Collectes & planification", href: "/collections" },
  { label: "Assistant IA", href: "/assistant" },
  { label: "Guide d'utilisation et glossaire", href: "/documentation" },
  { label: "Utilisateurs", href: "/utilisateurs", role: "admin" },
  { label: "Paramètres & identifiants", href: "/parametres", role: "admin" },
];

interface SearchItem { type: string; id: string; label: string; sub?: string; href: string }
interface SearchGroup { type: string; label: string; items: SearchItem[] }
interface SearchResponse { query: string; too_short: boolean; min_length: number; groups: SearchGroup[]; total: number }

const TYPE_TAG: Record<string, string> = {
  page: "Page", site: "Site", device: "Équip.", alert: "Alerte", incident: "Incident", cve: "CVE", ticket: "Ticket", treatment: "Traitement",
};

export function CommandPalette() {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((o) => !o);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return open ? <PaletteDialog onClose={() => setOpen(false)} /> : null;
}

function PaletteDialog({ onClose }: { onClose: () => void }) {
  const router = useRouter();
  const uid = useId();
  const listId = `${uid}-list`;
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const [remote, setRemote] = useState<SearchResponse | null>(null);
  const [state, setState] = useState<"idle" | "loading" | "error">("idle");
  const [errorTitle, setErrorTitle] = useState("");
  const seq = useRef(0);

  const query = q.trim();

  // Recherche serveur (équipements, IP, S/N, alertes, incidents, CVE, tickets, traitements), anti-rebond 250 ms.
  useEffect(() => {
    if (query.length < 2) return;
    const mine = ++seq.current;
    const t = window.setTimeout(() => {
      setState("loading");
      apiGet<SearchResponse>(`/api/v1/search?q=${encodeURIComponent(query)}`, { fresh: true })
        .then((r) => {
          if (mine !== seq.current) return; // réponse périmée
          setRemote(r);
          setState("idle");
        })
        .catch((e) => {
          if (mine !== seq.current) return;
          setErrorTitle(classifyError(e).title);
          setState("error");
        });
    }, 250);
    return () => window.clearTimeout(t);
  }, [query]);

  const results = useMemo(() => {
    const lower = query.toLowerCase();
    const pages = PAGES.filter((p) => (!p.role || hasRole(p.role)) && (!lower || p.label.toLowerCase().includes(lower)))
      .map((p) => ({ type: "page", id: p.href, label: p.label, sub: undefined as string | undefined, href: p.href }));
    const found = query.length >= 2 && remote && remote.query === query ? remote.groups.flatMap((g) => g.items) : [];
    return [...pages, ...found];
  }, [query, remote]);

  function go(href: string) {
    onClose();
    router.push(href);
  }

  const shortHint = query.length > 0 && query.length < 2;
  const remoteCurrent = remote && remote.query === query;

  return (
    <Modal onClose={onClose} labelledBy={`${uid}-title`} variant="top" className="max-w-lg">
      <div className="w-full overflow-hidden rounded-xl border border-border bg-popover shadow-2xl">
        <h2 id={`${uid}-title`} className="sr-only">Recherche rapide</h2>
        <div className="flex items-center gap-2 border-b border-border px-3">
          <Search className="size-4 text-muted-foreground" aria-hidden="true" />
          <input
            data-autofocus
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-activedescendant={results[active] ? `${uid}-opt-${active}` : undefined}
            aria-label="Rechercher une page, un site, un équipement (nom, IP, numéro de série), une alerte, un incident, une CVE, un ticket ou un traitement"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setActive(0);
            }}
            onKeyDown={(e) => {
              const nav = listNavigation(e.key, active, results.length);
              if (["ArrowDown", "ArrowUp", "Home", "End", "Enter"].includes(e.key)) e.preventDefault();
              setActive(nav.active);
              if (nav.activate && results[nav.active]) go(results[nav.active].href);
            }}
            placeholder="Page, site, équipement, IP, S/N, alerte, incident, CVE, ticket…"
            className="w-full bg-transparent py-3 text-sm outline-none"
          />
          <kbd className="rounded border border-border px-1.5 py-0.5 text-[10px] text-muted-foreground">Échap</kbd>
        </div>
        <div id={listId} role="listbox" aria-label="Résultats" className="max-h-80 overflow-y-auto p-1">
          {results.map((r, i) => (
            <button
              type="button"
              id={`${uid}-opt-${i}`}
              role="option"
              aria-selected={i === active}
              key={`${r.type}:${r.id}:${i}`}
              onMouseEnter={() => setActive(i)}
              onClick={() => go(r.href)}
              className={`flex w-full items-center gap-2 rounded-md px-3 py-2 text-left text-sm ${
                i === active ? "bg-accent text-accent-foreground" : "text-foreground"
              }`}
            >
              <span className="w-16 shrink-0 rounded bg-muted px-1.5 py-0.5 text-center text-[10px] text-muted-foreground">
                {TYPE_TAG[r.type] ?? r.type}
              </span>
              <span className="min-w-0 flex-1 truncate">
                {r.label}
                {r.sub ? <span className="ml-2 text-xs text-muted-foreground">{r.sub}</span> : null}
              </span>
              {i === active && <CornerDownLeft className="size-3.5 text-muted-foreground" aria-hidden="true" />}
            </button>
          ))}
        </div>
        <p role="status" aria-live="polite" className="border-t border-border px-3 py-2 text-[11px] text-muted-foreground">
          {shortHint && "Tapez au moins 2 caractères pour chercher dans les équipements, alertes, incidents, CVE, tickets et traitements."}
          {!shortHint && state === "loading" && "Recherche en cours…"}
          {!shortHint && state === "error" && `Recherche indisponible (${errorTitle.toLowerCase()}). Les pages restent accessibles.`}
          {!shortHint && state === "idle" && query.length >= 2 && remoteCurrent && remote.total === 0 &&
            "Aucun objet trouvé. Un objet jamais collecté ou jamais enregistré par NAICA ne peut pas apparaître ici."}
          {!shortHint && state === "idle" && !(query.length >= 2) && "↑ ↓ pour naviguer, Entrée pour ouvrir."}
          {!shortHint && state === "idle" && query.length >= 2 && remoteCurrent && remote.total > 0 && `${results.length} résultat(s). ↑ ↓ puis Entrée.`}
        </p>
      </div>
    </Modal>
  );
}
