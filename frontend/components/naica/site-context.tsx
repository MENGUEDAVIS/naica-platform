"use client";

import { createContext, useContext, useEffect, useState } from "react";
import { MapPin, X } from "lucide-react";
import { apiGet, getAccess, type SiteAgg } from "@/lib/api";
import { canSee } from "@/lib/access";

interface SiteFilterContextValue {
  selectedSite: string | null;
  setSelectedSite: (site: string | null) => void;
  sites: string[];
}

const SiteFilterContext = createContext<SiteFilterContextValue>({
  selectedSite: null,
  setSelectedSite: () => {},
  sites: [],
});

const STORAGE_KEY = "naica_global_site_filter";

export function SiteFilterProvider({ children }: { children: React.ReactNode }) {
  const [selectedSite, setSelectedSiteState] = useState<string | null>(null);
  const [sites, setSites] = useState<string[]>([]);

  useEffect(() => {
    try {
      const saved = sessionStorage.getItem(STORAGE_KEY);
      if (saved) setSelectedSiteState(saved);
    } catch {
      // sessionStorage indisponible
    }
    if (!canSee(getAccess(), "/sites")) return;
    apiGet<{ sites: SiteAgg[] }>("/api/v1/sites")
      .then((res) => {
        const names = (res?.sites || [])
          .map((s) => s.site)
          .filter(Boolean)
          .sort((a, b) => a.localeCompare(b));
        setSites(names);
      })
      .catch(() => {});
  }, []);

  const setSelectedSite = (site: string | null) => {
    setSelectedSiteState(site);
    try {
      if (site) sessionStorage.setItem(STORAGE_KEY, site);
      else sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
  };

  return (
    <SiteFilterContext.Provider value={{ selectedSite, setSelectedSite, sites }}>
      {children}
    </SiteFilterContext.Provider>
  );
}

export function useSiteFilter() {
  return useContext(SiteFilterContext);
}

export function GlobalSiteSelector() {
  const { selectedSite, setSelectedSite, sites } = useSiteFilter();
  if (sites.length === 0) return null;

  return (
    <div className="flex items-center gap-1 rounded-md border border-border bg-muted/40 px-2 py-1 text-xs">
      <MapPin className="size-3.5 text-primary shrink-0" aria-hidden="true" />
      <select
        aria-label="Filtrer par site"
        value={selectedSite ?? ""}
        onChange={(e) => setSelectedSite(e.target.value || null)}
        className="bg-transparent text-xs font-medium text-foreground outline-none cursor-pointer pr-1"
      >
        <option value="">Tous les sites</option>
        {sites.map((s) => (
          <option key={s} value={s}>
            {s}
          </option>
        ))}
      </select>
      {selectedSite && (
        <button
          type="button"
          onClick={() => setSelectedSite(null)}
          title="Effacer le filtre site"
          aria-label="Effacer le filtre site"
          className="text-muted-foreground hover:text-foreground"
        >
          <X className="size-3" />
        </button>
      )}
    </div>
  );
}
