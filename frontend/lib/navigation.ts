/**
 * Fil d'Ariane et retour — règles pures (testables). Les libellés sont ceux du menu latéral.
 */

export interface Crumb {
  label: string;
  /** Absent = page courante (non cliquable). */
  href?: string;
}

export const SECTION_LABELS: Record<string, string> = {
  "/": "À traiter",
  "/direction": "Synthèse Direction",
  "/parc": "Équipements",
  "/serveurs": "Serveurs",
  "/ipam": "Adressage IPAM",
  "/wifi": "Wi-Fi & PoE",
  "/flux": "Diagnostic réseau",
  "/sites": "Sites",
  "/wan": "Liaisons WAN",
  "/pannes": "Incidents & pannes",
  "/derive": "Dérive",
  "/alertes": "Alertes",
  "/incidents": "Incidents & pannes",
  "/vulnerabilites": "Vulnérabilités",
  "/conformite": "Conformité CIS",
  "/standards": "Configurations de référence",
  "/fortigate": "Pare-feu",
  "/politiques-pare-feu": "Pare-feu",
  "/cycle-de-vie": "Renouvellement",
  "/veille": "Bulletins de veille",
  "/criticite": "Criticité métier",
  "/couverture": "Couverture & qualité",
  "/rapports": "Rapports",
  "/collections": "Collectes",
  "/assistant": "Assistant IA",
  "/documentation": "Guide d'utilisation",
  "/utilisateurs": "Utilisateurs",
  "/parametres": "Paramètres & connecteurs",
  "/audit": "Synthèse sécurité",
  "/situations": "Situations",
  "/mise-en-service": "Mise en service",
  "/maintenances": "Maintenances",
  "/pilotage": "Pilotage IT",
  "/securite-l2": "Sécurité L2",
  "/changements": "Changements",
  "/archives-config": "Archives config",
  "/resilience": "Résilience & SPOF",
  "/capacite": "Capacité & SLA",
  "/topologie-l3": "Topologie L3",
};

export type SpaceId = "exploitation" | "infrastructure" | "securite" | "pilotage" | "administration";

export interface SpaceItem {
  label: string;
  href: string;
  /** Préfixes secondaires rattachés à cette vue (détails ou routes historiques). */
  aliases?: string[];
}

export interface SpaceDef {
  id: SpaceId;
  label: string;
  description: string;
  /** Ordre de priorité de la route d'atterrissage quand on clique sur l'espace dans le menu global. */
  landingOrder: string[];
  items: SpaceItem[];
  /** Espace affiché dans le bloc Administration (en bas du menu). */
  adminGroup?: boolean;
}

export const SPACES: SpaceDef[] = [
  {
    id: "exploitation",
    label: "Exploitation",
    description: "Actions du moment, situations, incidents, alertes et diagnostic réseau",
    landingOrder: ["/situations", "/incidents", "/alertes", "/changements", "/flux", "/"],
    items: [
      { label: "À traiter", href: "/" },
      { label: "Situations", href: "/situations" },
      { label: "Incidents & pannes", href: "/incidents", aliases: ["/pannes"] },
      { label: "Alertes & Syslog", href: "/alertes" },
      { label: "Changements", href: "/changements" },
      { label: "Diagnostic réseau", href: "/flux" },
    ],
  },
  {
    id: "infrastructure",
    label: "Infrastructure",
    description: "Sites, équipements, serveurs, IPAM, topologie, WAN, capacité et archives",
    landingOrder: [
      "/sites",
      "/parc",
      "/serveurs",
      "/ipam",
      "/topologie-l3",
      "/wan",
      "/capacite",
      "/resilience",
      "/archives-config",
      "/derive",
      "/maintenances",
    ],
    items: [
      { label: "Sites", href: "/sites" },
      { label: "Équipements", href: "/parc", aliases: ["/device", "/wifi"] },
      { label: "Serveurs", href: "/serveurs" },
      { label: "Adressage IPAM", href: "/ipam" },
      { label: "Topologie L3", href: "/topologie-l3" },
      { label: "WAN & opérateurs", href: "/wan" },
      { label: "Maintenances", href: "/maintenances" },
      { label: "Capacité & SLA", href: "/capacite" },
      { label: "Résilience & SPOF", href: "/resilience" },
      { label: "Archives config", href: "/archives-config" },
      { label: "Dérive", href: "/derive" },
    ],
  },
  {
    id: "securite",
    label: "Sécurité",
    description: "Synthèse sécurité, conformité CIS, pare-feu, L2, vulnérabilités et veille",
    landingOrder: ["/audit", "/conformite", "/fortigate", "/securite-l2", "/vulnerabilites", "/veille"],
    items: [
      { label: "Synthèse sécurité", href: "/audit" },
      { label: "Conformité CIS", href: "/conformite", aliases: ["/standards"] },
      { label: "Pare-feu", href: "/fortigate", aliases: ["/politiques-pare-feu"] },
      { label: "Sécurité L2", href: "/securite-l2" },
      { label: "Vulnérabilités", href: "/vulnerabilites" },
      { label: "Bulletins de veille", href: "/veille" },
    ],
  },
  {
    id: "pilotage",
    label: "Pilotage",
    description: "Pilotage IT, synthèse Direction, criticité métier, renouvellement et rapports",
    landingOrder: ["/pilotage", "/direction", "/criticite", "/cycle-de-vie", "/rapports", "/maintenances"],
    items: [
      { label: "Pilotage IT", href: "/pilotage" },
      { label: "Synthèse Direction", href: "/direction" },
      { label: "Criticité métier", href: "/criticite" },
      { label: "Renouvellement", href: "/cycle-de-vie" },
      { label: "Rapports", href: "/rapports" },
    ],
  },
  {
    id: "administration",
    label: "Administration",
    description: "Paramètres, connecteurs, utilisateurs, collectes, couverture et mise en service",
    landingOrder: ["/parametres", "/utilisateurs", "/collections", "/couverture", "/mise-en-service"],
    adminGroup: true,
    items: [
      { label: "Paramètres & connecteurs", href: "/parametres" },
      { label: "Utilisateurs", href: "/utilisateurs" },
      { label: "Collectes", href: "/collections" },
      { label: "Couverture & qualité", href: "/couverture" },
      { label: "Mise en service", href: "/mise-en-service" },
    ],
  },
];

export const HELP_CATALOGUE_ITEMS: SpaceItem[] = [
  { label: "Assistant IA", href: "/assistant" },
  { label: "Guide d'utilisation", href: "/documentation" },
];

export function normalizePath(pathname: string): string {
  return (pathname || "/").replace(/\/+$/, "") || "/";
}

export function matchesSpaceItem(pathname: string, item: SpaceItem): boolean {
  const path = normalizePath(pathname);
  if (item.href === "/") return path === "/";
  if (path === item.href || path.startsWith(item.href + "/")) return true;
  if (item.aliases) {
    return item.aliases.some((alias) => path === alias || path.startsWith(alias + "/"));
  }
  return false;
}

export function spaceForPath(pathname: string): SpaceDef | null {
  const path = normalizePath(pathname);
  for (const space of SPACES) {
    if (space.items.some((item) => matchesSpaceItem(path, item))) {
      return space;
    }
  }
  return null;
}

export function spaceLandingHref(space: SpaceDef, canSeeHref: (href: string) => boolean): string | null {
  for (const href of space.landingOrder) {
    if (canSeeHref(href)) return href;
  }
  const fallback = space.items.find((item) => canSeeHref(item.href));
  return fallback ? fallback.href : null;
}

/** Pages de détail : préfixe → section parente. */
const DETAIL_PARENT: Array<{ prefix: string; parent: string }> = [
  { prefix: "/sites/", parent: "/sites" },
  { prefix: "/device/", parent: "/parc" },
  { prefix: "/incidents/", parent: "/incidents" },
  { prefix: "/conformite/policy/", parent: "/conformite" },
];

function decode(seg: string): string {
  try {
    return decodeURIComponent(seg);
  } catch {
    return seg;
  }
}

/** Accueil > Section > Détail. La page d'accueil n'a pas de fil d'Ariane. */
export function breadcrumbsFor(pathname: string): Crumb[] {
  const path = (pathname || "/").replace(/\/+$/, "") || "/";
  if (path === "/") return [];
  const home: Crumb = { label: "Accueil", href: "/" };
  for (const d of DETAIL_PARENT) {
    if (path.startsWith(d.prefix) && path.length > d.prefix.length) {
      return [home, { label: SECTION_LABELS[d.parent], href: d.parent }, { label: decode(path.slice(d.prefix.length)) }];
    }
  }
  const label = SECTION_LABELS[path];
  return label ? [home, { label }] : [home, { label: decode(path.split("/").filter(Boolean).pop() ?? path) }];
}

/** Cible du bouton « Retour » : le parent logique (dernier maillon cliquable), à défaut l'accueil. */
export function parentHref(pathname: string): string {
  const linked = breadcrumbsFor(pathname).filter((c) => c.href);
  return linked.length ? (linked[linked.length - 1].href as string) : "/";
}

/** Retour à l'historique du navigateur seulement s'il provient de NAICA ; sinon vers le parent logique (lien profond collé). */
export function shouldUseHistoryBack(referrer: string, origin: string, historyLength: number): boolean {
  return historyLength > 1 && !!referrer && referrer.startsWith(origin);
}

export function documentTitle(title: string, subtitle?: string): string {
  return [subtitle ? `${title} — ${subtitle}` : title, "NAICA"].join(" · ");
}
