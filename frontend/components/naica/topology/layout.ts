import type { TopoLink, TopoNode } from "@/lib/api";

/**
 * Disposition en rangées PAR RÔLE (présentation uniquement).
 * Les rangées ne créent aucun lien : seuls les `links` fournis par l'API (preuves) sont tracés.
 */
export const NODE_W = 160;
export const NODE_H = 54;
const SLOT_W = 184;
const LINE_GAP = 84; // entre deux lignes d'une même rangée (rangée trop large => retour à la ligne)
const ROW_GAP = 112; // entre deux rangées
const LABEL_W = 104;
const PER_LINE = 8;
const TOP = 28;

export interface Placed {
  node: TopoNode;
  x: number; // centre
  y: number; // centre
}

export interface RowInfo {
  tier: number;
  y: number;
  label: string;
}

export interface SiteLayout {
  width: number;
  height: number;
  placed: Record<string, Placed>;
  rows: RowInfo[];
  /** centre du nuage WAN (rangée supérieure), null si aucun lien WAN n'est connu */
  wan: { x: number; y: number } | null;
}

const TIER_LABEL: Record<number, string> = {
  0: "Pare-feu", 1: "Routeur", 2: "Cœur", 3: "Distribution", 4: "Accès", 5: "Serveurs · AP", 6: "Téléphones", 7: "Rôle non renseigné",
};

export function layoutSite(nodes: TopoNode[], links: TopoLink[], withWan: boolean): SiteLayout {
  const byTier = new Map<number, TopoNode[]>();
  for (const n of nodes) {
    const arr = byTier.get(n.tier) ?? [];
    arr.push(n);
    byTier.set(n.tier, arr);
  }
  const tiers = [...byTier.keys()].sort((a, b) => a - b);

  const neighbours = new Map<string, string[]>();
  for (const l of links) {
    (neighbours.get(l.from) ?? neighbours.set(l.from, []).get(l.from)!).push(l.to);
    (neighbours.get(l.to) ?? neighbours.set(l.to, []).get(l.to)!).push(l.from);
  }

  const maxPerRow = Math.max(1, ...tiers.map((t) => Math.min(PER_LINE, byTier.get(t)!.length)));
  const width = LABEL_W + maxPerRow * SLOT_W + 24;
  const placed: Record<string, Placed> = {};
  const rows: RowInfo[] = [];
  const order = new Map<string, number>(); // position (index) déjà attribuée -> barycentre des rangées suivantes

  let y = TOP + (withWan ? 70 : 0);
  for (const t of tiers) {
    const row = [...byTier.get(t)!];
    // barycentre des voisins déjà placés (réduit les croisements) ; sinon ordre alphabétique
    const bary = (n: TopoNode): number => {
      const xs = (neighbours.get(n.id) ?? []).map((id) => order.get(id)).filter((v): v is number => v !== undefined);
      return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : Number.POSITIVE_INFINITY;
    };
    row.sort((a, b) => {
      const d = bary(a) - bary(b);
      if (Number.isFinite(d) && d !== 0) return d;
      return a.label.localeCompare(b.label);
    });
    const lines = Math.ceil(row.length / PER_LINE);
    rows.push({ tier: t, y: y + NODE_H / 2, label: TIER_LABEL[t] ?? "Autres" });
    row.forEach((n, i) => {
      const line = Math.floor(i / PER_LINE);
      const inLine = Math.min(PER_LINE, row.length - line * PER_LINE);
      const col = i % PER_LINE;
      const x = LABEL_W + (width - LABEL_W - inLine * SLOT_W) / 2 + (col + 0.5) * SLOT_W;
      placed[n.id] = { node: n, x, y: y + NODE_H / 2 + line * LINE_GAP };
      order.set(n.id, x);
    });
    y += NODE_H + (lines - 1) * LINE_GAP + ROW_GAP - NODE_H;
  }
  const height = y + 4;
  return {
    width,
    height,
    placed,
    rows,
    wan: withWan ? { x: LABEL_W + (width - LABEL_W) / 2, y: TOP + 22 } : null,
  };
}

const ABBREV: [RegExp, string][] = [
  [/^TenGigabitEthernet/i, "Te"], [/^FortyGigabitEthernet/i, "Fo"], [/^GigabitEthernet/i, "Gi"],
  [/^FastEthernet/i, "Fa"], [/^Port-channel/i, "Po"], [/^Ethernet/i, "Et"],
];
export function shortPort(p: string): string {
  for (const [rx, s] of ABBREV) if (rx.test(p)) return p.replace(rx, s);
  return p;
}
