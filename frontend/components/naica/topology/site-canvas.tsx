"use client";

import { useMemo, useState, useRef, useEffect } from "react";
import { useRouter } from "next/navigation";
import { ZoomIn, ZoomOut, RotateCcw, Move, RefreshCw, Layers } from "lucide-react";
import type { SiteTopology, TopoLink, TopoNode } from "@/lib/api";
import { cn } from "@/lib/utils";
import { DeviceIcon, KIND_LABEL } from "./device-icon";
import { EVIDENCE_META, evidenceSummary } from "./evidence";
import { layoutSite, NODE_H, NODE_W, shortPort } from "./layout";

export const BUNDLE_COLOR = "#0891b2";
export const TRUNK_COLOR = "#7c3aed";

/** Protocole d'un bundle : « ? » tant que la sortie CLI ne l'indique pas — jamais LACP par défaut. */
export function bundleProtocol(p: string | null | undefined): { short: string; long: string } {
  switch (p) {
    case "lacp": return { short: "LACP", long: "LACP (802.3ad)" };
    case "pagp": return { short: "PAgP", long: "PAgP (Cisco)" };
    case "static": return { short: "statique", long: "statique (mode on)" };
    case "conflict": return { short: "≠ proto", long: "protocoles différents aux deux extrémités" };
    default: return { short: "proto ?", long: "non indiqué par la sortie CLI" };
  }
}

const WAN_COLOR: Record<string, string> = {
  ok: "#10b981", degraded: "#f59e0b", down: "#ef4444", unknown: "#94a3b8",
};

/** Connectivité (ping / console) — le score de conformité reste un texte à part. */
export function statusColor(n: TopoNode): string {
  if (!n.known) return "#94a3b8";
  if (n.is_online === false) return "#ef4444";
  if (n.is_reachable === false) return "#f59e0b";
  if (n.status !== "online_reachable" || n.freshness !== "fresh") return "#94a3b8"; // inconnu / périmé : jamais vert
  return "#10b981";
}

function statusText(n: TopoNode): string {
  if (!n.known) return "Hors inventaire NAICA (vu en CDP/LLDP)";
  if (n.is_online === false) return "Hors ligne (ping KO)";
  if (n.is_reachable === false) return "En ligne, console injoignable";
  if (n.status !== "online_reachable") return "Inconnu — jamais mesuré";
  if (n.freshness !== "fresh") return "Joignable — mesure périmée ou d'âge inconnu";
  return "Joignable";
}

const scoreTone = (s: number) => (s >= 80 ? "#10b981" : s >= 50 ? "#f59e0b" : "#ef4444");

/**
 * Topologie d'un site interactive :
 * - Glisser-déposer (Drag & Drop) des équipements pour réorganiser la topologie
 * - Zoom & Pan (Molette de la souris, glisser l'arrière-plan, boutons de contrôle)
 * - Trais connecteurs dynamiques recalculés en temps réel
 */
export function SiteCanvas({
  topo,
  selectedLink,
  onSelectLink,
}: {
  topo: SiteTopology;
  selectedLink: string | null;
  onSelectLink: (id: string | null) => void;
}) {
  const router = useRouter();
  const svgRef = useRef<SVGSVGElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  const withWan = topo.wan.links.length > 0;
  const layout = useMemo(() => layoutSite(topo.nodes, topo.links, withWan), [topo.nodes, topo.links, withWan]);

  // Positions personnalisées des nœuds (Drag & Drop)
  const [nodePositions, setNodePositions] = useState<Record<string, { x: number; y: number }>>({});
  const [draggingNode, setDraggingNode] = useState<string | null>(null);
  const [dragOffset, setDragOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [hasDragged, setHasDragged] = useState(false);

  // Zoom & Pan
  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState(false);
  const [panStart, setPanStart] = useState<{ mouseX: number; mouseY: number; panX: number; panY: number }>({
    mouseX: 0,
    mouseY: 0,
    panX: 0,
    panY: 0,
  });

  // Réinitialiser les positions personnalisées lors d'un changement de site
  useEffect(() => {
    setNodePositions({});
    setZoom(1);
    setPan({ x: 0, y: 0 });
  }, [topo.site]);

  // Helper position actuelle d'un nœud
  const getNodePos = (id: string) => {
    if (nodePositions[id]) return nodePositions[id];
    const p = layout.placed[id];
    return p ? { x: p.x, y: p.y } : { x: 0, y: 0 };
  };

  // Transformation coordonnées écran -> repère SVG
  const getSVGPoint = (clientX: number, clientY: number) => {
    if (!svgRef.current) return { x: 0, y: 0 };
    const pt = svgRef.current.createSVGPoint();
    pt.x = clientX;
    pt.y = clientY;
    const screenCTM = svgRef.current.getScreenCTM();
    if (!screenCTM) return { x: 0, y: 0 };
    return pt.matrixTransform(screenCTM.inverse());
  };

  // Gestion du Drag & Drop d'un nœud
  const handleNodeMouseDown = (nodeId: string, e: React.MouseEvent) => {
    e.stopPropagation();
    const svgP = getSVGPoint(e.clientX, e.clientY);
    const pos = getNodePos(nodeId);
    // Prise en compte du pan et du zoom
    const canvasX = (svgP.x - pan.x) / zoom;
    const canvasY = (svgP.y - pan.y) / zoom;
    setDraggingNode(nodeId);
    setDragOffset({ x: canvasX - pos.x, y: canvasY - pos.y });
    setHasDragged(false);
  };

  // Gestion du Pan (déplacement du fond)
  const handleBackgroundMouseDown = (e: React.MouseEvent) => {
    if (e.button !== 0) return;
    setIsPanning(true);
    setPanStart({
      mouseX: e.clientX,
      mouseY: e.clientY,
      panX: pan.x,
      panY: pan.y,
    });
  };

  // Déplacement souris (Global Canvas)
  const handleMouseMove = (e: React.MouseEvent) => {
    if (draggingNode) {
      setHasDragged(true);
      const svgP = getSVGPoint(e.clientX, e.clientY);
      const canvasX = (svgP.x - pan.x) / zoom;
      const canvasY = (svgP.y - pan.y) / zoom;
      setNodePositions((prev) => ({
        ...prev,
        [draggingNode]: {
          x: Math.round(canvasX - dragOffset.x),
          y: Math.round(canvasY - dragOffset.y),
        },
      }));
    } else if (isPanning) {
      setPan({
        x: panStart.panX + (e.clientX - panStart.mouseX),
        y: panStart.panY + (e.clientY - panStart.mouseY),
      });
    }
  };

  const handleMouseUp = () => {
    setDraggingNode(null);
    setIsPanning(false);
  };

  // Gestion du Zoom molette
  const handleWheel = (e: React.WheelEvent) => {
    e.preventDefault();
    const zoomFactor = e.deltaY < 0 ? 1.12 : 0.88;
    setZoom((z) => Math.min(2.5, Math.max(0.4, Number((z * zoomFactor).toFixed(2)))));
  };

  const handleResetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const handleResetPositions = () => {
    setNodePositions({});
    handleResetView();
  };

  // Points d'attache dynamiques
  const attach = useMemo(() => {
    const ends: Record<string, { up: string[]; down: string[] }> = {};
    const xOf = (id: string) => getNodePos(id).x;
    const orient = (l: TopoLink) => {
      const aNode = layout.placed[l.from], bNode = layout.placed[l.to];
      if (!aNode || !bNode) return null;
      const aPos = getNodePos(l.from), bPos = getNodePos(l.to);
      return aNode.node.tier < bNode.node.tier || (aNode.node.tier === bNode.node.tier && aPos.y <= bPos.y)
        ? { top: { ...aNode, ...aPos }, bot: { ...bNode, ...bPos } }
        : { top: { ...bNode, ...bPos }, bot: { ...aNode, ...aPos } };
    };
    for (const l of topo.links) {
      const o = orient(l);
      if (!o) continue;
      (ends[o.top.node.id] ??= { up: [], down: [] }).down.push(l.id);
      (ends[o.bot.node.id] ??= { up: [], down: [] }).up.push(l.id);
    }
    const byId = Object.fromEntries(topo.links.map((l) => [l.id, l]));
    const out: Record<string, number> = {};
    const crowd: Record<string, number> = {};
    for (const [nodeId, e] of Object.entries(ends)) {
      for (const side of [e.up, e.down]) {
        side.sort((i, j) => {
          const li = byId[i], lj = byId[j];
          const oi = xOf(li.from === nodeId ? li.to : li.from), oj = xOf(lj.from === nodeId ? lj.to : lj.from);
          return oi - oj;
        });
        const n = side.length;
        const step = n > 1 ? Math.min(22, (NODE_W - 28) / (n - 1)) : 0;
        side.forEach((id, k) => {
          out[`${id}@${nodeId}`] = (k - (n - 1) / 2) * step;
          crowd[`${id}@${nodeId}`] = n;
        });
      }
    }
    return { offset: out, crowd };
  }, [topo.links, layout, nodePositions]);

  const wanTargets = useMemo(() => {
    const fw = topo.nodes.filter((n) => n.kind === "firewall");
    return fw.length ? fw : topo.nodes.filter((n) => n.kind === "router");
  }, [topo.nodes]);

  // Tracé dynamique du chemin d'un lien
  function path(l: TopoLink) {
    const aNode = layout.placed[l.from];
    const bNode = layout.placed[l.to];
    if (!aNode || !bNode) return null;

    const aPos = getNodePos(l.from);
    const bPos = getNodePos(l.to);
    const a = { ...aNode, x: aPos.x, y: aPos.y };
    const b = { ...bNode, x: bPos.x, y: bPos.y };

    const [top, bot] = a.node.tier < b.node.tier || (a.node.tier === b.node.tier && a.y <= b.y) ? [a, b] : [b, a];
    const ox = (p: typeof a) => attach.offset[`${l.id}@${p.node.id}`] ?? 0;

    if (Math.abs(top.y - bot.y) < 20) {
      const [l1, r1] = top.x <= bot.x ? [top, bot] : [bot, top];
      const x1 = l1.x + ox(l1), x2 = r1.x + ox(r1), y1 = l1.y - NODE_H / 2;
      return {
        d: `M${x1},${y1} C${x1},${y1 - 38} ${x2},${y1 - 38} ${x2},${y1}`,
        mid: { x: (x1 + x2) / 2, y: y1 - 28.5 },
        p1: { x: x1, y: y1 - 6, node: l1.node },
        p2: { x: x2, y: y1 - 6, node: r1.node },
      };
    }
    const x1 = top.x + ox(top), y1 = top.y + NODE_H / 2, x2 = bot.x + ox(bot), y2 = bot.y - NODE_H / 2;
    const my = (y1 + y2) / 2;
    return {
      d: `M${x1},${y1} C${x1},${my} ${x2},${my} ${x2},${y2}`,
      mid: { x: (x1 + x2) / 2, y: (y1 + y2) / 8 + (6 * my) / 8 },
      p1: { x: x1, y: y1 + 12, node: top.node },
      p2: { x: x2, y: y2 - 6, node: bot.node },
    };
  }

  const bundleLead = useMemo(() => {
    const lead = new Map<string, { link: TopoLink; total: number }>();
    for (const l of topo.links) {
      const b = l.bundle;
      if (!b) continue;
      const cur = lead.get(b.id);
      if (cur) cur.total += 1;
      else lead.set(b.id, { link: l, total: 1 });
    }
    return lead;
  }, [topo.links]);

  const adj = useMemo(() => {
    return topo.l3_adjacencies.flatMap((a, i) => {
      const pNode = layout.placed[a.a_device], qNode = layout.placed[a.b_device];
      if (!pNode || !qNode) return [];
      const pPos = getNodePos(a.a_device), qPos = getNodePos(a.b_device);
      const p = { ...pNode, x: pPos.x, y: pPos.y };
      const q = { ...qNode, x: qPos.x, y: qPos.y };

      const [top, bot] = p.y <= q.y ? [p, q] : [q, p];
      const side = i % 2 === 0 ? 1 : -1;
      const x1 = top.x + 30 * side, y1 = top.y + NODE_H / 2, x2 = bot.x + 30 * side, y2 = bot.y - NODE_H / 2;
      const flat = Math.abs(top.y - bot.y) < 20;
      const d = flat
        ? `M${Math.min(top.x, bot.x) + NODE_W / 2},${top.y + 8} Q${(top.x + bot.x) / 2},${top.y + 52} ${Math.max(top.x, bot.x) - NODE_W / 2},${bot.y + 8}`
        : `M${x1},${y1} Q${(x1 + x2) / 2 + 46 * side},${(y1 + y2) / 2} ${x2},${y2}`;
      const qx = (x1 + x2) / 2 + 46 * side, qy = (y1 + y2) / 2, t = 0.7;
      const mid = flat
        ? { x: (top.x + bot.x) / 2, y: top.y + 33 }
        : { x: (1 - t) ** 2 * x1 + 2 * (1 - t) * t * qx + t * t * x2, y: (1 - t) ** 2 * y1 + 2 * (1 - t) * t * qy + t * t * y2 };
      return [{ a, d, mid }];
    });
  }, [topo.l3_adjacencies, layout, nodePositions]);

  const portOf = (l: TopoLink, node: TopoNode) => shortPort(node.id === l.from ? l.from_port : l.to_port);

  return (
    <div
      ref={containerRef}
      className="relative overflow-hidden rounded-xl border border-border bg-card/90 shadow-sm"
    >
      {/* Barre d'outils interactive (Zoom, Pan, Drag & Drop info) */}
      <div className="absolute right-3 top-3 z-30 flex items-center gap-1 rounded-lg border border-border/80 bg-background/95 p-1 shadow-md backdrop-blur-md">
        <button
          type="button"
          onClick={() => setZoom((z) => Math.min(2.5, Number((z + 0.15).toFixed(2))))}
          className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground transition-colors"
          title="Zoomer (+)"
        >
          <ZoomIn className="size-4" />
        </button>
        <span className="font-mono text-xs px-1 text-muted-foreground min-w-[42px] text-center">
          {Math.round(zoom * 100)}%
        </span>
        <button
          type="button"
          onClick={() => setZoom((z) => Math.max(0.4, Number((z - 0.15).toFixed(2))))}
          className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground transition-colors"
          title="Dézoomer (-)"
        >
          <ZoomOut className="size-4" />
        </button>
        <div className="h-4 w-px bg-border/80 mx-0.5" />
        <button
          type="button"
          onClick={handleResetView}
          className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground transition-colors"
          title="Centrer la vue (100%)"
        >
          <RotateCcw className="size-4" />
        </button>
        {Object.keys(nodePositions).length > 0 && (
          <button
            type="button"
            onClick={handleResetPositions}
            className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium bg-muted text-muted-foreground hover:text-foreground transition-colors"
            title="Réinitialiser la disposition automatique"
          >
            <RefreshCw className="size-3" />
            Réorganiser
          </button>
        )}
      </div>

      {/* Guide utilisateur discret (en bas à gauche) */}
      <div className="absolute left-3 bottom-3 z-30 hidden sm:flex items-center gap-2 rounded-lg border border-border/80 bg-background/90 px-2.5 py-1 text-[11px] text-muted-foreground shadow-xs backdrop-blur-md">
        <Move className="size-3 text-primary shrink-0" />
        <span>Glissez un équipement pour le déplacer · Molette pour zoomer · Glissez le fond pour naviguer</span>
      </div>

      {/* Surface SVG interactive */}
      <div
        className={cn(
          "w-full overflow-hidden select-none",
          isPanning ? "cursor-grabbing" : "cursor-grab"
        )}
        onMouseDown={handleBackgroundMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleMouseUp}
        onWheel={handleWheel}
      >
        <svg
          ref={svgRef}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          style={{ minWidth: Math.min(layout.width, 980), height: Math.max(520, layout.height) }}
          className="w-full"
          role="img"
          aria-label={`Topologie observée du site ${topo.site}`}
          onClick={() => onSelectLink(null)}
        >
          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {/* Libellés de rangées (rôles d'architecture) */}
            {layout.rows.map((r) => (
              <text key={r.tier} x={10} y={r.y + 4} fontSize={10} fill="var(--muted-foreground)" fontWeight={600}>
                {r.label}
              </text>
            ))}

            {/* WAN : opérateurs déclarés, statut mesuré par le pare-feu */}
            {layout.wan && (
              <g>
                {wanTargets.map((n) => {
                  const pos = getNodePos(n.id);
                  const m = EVIDENCE_META.declared;
                  return (
                    <line
                      key={n.id}
                      x1={layout.wan!.x}
                      y1={layout.wan!.y + 20}
                      x2={pos.x}
                      y2={pos.y - NODE_H / 2}
                      stroke={m.stroke}
                      strokeWidth={m.width}
                      strokeDasharray={m.dash}
                      strokeLinecap="round"
                    >
                      <title>{`Lien WAN déclaré (${topo.wan.links.map((l) => l.operator).join(", ")}).`}</title>
                    </line>
                  );
                })}
                <g transform={`translate(${layout.wan.x - 118},${layout.wan.y - 22})`}>
                  <title>{`WAN CFAO — ${evidenceSummary(topo.wan.evidence)}`}</title>
                  <rect
                    width={236}
                    height={44}
                    rx={22}
                    fill="var(--card)"
                    stroke={WAN_COLOR[topo.wan.state] ?? WAN_COLOR.unknown}
                    strokeWidth={1.8}
                    className="shadow-sm"
                  />
                  <g style={{ color: WAN_COLOR[topo.wan.state] ?? WAN_COLOR.unknown }}>
                    <DeviceIcon kind="wan" x={12} y={9} size={26} />
                  </g>
                  <text x={46} y={19} fontSize={10.5} fontWeight={700} fill="var(--foreground)">
                    {topo.wan.links.map((l) => l.operator).join(" · ")}
                  </text>
                  <text x={46} y={33} fontSize={9} fill="var(--muted-foreground)">
                    {topo.wan.links
                      .map((l) => `${l.status ?? "non mesuré"}${l.latency_ms != null ? ` ${Math.round(l.latency_ms)} ms` : ""}`)
                      .join(" · ")}
                  </text>
                </g>
              </g>
            )}

            {/* Adjacences L3 (pare-feu ⇄ cœur...) */}
            {adj.map(({ a, d, mid }) => {
              const m = EVIDENCE_META[a.evidence.state] ?? EVIDENCE_META.unknown;
              const sel = selectedLink === a.id;
              return (
                <g
                  key={a.id}
                  style={{ cursor: "pointer" }}
                  onClick={(e) => {
                    e.stopPropagation();
                    onSelectLink(sel ? null : a.id);
                  }}
                >
                  <title>{`L3 ${a.a_device} ⇄ ${a.b_device} (${a.subnet})\n${evidenceSummary(a.evidence)}`}</title>
                  <path d={d} fill="none" stroke="transparent" strokeWidth={12} />
                  <path
                    d={d}
                    fill="none"
                    stroke={m.stroke}
                    strokeWidth={sel ? 2.6 : 1.4}
                    strokeDasharray={m.dash ?? "1 0"}
                    opacity={0.9}
                  />
                  <g transform={`translate(${mid.x - 9},${mid.y - 7})`}>
                    <rect width={18} height={14} rx={7} fill="var(--card)" stroke={m.stroke} strokeWidth={1} />
                    <text x={9} y={10.2} fontSize={7.5} fontWeight={700} textAnchor="middle" fill="var(--foreground)">
                      L3
                    </text>
                  </g>
                </g>
              );
            })}

            {/* Liens physiques & bundles observés */}
            {topo.links.map((l) => {
              const g = path(l);
              if (!g) return null;
              const m = EVIDENCE_META[l.evidence.state] ?? EVIDENCE_META.unknown;
              const sel = selectedLink === l.id;
              const label = (p: { x: number; y: number; node: TopoNode }, idx: number) => {
                const t = (attach.crowd[`${l.id}@${p.node.id}`] ?? 0) > 4 && !sel ? "" : portOf(l, p.node);
                const stagger = (Math.round((attach.offset[`${l.id}@${p.node.id}`] ?? 0) / 8) % 2 === 0 ? 0 : 9) * (idx === 0 ? 1 : -1);
                return t ? (
                  <text
                    x={p.x}
                    y={p.y + stagger}
                    fontSize={8.5}
                    textAnchor="middle"
                    fill="var(--muted-foreground)"
                    stroke="var(--card)"
                    strokeWidth={3}
                    paintOrder="stroke"
                    style={{ pointerEvents: "none" }}
                  >
                    {t}
                  </text>
                ) : null;
              };

              return (
                <g
                  key={l.id}
                  style={{ cursor: "pointer" }}
                  onClick={(e) => {
                    e.stopPropagation();
                    onSelectLink(sel ? null : l.id);
                  }}
                >
                  <title>{`${l.from} ${l.from_port || "?"} ⇄ ${l.to} ${l.to_port || "?"}\n${evidenceSummary(l.evidence)}`}</title>
                  <path d={g.d} fill="none" stroke="transparent" strokeWidth={14} />
                  {l.bundle && (
                    <path
                      d={g.d}
                      fill="none"
                      stroke={BUNDLE_COLOR}
                      strokeWidth={m.width + 6}
                      strokeLinecap="round"
                      opacity={0.25}
                    />
                  )}
                  <path
                    d={g.d}
                    fill="none"
                    stroke={m.stroke}
                    strokeWidth={sel ? m.width + 1.6 : m.width}
                    strokeDasharray={m.dash}
                    strokeLinecap="round"
                    opacity={sel ? 1 : 0.85}
                  />
                  {label(g.p1, 0)}
                  {label(g.p2, 1)}

                  {l.trunk && (
                    <g transform={`translate(${g.mid.x - 7},${g.mid.y + (l.bundle ? 8 : -7)})`} style={{ pointerEvents: "none" }}>
                      <title>{`Trunk 802.1Q — VLAN natif ${l.trunk.native_vlan ?? "?"}`}</title>
                      <rect width={14} height={14} rx={3} fill="var(--card)" stroke={TRUNK_COLOR} strokeWidth={1.2} />
                      <text x={7} y={10.5} fontSize={8.5} fontWeight={700} textAnchor="middle" fill={TRUNK_COLOR}>
                        T
                      </text>
                    </g>
                  )}

                  {l.bundle && bundleLead.get(l.bundle.id)?.link.id === l.id && (
                    <g transform={`translate(${g.mid.x - 44},${g.mid.y - 25})`} style={{ pointerEvents: "none" }}>
                      <title>{`Port-channel ${l.bundle.ends.map((e) => `${e.device} ${e.name}`).join(" ⇄ ")}\n${bundleProtocol(l.bundle.protocol).long}`}</title>
                      <rect width={88} height={15} rx={7.5} fill="var(--card)" stroke={BUNDLE_COLOR} strokeWidth={1.2} />
                      <text x={44} y={10.5} fontSize={8} fontWeight={700} textAnchor="middle" fill={BUNDLE_COLOR}>
                        {l.bundle.ends[0]?.name ?? "Po"} · {bundleProtocol(l.bundle.protocol).short} · ×{bundleLead.get(l.bundle.id)?.total}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

            {/* Équipements Réseau Draggables */}
            {Object.values(layout.placed).map(({ node: n }) => {
              const pos = getNodePos(n.id);
              const c = statusColor(n);
              const clickable = n.known;
              const isBeingDragged = draggingNode === n.id;

              return (
                <g
                  key={n.id}
                  transform={`translate(${pos.x - NODE_W / 2},${pos.y - NODE_H / 2})`}
                  style={{ cursor: isBeingDragged ? "grabbing" : "grab" }}
                  onMouseDown={(e) => handleNodeMouseDown(n.id, e)}
                  onClick={(e) => {
                    e.stopPropagation();
                    if (!hasDragged && clickable) {
                      router.push(`/device/${encodeURIComponent(n.label)}`);
                    }
                  }}
                >
                  <title>
                    {`${n.label} — ${KIND_LABEL[n.kind] ?? n.kind}\n${statusText(n)}${n.ip ? `\nIP: ${n.ip}` : ""}${typeof n.score === "number" ? `\nConformité: ${n.score}%` : ""}\nGlissez pour repositionner`}
                  </title>

                  {/* Rectangle carte de l'équipement */}
                  <rect
                    width={NODE_W}
                    height={NODE_H}
                    rx={9}
                    fill="var(--card)"
                    stroke={isBeingDragged ? "var(--primary)" : c}
                    strokeWidth={isBeingDragged ? 2.5 : 1.8}
                    strokeDasharray={!n.known || n.linked === false ? "4 3" : undefined}
                    className={cn("transition-colors", isBeingDragged ? "filter drop-shadow-md" : "")}
                  />
                  <rect width={5} height={NODE_H} rx={2.5} fill={c} />

                  <g style={{ color: c }}>
                    <DeviceIcon kind={n.kind} x={13} y={11} size={32} />
                  </g>

                  <text x={54} y={21} fontSize={10.5} fontWeight={700} fill="var(--foreground)">
                    {n.label.length > 17 ? n.label.slice(0, 16) + "…" : n.label}
                  </text>
                  <text x={54} y={35} fontSize={8.5} fill="var(--muted-foreground)">
                    {n.ip ?? (n.known ? "—" : "hors inventaire")}
                  </text>

                  {typeof n.score === "number" && (
                    <text x={NODE_W - 8} y={21} fontSize={9.5} fontWeight={700} textAnchor="end" fill={scoreTone(n.score)}>
                      {n.score}%
                    </text>
                  )}

                  {n.phones > 0 && (
                    <text x={NODE_W - 8} y={35} fontSize={8.5} textAnchor="end" fill="var(--muted-foreground)">
                      {n.phones} tél. IP
                    </text>
                  )}

                  {n.linked === false && n.known && (
                    <text x={54} y={47} fontSize={7.5} fill="var(--muted-foreground)">
                      aucun lien observé
                    </text>
                  )}
                </g>
              );
            })}
          </g>
        </svg>
      </div>
    </div>
  );
}
