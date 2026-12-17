"use client";

import { useMemo, useState, useRef } from "react";
import { useRouter } from "next/navigation";
import {
  Radio,
  ArrowUpRight,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Move,
  Building2,
  Server,
} from "lucide-react";
import type { SiteAgg, MultisiteSummaryResponse } from "@/lib/api";
import { cn } from "@/lib/utils";

interface SiteCoords {
  id: string;
  name: string;
  region: string;
  type: "hub" | "regional" | "agency";
  cx: number;
  cy: number;
  width: number;
  height: number;
  roleLabel: string;
  buildingTypeLabel: string;
}

// Coordonnées absolues par défaut dans l'espace SVG 1060 x 580
const DEFAULT_SITES_GEOMETRY: SiteCoords[] = [
  {
    id: "Bonaberi",
    name: "Bonabéri (Siège)",
    region: "Siège National",
    type: "hub",
    cx: 350,
    cy: 290,
    width: 236,
    height: 110,
    roleLabel: "Datacenter & Direction Générale",
    buildingTypeLabel: "Bâtiment Datacenter Siège",
  },
  {
    id: "Beach",
    name: "Beach (Cité de l'Auto)",
    region: "Littoral",
    type: "regional",
    cx: 140,
    cy: 450,
    width: 205,
    height: 98,
    roleLabel: "Concession Cité de l'Auto",
    buildingTypeLabel: "Showroom & Direction Régionale",
  },
  {
    id: "Bafoussam",
    name: "Bafoussam",
    region: "Ouest",
    type: "agency",
    cx: 140,
    cy: 130,
    width: 195,
    height: 95,
    roleLabel: "Concession Ouest",
    buildingTypeLabel: "Bâtiment Agence Régionale",
  },
  {
    id: "Yaounde",
    name: "Yaoundé",
    region: "Centre",
    type: "regional",
    cx: 620,
    cy: 380,
    width: 205,
    height: 98,
    roleLabel: "Direction Régionale Centre",
    buildingTypeLabel: "Bâtiment Direction & Showroom",
  },
  {
    id: "Bertoua",
    name: "Bertoua",
    region: "Est",
    type: "agency",
    cx: 900,
    cy: 450,
    width: 195,
    height: 95,
    roleLabel: "Concession Est",
    buildingTypeLabel: "Bâtiment Agence Régionale",
  },
  {
    id: "Ngaoundere",
    name: "Ngaoundéré",
    region: "Adamaoua",
    type: "agency",
    cx: 900,
    cy: 230,
    width: 195,
    height: 95,
    roleLabel: "Site Régional Adamaoua",
    buildingTypeLabel: "Bâtiment Agence Régionale",
  },
  {
    id: "Garoua",
    name: "Garoua",
    region: "Nord",
    type: "agency",
    cx: 620,
    cy: 90,
    width: 195,
    height: 95,
    roleLabel: "Concession Grand Nord",
    buildingTypeLabel: "Bâtiment Agence Régionale",
  },
];

/**
 * Icône vectorielle architecturale : Datacenter & Siège National (Bonabéri)
 */
function DatacenterBuildingIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 48 48" className={cn("size-10 shrink-0", className)} fill="none" xmlns="http://www.w3.org/2000/svg">
      {/* Mât Antenne Télécom & Ondes */}
      <path d="M24 2v10M20 5c2-2 6-2 8 0M18 8c3-3 9-3 12 0" stroke="#0ea5e9" strokeWidth="1.6" strokeLinecap="round" />
      <circle cx="24" cy="2" r="1.5" fill="#0ea5e9" className="animate-pulse" />

      {/* Tour Datacenter Principale */}
      <rect x="9" y="12" width="30" height="34" rx="2.5" fill="currentColor" fillOpacity="0.12" stroke="currentColor" strokeWidth="1.6" />
      <rect x="14" y="9" width="20" height="3" rx="1" fill="#0284c7" />

      {/* Baies Serveurs avec fenêtres illuminées */}
      <rect x="13" y="16" width="9" height="5" rx="1" fill="#0284c7" fillOpacity="0.4" stroke="#0284c7" strokeWidth="0.8" />
      <rect x="26" y="16" width="9" height="5" rx="1" fill="#0284c7" fillOpacity="0.4" stroke="#0284c7" strokeWidth="0.8" />
      <rect x="13" y="23" width="9" height="5" rx="1" fill="#0284c7" fillOpacity="0.4" stroke="#0284c7" strokeWidth="0.8" />
      <rect x="26" y="23" width="9" height="5" rx="1" fill="#0284c7" fillOpacity="0.4" stroke="#0284c7" strokeWidth="0.8" />
      <rect x="13" y="30" width="9" height="5" rx="1" fill="#0284c7" fillOpacity="0.4" stroke="#0284c7" strokeWidth="0.8" />
      <rect x="26" y="30" width="9" height="5" rx="1" fill="#0284c7" fillOpacity="0.4" stroke="#0284c7" strokeWidth="0.8" />

      {/* LEDs de monitoring actives */}
      <circle cx="15.5" cy="18.5" r="0.8" fill="#10b981" />
      <circle cx="15.5" cy="25.5" r="0.8" fill="#10b981" />
      <circle cx="15.5" cy="32.5" r="0.8" fill="#10b981" />
      <circle cx="28.5" cy="18.5" r="0.8" fill="#38bdf8" />
      <circle cx="28.5" cy="25.5" r="0.8" fill="#38bdf8" />
      <circle cx="28.5" cy="32.5" r="0.8" fill="#38bdf8" />

      {/* Entrée Sécurisée Datacenter */}
      <rect x="19" y="37" width="10" height="9" rx="1" fill="currentColor" fillOpacity="0.3" stroke="currentColor" strokeWidth="1" />
      <line x1="24" y1="37" x2="24" y2="46" stroke="currentColor" strokeWidth="0.8" />
    </svg>
  );
}

/**
 * Icône vectorielle architecturale : Bâtiment Direction Régionale & Showroom (Beach & Yaoundé)
 */
function RegionalBuildingIcon({ isBeach, className }: { isBeach?: boolean; className?: string }) {
  return (
    <svg viewBox="0 0 48 48" className={cn("size-9 shrink-0", className)} fill="none" xmlns="http://www.w3.org/2000/svg">
      {/* Bâtiment Concession Showroom */}
      <rect x="4" y="16" width="40" height="28" rx="2" fill="currentColor" fillOpacity="0.1" stroke="currentColor" strokeWidth="1.5" />
      {/* Fronton de façade CFAO */}
      <path d="M2 16h44l-3-4H5l-3 4z" fill={isBeach ? "#0ea5e9" : "#6366f1"} fillOpacity="0.3" stroke="currentColor" strokeWidth="1.2" />

      {/* Vitrine Showroom Cité de l'Auto */}
      <rect x="8" y="22" width="18" height="14" rx="1.5" fill={isBeach ? "#0284c7" : "#6366f1"} fillOpacity="0.25" stroke="currentColor" strokeWidth="0.9" />
      <line x1="17" y1="22" x2="17" y2="36" stroke="currentColor" strokeWidth="0.7" />
      <line x1="8" y1="29" x2="26" y2="29" stroke="currentColor" strokeWidth="0.7" />

      {/* Bureaux administratifs d'étage */}
      <rect x="29" y="22" width="11" height="5" rx="1" fill="currentColor" fillOpacity="0.2" />
      <rect x="29" y="29" width="11" height="5" rx="1" fill="currentColor" fillOpacity="0.2" />

      {/* Porte principale */}
      <rect x="18" y="37" width="12" height="7" rx="1" fill="currentColor" fillOpacity="0.3" stroke="currentColor" strokeWidth="1" />

      {/* Antenne locale */}
      <path d="M38 12v-5M36 9c1-1 3-1 4 0" stroke="#f59e0b" strokeWidth="1.2" strokeLinecap="round" />
    </svg>
  );
}

/**
 * Icône vectorielle architecturale : Bâtiment Agence Concession (Bafoussam, Bertoua, Garoua, Ngaoundéré)
 */
function AgencyBuildingIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 48 48" className={cn("size-8 shrink-0", className)} fill="none" xmlns="http://www.w3.org/2000/svg">
      {/* Bâtiment Agence Régionale */}
      <rect x="6" y="18" width="36" height="26" rx="2" fill="currentColor" fillOpacity="0.09" stroke="currentColor" strokeWidth="1.4" />
      {/* Auvent / Toiture moderne */}
      <path d="M4 18L24 10L44 18H4Z" fill="currentColor" fillOpacity="0.2" stroke="currentColor" strokeWidth="1.2" />

      {/* Baie vitrée concession */}
      <rect x="10" y="24" width="12" height="12" rx="1" fill="#0284c7" fillOpacity="0.2" stroke="currentColor" strokeWidth="0.8" />
      <line x1="16" y1="24" x2="16" y2="36" stroke="currentColor" strokeWidth="0.6" />

      {/* Bureaux latéraux */}
      <rect x="26" y="24" width="12" height="5" rx="1" fill="currentColor" fillOpacity="0.2" />
      <rect x="26" y="31" width="12" height="5" rx="1" fill="currentColor" fillOpacity="0.2" />

      {/* Entrée clients */}
      <rect x="20" y="37" width="8" height="7" rx="0.5" fill="currentColor" fillOpacity="0.3" stroke="currentColor" strokeWidth="0.8" />
    </svg>
  );
}

/**
 * Calcul exact du point d'intersection d'un rayon avec le rectangle de la carte bâtiment.
 * Garantit que les liaisons réseau débutent et finissent rigoureusement sur le contour des bâtiments.
 */
function getRectIntersection(
  cx: number,
  cy: number,
  w: number,
  h: number,
  targetX: number,
  targetY: number
): { x: number; y: number } {
  const dx = targetX - cx;
  const dy = targetY - cy;
  if (Math.abs(dx) < 0.001 && Math.abs(dy) < 0.001) return { x: cx, y: cy };
  const halfW = w / 2;
  const halfH = h / 2;
  const absDx = Math.abs(dx);
  const absDy = Math.abs(dy);

  const scaleX = absDx > 0 ? halfW / absDx : Infinity;
  const scaleY = absDy > 0 ? halfH / absDy : Infinity;
  const scale = Math.min(scaleX, scaleY);

  return {
    x: cx + dx * scale,
    y: cy + dy * scale,
  };
}

interface GlobalArchitectureMapProps {
  sites: SiteAgg[];
  summaryData?: MultisiteSummaryResponse;
}

export function GlobalArchitectureMap({ sites }: GlobalArchitectureMapProps) {
  const router = useRouter();
  const svgRef = useRef<SVGSVGElement>(null);

  const [hoveredSite, setHoveredSite] = useState<string | null>(null);
  const [selectedOperator, setSelectedOperator] = useState<"ALL" | "MTN" | "Orange">("ALL");

  // Positions personnalisées interactives (Drag & Drop de chaque bâtiment)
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

  const siteMap = useMemo(() => {
    const map = new Map<string, SiteAgg>();
    for (const s of sites) {
      map.set(s.site.toLowerCase(), s);
    }
    return map;
  }, [sites]);

  // Récupération des coordonnées actuelles d'un bâtiment
  const getNodePos = (id: string): { cx: number; cy: number; width: number; height: number; base: SiteCoords } => {
    const base = DEFAULT_SITES_GEOMETRY.find((s) => s.id === id) ?? DEFAULT_SITES_GEOMETRY[0];
    const custom = nodePositions[id];
    return {
      cx: custom ? custom.x : base.cx,
      cy: custom ? custom.y : base.cy,
      width: base.width,
      height: base.height,
      base,
    };
  };

  const hubPos = getNodePos("Bonaberi");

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

  // Drag du bâtiment
  const handleNodeMouseDown = (nodeId: string, e: React.MouseEvent) => {
    e.stopPropagation();
    const svgP = getSVGPoint(e.clientX, e.clientY);
    const pos = getNodePos(nodeId);
    const canvasX = (svgP.x - pan.x) / zoom;
    const canvasY = (svgP.y - pan.y) / zoom;
    setDraggingNode(nodeId);
    setDragOffset({ x: canvasX - pos.cx, y: canvasY - pos.cy });
    setHasDragged(false);
  };

  // Pan du canvas SVG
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

  // Zoom molette
  const handleWheel = (e: React.WheelEvent) => {
    e.preventDefault();
    const zoomFactor = e.deltaY < 0 ? 1.12 : 0.88;
    setZoom((z) => Math.min(2.5, Math.max(0.4, Number((z * zoomFactor).toFixed(2)))));
  };

  return (
    <div className="relative overflow-hidden rounded-2xl border border-border/80 bg-gradient-to-b from-card via-card/95 to-muted/20 shadow-sm select-none">
      {/* En-tête de la Cartographie Réseau Architecturale */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border/60 p-4 bg-muted/20">
        <div>
          <div className="flex items-center gap-2">
            <span className="flex size-2 rounded-full bg-emerald-500 animate-pulse" />
            <h2 className="text-base font-bold text-foreground tracking-tight flex items-center gap-2">
              <Building2 className="size-4 text-primary" />
              Architecture Multi-Sites & Interconnexion des Bâtiments
            </h2>
            <span className="rounded-full bg-primary/10 px-2.5 py-0.5 text-[11px] font-semibold text-primary">
              CFAO Mobility Cameroun
            </span>
          </div>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Topologie en étoile des concessions : Datacenter Siège Bonabéri relié aux bâtiments régionaux par conduits Dual-WAN (MTN & Orange).
          </p>
        </div>

        {/* Contrôles & Filtres */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Filtre Opérateur WAN */}
          <div className="flex items-center gap-1 rounded-lg border border-border bg-background p-1 text-xs">
            <span className="px-2 text-[11px] font-medium text-muted-foreground flex items-center gap-1">
              <Radio className="size-3" /> Conduits WAN :
            </span>
            {(["ALL", "MTN", "Orange"] as const).map((op) => (
              <button
                key={op}
                type="button"
                onClick={() => setSelectedOperator(op)}
                className={cn(
                  "rounded px-2.5 py-1 text-xs font-semibold transition-all cursor-pointer",
                  selectedOperator === op
                    ? op === "MTN"
                      ? "bg-sky-500 text-white shadow-xs"
                      : op === "Orange"
                      ? "bg-amber-600 text-white shadow-xs"
                      : "bg-primary text-primary-foreground shadow-xs"
                    : "text-muted-foreground hover:bg-muted"
                )}
              >
                {op === "ALL" ? "Tous (Dual-WAN)" : `Liaison ${op}`}
              </button>
            ))}
          </div>

          {/* Outils Zoom & Pan */}
          <div className="flex items-center gap-1 rounded-lg border border-border bg-background p-1 text-xs">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(2.5, Number((z + 0.15).toFixed(2))))}
              className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
              title="Zoom avant (+)"
            >
              <ZoomIn className="size-3.5" />
            </button>
            <span className="px-1 font-mono text-[11px] font-semibold text-muted-foreground min-w-[36px] text-center">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.4, Number((z - 0.15).toFixed(2))))}
              className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
              title="Zoom arrière (-)"
            >
              <ZoomOut className="size-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setZoom(1);
                setPan({ x: 0, y: 0 });
              }}
              className="rounded px-1.5 py-0.5 text-[10px] font-semibold text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
              title="Réinitialiser le zoom"
            >
              100%
            </button>
            {Object.keys(nodePositions).length > 0 && (
              <button
                type="button"
                onClick={() => setNodePositions({})}
                className="flex items-center gap-1 rounded bg-muted/60 px-2 py-0.5 text-[10px] font-semibold text-primary hover:bg-primary/10 cursor-pointer"
                title="Rétablir la disposition spatiale initiale"
              >
                <RotateCcw className="size-3" /> Réorganiser
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Surface Canvas SVG Interactive Unifiée (Coordonnées 100% synchronisées avec Drag & Drop) */}
      <div
        className={cn(
          "relative w-full overflow-hidden bg-grid-slate-100/[0.02]",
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
          viewBox="0 0 1060 580"
          className="w-full h-[540px] select-none"
          preserveAspectRatio="xMidYMid meet"
        >
          <defs>
            {/* Lueur pour le Hub Datacenter */}
            <radialGradient id="hubGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.25" />
              <stop offset="100%" stopColor="#3b82f6" stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* Groupe appliquant le Pan & Zoom */}
          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {/* Halo d'arrière-plan du Hub Datacenter Bonabéri */}
            <circle cx={hubPos.cx} cy={hubPos.cy} r="170" fill="url(#hubGlow)" pointerEvents="none" />

            {/* Tracé des liaisons WAN entre les Bâtiments (MTN en bleu cyan, Orange en ambre) */}
            {DEFAULT_SITES_GEOMETRY.filter((s) => s.id !== "Bonaberi").map((remoteBase) => {
              const remPos = getNodePos(remoteBase.id);
              const currentSiteData = siteMap.get(remoteBase.id.toLowerCase());
              const isHovered = hoveredSite === remoteBase.id || hoveredSite === "Bonaberi";

              // Calcul des points d'intersection géométriques rigoureux sur les façades des bâtiments
              const start = getRectIntersection(
                hubPos.cx,
                hubPos.cy,
                hubPos.width,
                hubPos.height,
                remPos.cx,
                remPos.cy
              );
              const end = getRectIntersection(
                remPos.cx,
                remPos.cy,
                remPos.width,
                remPos.height,
                hubPos.cx,
                hubPos.cy
              );

              // Vecteur perpendiculaire pour séparer proprement les deux conduits télécoms physiques
              const dx = end.x - start.x;
              const dy = end.y - start.y;
              const dist = Math.hypot(dx, dy) || 1;
              const gap = 6;
              const perpX = (-dy / dist) * gap;
              const perpY = (dx / dist) * gap;

              // Point de contrôle de courbure légère
              const midX = (start.x + end.x) / 2 + perpX * 1.5;
              const midY = (start.y + end.y) / 2 + perpY * 1.5;

              const pathMTN = `M ${start.x + perpX} ${start.y + perpY} Q ${midX + perpX} ${midY + perpY} ${end.x + perpX} ${end.y + perpY}`;
              const pathOrange = `M ${start.x - perpX} ${start.y - perpY} Q ${midX - perpX} ${midY - perpY} ${end.x - perpX} ${end.y - perpY}`;

              return (
                <g key={`links-${remoteBase.id}`} pointerEvents="none">
                  {/* Gaine de protection sous-terraine / conduit de télécommunication */}
                  <path
                    d={`M ${start.x} ${start.y} Q ${midX} ${midY} ${end.x} ${end.y}`}
                    fill="none"
                    stroke="#334155"
                    strokeWidth={14}
                    strokeOpacity={0.12}
                    strokeLinecap="round"
                  />

                  {/* Liaison Opérateur MTN (Bleu Cyan) */}
                  {(selectedOperator === "ALL" || selectedOperator === "MTN") && (
                    <>
                      <path
                        d={pathMTN}
                        fill="none"
                        stroke="#0284c7"
                        strokeWidth={isHovered ? 3.5 : 2.2}
                        strokeOpacity={isHovered ? 1 : 0.8}
                        strokeDasharray={currentSiteData?.wan.state === "down" ? "6,6" : undefined}
                        className="transition-all duration-200"
                      />
                      {currentSiteData?.wan.state !== "down" && (
                        <circle r={isHovered ? 3.5 : 2.5} fill="#38bdf8">
                          <animateMotion path={pathMTN} dur="4s" repeatCount="indefinite" />
                        </circle>
                      )}
                    </>
                  )}

                  {/* Liaison Opérateur Orange (Ambre) */}
                  {(selectedOperator === "ALL" || selectedOperator === "Orange") && (
                    <>
                      <path
                        d={pathOrange}
                        fill="none"
                        stroke="#f59e0b"
                        strokeWidth={isHovered ? 3.5 : 2.2}
                        strokeOpacity={isHovered ? 1 : 0.8}
                        strokeDasharray={currentSiteData?.wan.state === "down" ? "6,6" : undefined}
                        className="transition-all duration-200"
                      />
                      {currentSiteData?.wan.state !== "down" && (
                        <circle r={isHovered ? 3.5 : 2.5} fill="#fbbf24">
                          <animateMotion path={pathOrange} dur="4.5s" repeatCount="indefinite" />
                        </circle>
                      )}
                    </>
                  )}
                </g>
              );
            })}

            {/* Bâtiments interactifs des Sites (Intégrés avec Drag & Drop à la souris) */}
            {DEFAULT_SITES_GEOMETRY.map((base) => {
              const pos = getNodePos(base.id);
              const sData = siteMap.get(base.id.toLowerCase());
              const isHub = base.type === "hub";
              const isRegional = base.type === "regional";
              const isHovered = hoveredSite === base.id;
              const status = sData?.status ?? "unknown";

              const left = pos.cx - pos.width / 2;
              const top = pos.cy - pos.height / 2;

              return (
                <foreignObject
                  key={base.id}
                  x={left}
                  y={top}
                  width={pos.width}
                  height={pos.height}
                  className="overflow-visible"
                >
                  <div
                    onMouseDown={(e) => handleNodeMouseDown(base.id, e)}
                    onMouseEnter={() => setHoveredSite(base.id)}
                    onMouseLeave={() => setHoveredSite(null)}
                    onClick={() => {
                      if (!hasDragged) {
                        router.push(`/sites/${encodeURIComponent(base.id)}`);
                      }
                    }}
                    className={cn(
                      "group relative flex flex-col justify-between rounded-xl border p-2.5 text-left cursor-move transition-shadow duration-150 backdrop-blur-md select-none",
                      isHub
                        ? "bg-card/95 border-blue-500/80 shadow-md ring-2 ring-blue-500/20"
                        : "bg-card/90 border-border/80 shadow-sm hover:border-primary/80 hover:shadow-md",
                      isHovered && "ring-2 ring-primary/40 shadow-lg",
                      draggingNode === base.id && "ring-2 ring-primary shadow-xl scale-[1.02]"
                    )}
                    style={{ width: `${pos.width}px`, minHeight: `${pos.height}px` }}
                  >
                    {/* Partie Haute : Silhouette du Bâtiment & Métadonnées d'Agence */}
                    <div className="flex items-start gap-2.5">
                      {/* Dessin vectoriel du Bâtiment selon le type réseau */}
                      <div className="shrink-0 pt-0.5">
                        {isHub ? (
                          <DatacenterBuildingIcon className="text-blue-500" />
                        ) : isRegional ? (
                          <RegionalBuildingIcon isBeach={base.id === "Beach"} className="text-primary" />
                        ) : (
                          <AgencyBuildingIcon className="text-slate-600 dark:text-slate-300" />
                        )}
                      </div>

                      {/* Libellé & Statut */}
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-1">
                          <div className="flex items-center gap-1.5 truncate">
                            <span
                              className={cn(
                                "size-2 rounded-full shadow-xs shrink-0",
                                status === "ok"
                                  ? "bg-emerald-500 shadow-emerald-500/50"
                                  : status === "degraded"
                                  ? "bg-amber-500 shadow-amber-500/50"
                                  : status === "down"
                                  ? "bg-red-500 shadow-red-500/50 animate-pulse"
                                  : "bg-slate-400"
                              )}
                            />
                            <span className="text-[9px] font-bold uppercase tracking-wider text-muted-foreground truncate">
                              {base.region}
                            </span>
                          </div>

                          <span className="font-mono text-[9px] text-muted-foreground shrink-0">
                            {sData ? `${sData.devices} éq.` : "—"}
                          </span>
                        </div>

                        <div className="flex items-center justify-between gap-1 mt-0.5">
                          <h3 className="font-bold text-xs text-foreground truncate group-hover:text-primary transition-colors flex items-center gap-1">
                            {base.name}
                          </h3>
                          <ArrowUpRight className="size-3 text-muted-foreground opacity-0 group-hover:opacity-100 transition-opacity shrink-0" />
                        </div>
                        <p className="text-[9px] text-muted-foreground truncate">{base.roleLabel}</p>
                      </div>
                    </div>

                    {/* Partie Basse : Point de terminaison Dual-WAN & État de Service */}
                    <div className="flex items-center justify-between pt-1.5 border-t border-border/50 text-[10px] mt-1.5">
                      <div className="flex items-center gap-1.5 font-mono text-[9px]">
                        <span className="inline-flex items-center gap-0.5 text-sky-600 dark:text-sky-400 font-semibold">
                          <span className="size-1.5 rounded-full bg-sky-500" />
                          MTN
                        </span>
                        <span className="text-muted-foreground/60">·</span>
                        <span className="inline-flex items-center gap-0.5 text-amber-600 dark:text-amber-400 font-semibold">
                          <span className="size-1.5 rounded-full bg-amber-500" />
                          Orange
                        </span>
                      </div>

                      <span
                        className={cn(
                          "font-semibold text-[9px] px-1.5 py-0.2 rounded",
                          status === "ok"
                            ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                            : status === "degraded"
                            ? "bg-amber-500/10 text-amber-600 dark:text-amber-400"
                            : "bg-red-500/10 text-red-600 dark:text-red-400"
                        )}
                      >
                        {status === "ok" ? "Actif / Actif" : status === "degraded" ? "Dégradé" : "Hors service"}
                      </span>
                    </div>
                  </div>
                </foreignObject>
              );
            })}
          </g>
        </svg>
      </div>

      {/* Barre Inférieure Légende & Guide Ergonomique (Ne chevauche aucun bâtiment) */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border/60 bg-muted/20 px-4 py-2.5 text-xs">
        {/* Légende Dual-WAN Actif / Actif */}
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-semibold text-foreground flex items-center gap-1">
            <Radio className="size-3 text-primary" /> Conduits SD-WAN Télécom :
          </span>
          <span className="flex items-center gap-1.5 text-muted-foreground font-medium">
            <span className="size-2 rounded-full bg-sky-500" /> Liaison MTN (Opérateur A)
          </span>
          <span className="flex items-center gap-1.5 text-muted-foreground font-medium">
            <span className="size-2 rounded-full bg-amber-500" /> Liaison Orange (Opérateur B)
          </span>
        </div>

        {/* Indication Interaction */}
        <div className="hidden lg:flex items-center gap-2 text-[11px] text-muted-foreground">
          <Move className="size-3 text-primary" />
          <span>Glissez les bâtiments à la souris · Molette pour zoomer · Clic pour ouvrir la topologie L2/L3 du site</span>
        </div>

        {/* Légende Santé */}
        <div className="flex items-center gap-3 text-[11px]">
          <span className="text-muted-foreground">État de service :</span>
          <span className="flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
            <span className="size-2 rounded-full bg-emerald-500" /> Opérationnel
          </span>
          <span className="flex items-center gap-1 text-amber-600 dark:text-amber-400 font-medium">
            <span className="size-2 rounded-full bg-amber-500" /> Dégradé
          </span>
          <span className="flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
            <span className="size-2 rounded-full bg-red-500" /> En panne
          </span>
        </div>
      </div>
    </div>
  );
}
