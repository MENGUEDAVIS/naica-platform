"use client";

import { useMemo, useState } from "react";
import type { PortData } from "@/lib/api";
import { cn } from "@/lib/utils";

type Jack = PortData & { idx: number; num: number };

const CW = 35,
  JW = 28,
  JH = 22,
  ROWH = 44,
  TOP = 40;

const isSfp = (p: PortData) =>
  /SFP|Base-?[LSZE]X|Base-?X|Fiber/i.test(p.type || "") ||
  /^(Te|Tw|Fo|Hu)/.test(p.port_short || "");

const ledColor = (s: string) =>
  (({ connected: "#3dff7a", disabled: "#ffb020", "err-disabled": "#ff4545", monitoring: "#c08aff" } as Record<string, string>)[s] ||
    "#343b44");

export function SwitchFaceplate({
  ports,
  model,
  hostname,
  osVersion,
  identityLabel,
}: {
  ports: PortData[];
  model?: string;
  hostname?: string;
  osVersion?: string;
  identityLabel?: string;
}) {
  const [sel, setSel] = useState<number | null>(null);

  const layout = useMemo(() => {
    const groups: Record<string, Jack[]> = {};
    ports.forEach((p, i) => {
      const m = (p.port_short || p.port).match(/^(.*?)(\d+)$/);
      const grp = m ? m[1].replace(/\/$/, "") : p.port_short || p.port;
      const num = m ? parseInt(m[2]) : 0;
      (groups[grp] ??= []).push({ ...p, idx: i, num });
    });

    let x = 104;
    const jacks: { p: Jack; x: number; y: number }[] = [];
    const labels: { grp: string; x: number }[] = [];
    Object.keys(groups)
      .sort()
      .forEach((grp) => {
        const gp = groups[grp].sort((a, b) => a.num - b.num);
        const twoRows = gp.length > 4;
        const cols = twoRows ? Math.ceil(gp.length / 2) : gp.length;
        labels.push({ grp, x: x + 1 });
        gp.forEach((p, i) => {
          const col = twoRows ? Math.floor(i / 2) : i;
          const row = twoRows ? i % 2 : 0;
          jacks.push({ p, x: x + col * CW, y: TOP + row * ROWH });
        });
        x += cols * CW + 26;
      });
    const W = x + 18;
    const H = TOP + 2 * ROWH + 12;
    return { jacks, labels, W, H };
  }, [ports]);

  if (ports.length === 0)
    return (
      <div className="rounded-xl border border-border bg-card p-6 text-sm text-muted-foreground">
        Aucune donnée d&apos;interface collectée (lancez une collecte).
      </div>
    );

  const { jacks, labels, W, H } = layout;
  const hasErr = ports.some((p) => p.status === "err-disabled");
  const cleanModel = (model || "").trim();
  const modelLooksBad = !cleanModel || /^cisco ios/i.test(cleanModel);
  const faceplateModel = modelLooksBad
    ? (identityLabel || osVersion ? `IOS ${osVersion ?? ""}`.trim() : hostname || "Switch")
    : cleanModel;
  const brand = modelLooksBad ? "Cisco" : (cleanModel.split(/[\s(]/)[0] || "Cisco");
  const subLabel = osVersion ? `IOS ${osVersion}` : hostname || "";
  const selPort = sel !== null ? ports[sel] : null;

  return (
    <div className="space-y-3">
      <div className="rounded-xl border border-border bg-card p-4">
        <div className="mb-3 flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
          <span className="flex items-center gap-1.5"><Dot c="#3dff7a" /> connecté</span>
          <span className="flex items-center gap-1.5"><Dot c="#ffb020" /> désactivé</span>
          <span className="flex items-center gap-1.5"><Dot c="#ff4545" /> err-disabled</span>
          <span className="flex items-center gap-1.5"><Dot c="#343b44" /> inactif</span>
          <span>contour <span style={{ color: "#4fc3f7" }}>bleu</span> = trunk · 🔒 uplink protégé</span>
          <span className="ml-auto">Cliquez un port pour le détail</span>
        </div>

        <div className="overflow-x-auto rounded-lg bg-zinc-950 p-2">
          <svg viewBox={`0 0 ${W} ${H}`} style={{ minWidth: W * 0.9, width: "100%" }} xmlns="http://www.w3.org/2000/svg">
            <defs>
              <linearGradient id="fpChassis" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" stopColor="#4d545f" />
                <stop offset=".1" stopColor="#353c46" />
                <stop offset=".85" stopColor="#23272e" />
                <stop offset="1" stopColor="#181b20" />
              </linearGradient>
              <filter id="fpGlow" x="-60%" y="-60%" width="220%" height="220%">
                <feGaussianBlur stdDeviation="1.8" result="b" />
                <feMerge>
                  <feMergeNode in="b" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {/* Oreilles de rack */}
            <rect x={0} y={H / 2 - 24} width={7} height={48} rx={2} fill="#262b32" />
            <rect x={W - 7} y={H / 2 - 24} width={7} height={48} rx={2} fill="#262b32" />
            {/* Châssis */}
            <rect x={6} y={5} width={W - 12} height={H - 10} rx={7} fill="url(#fpChassis)" stroke="#0d1014" strokeWidth={2} />
            {[[17, 14], [W - 17, 14], [17, H - 14], [W - 17, H - 14]].map(([sx, sy], i) => (
              <g key={i}>
                <circle cx={sx} cy={sy} r={3.2} fill="#1a1e25" stroke="#3c434d" strokeWidth={1} />
                <line x1={sx - 1.8} y1={sy - 1.8} x2={sx + 1.8} y2={sy + 1.8} stroke="#555e6a" strokeWidth={1} />
              </g>
            ))}
            {Array.from({ length: 6 }, (_, i) => (
              <line key={i} x1={W - 36 + i * 4} y1={H / 2 - 16} x2={W - 36 + i * 4} y2={H / 2 + 16} stroke="#161a20" strokeWidth={2} />
            ))}
            {/* Marque + LEDs système */}
            <text x={20} y={TOP + 4} fontSize={12} fontWeight="bold" fill="#aeb8c4" fontFamily="Arial">{brand}</text>
            <text x={20} y={TOP + 16} fontSize={7} fill="#5d6672" fontFamily="monospace">{faceplateModel}</text>
            {subLabel && subLabel !== faceplateModel && (
              <text x={20} y={TOP + 26} fontSize={6.5} fill="#4a5562" fontFamily="monospace">{subLabel}</text>
            )}
            <circle cx={24} cy={TOP + 32} r={3} fill="#3dff7a" filter="url(#fpGlow)" />
            <text x={32} y={TOP + 35} fontSize={7} fill="#7e8896" fontFamily="monospace">SYST</text>
            <circle cx={24} cy={TOP + 46} r={3} fill={hasErr ? "#ff4545" : "#3a4048"} />
            <text x={32} y={TOP + 49} fontSize={7} fill="#7e8896" fontFamily="monospace">STAT</text>

            {labels.map((l) => (
              <text key={l.grp} x={l.x} y={TOP - 12} fontSize={8.5} fill="#7e8896" fontFamily="monospace" fontWeight="bold">
                {l.grp}
              </text>
            ))}

            {jacks.map(({ p, x, y }) => (
              <Jack key={p.idx} p={p} x={x} y={y} selected={sel === p.idx} onClick={() => setSel(p.idx)} />
            ))}
          </svg>
        </div>
      </div>

      {selPort && <PortPanel p={selPort} />}
    </div>
  );
}

function Jack({ p, x, y, selected, onClick }: { p: Jack; x: number; y: number; selected: boolean; onClick: () => void }) {
  const led = ledColor(p.status);
  const on = p.status === "connected";
  const err = p.status === "err-disabled";
  const stroke = selected ? "#ffffff" : p.trunk ? "#4fc3f7" : "#0a0c10";
  const tip =
    `${p.port} — ${p.status}` +
    (p.destination ? `\n→ ${p.destination}` : "") +
    (p.name && p.name !== "—" ? `\n${p.name}` : "") +
    (p.protected ? `\n🔒 ${p.protected}` : "");

  return (
    <g onClick={onClick} style={{ cursor: "pointer" }}>
      <title>{tip}</title>
      <rect x={x + 5} y={y - 6} width={JW - 10} height={3.6} rx={1.8} fill={led} filter={on || err ? "url(#fpGlow)" : undefined} />
      {isSfp(p) ? (
        <>
          <rect x={x} y={y + 3} width={JW} height={JH - 6} rx={1.5} fill="#0c0f13" stroke={stroke} strokeWidth={selected ? 1.8 : 1.2} />
          <rect x={x + 2.5} y={y + 6} width={JW - 5} height={JH - 12} fill="#1a2027" />
          <line x1={x + 5} y1={y + JH - 6} x2={x + JW - 5} y2={y + JH - 6} stroke="#3d8bfd" strokeWidth={1.6} />
        </>
      ) : (
        <>
          <rect x={x} y={y} width={JW} height={JH} rx={2} fill="#0c0f13" stroke={stroke} strokeWidth={selected ? 1.8 : 1.2} />
          <rect x={x + 4} y={y + 3.5} width={JW - 8} height={JH - 11} rx={1} fill="#222932" />
          <rect x={x + JW / 2 - 5} y={y + JH - 8.5} width={10} height={5.5} fill="#222932" />
          <rect x={x + 6} y={y + 4.5} width={JW - 12} height={2} fill="#c9a227" opacity={0.55} />
        </>
      )}
      <text x={x + JW / 2} y={y + JH + 9.5} textAnchor="middle" fontSize={7} fill="#8b95a1" fontFamily="monospace">
        {p.num}
      </text>
      {p.protected && <text x={x + JW - 3} y={y + 2} fontSize={8} textAnchor="middle">🔒</text>}
    </g>
  );
}

function PortPanel({ p }: { p: PortData }) {
  const badge =
    p.status === "connected"
      ? "bg-emerald-500/10 text-emerald-500 border-emerald-500/20"
      : p.status === "err-disabled" || p.status === "disabled"
        ? "bg-red-500/10 text-red-500 border-red-500/20"
        : "bg-muted text-muted-foreground border-border";
  const rows: [string, string][] = [
    ["Description", p.name && p.name !== "—" ? p.name : p.dest_desc || "—"],
    ["Mène vers", p.destination || "inconnu (aucune MAC apprise, pas de voisin CDP)"],
    ["Détail", p.dest_detail || "—"],
    ["VLAN", p.vlan || "—"],
    ["Duplex / Vitesse", p.duplex || "—"],
    ["Type", p.type || "—"],
    ["MACs apprises", String(p.mac_count || 0)],
  ];
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <h4 className="font-mono font-semibold">{p.port}</h4>
        <span className={cn("rounded-md border px-1.5 py-0.5 text-[11px]", badge)}>{p.status}</span>
        {p.trunk && <span className="rounded-md border border-blue-500/20 bg-blue-500/10 px-1.5 py-0.5 text-[11px] text-blue-500">trunk</span>}
        {p.protected && <span className="rounded-md border border-amber-500/20 bg-amber-500/10 px-1.5 py-0.5 text-[11px] text-amber-500">🔒 {p.protected}</span>}
      </div>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-1 text-xs sm:grid-cols-2">
        {rows.map(([k, v]) => (
          <div key={k}>
            <dt className="inline text-muted-foreground">{k} : </dt>
            <dd className="inline font-medium">{v}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function Dot({ c }: { c: string }) {
  return <span className="inline-block size-2.5 rounded-full" style={{ background: c }} />;
}
