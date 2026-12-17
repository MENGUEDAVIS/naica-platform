"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { RefreshCw, Loader2, Activity, Server, Radio, ArrowRight, AlertCircle, Network } from "lucide-react";
import { apiGet, type FluxResponse, type FluxIdentity } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";
import { PathTraceView } from "./path-trace-view";
import { NetflowIntel } from "./netflow-intel";

const RANGES: [number, string][] = [[1, "1 h"], [6, "6 h"], [24, "24 h"], [168, "7 j"]];

function fmtBytes(v: number): string {
  if (!v) return "0 o";
  const u = ["o", "Ko", "Mo", "Go", "To"];
  const i = Math.min(u.length - 1, Math.floor(Math.log(v) / Math.log(1024)));
  return `${(v / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
}

function typeStyle(t: string | null): string {
  switch (t) {
    case "Point d'accès": return "border-sky-500/20 bg-sky-500/10 text-sky-500";
    case "Caméra": return "border-purple-500/20 bg-purple-500/10 text-purple-500";
    case "Copieur/Imprimante": return "border-amber-500/20 bg-amber-500/10 text-amber-500";
    case "Téléphone IP": return "border-teal-500/20 bg-teal-500/10 text-teal-500";
    case "Serveur": case "Server": return "border-emerald-500/20 bg-emerald-500/10 text-emerald-500";
    case "Poste": return "border-blue-500/20 bg-blue-500/10 text-blue-500";
    default: return "border-border bg-muted text-muted-foreground";
  }
}

// Identité d'un hôte : nom + type + « trace » jusqu'au switch · port (via IPAM)
function Ident({ h }: { h: FluxIdentity }) {
  return (
    <div className="leading-tight">
      <div className="flex items-center gap-1.5">
        {h.device ? (
          <Link href={`/device/${encodeURIComponent(h.device)}`} className="font-medium hover:underline">{h.name}</Link>
        ) : (
          <span className={cn("font-medium", !h.known && "font-mono text-muted-foreground")}>{h.name}</span>
        )}
        {h.type && <span className={cn("rounded border px-1 py-0 text-[9px]", typeStyle(h.type))}>{h.type}</span>}
      </div>
      <div className="font-mono text-[10px] text-muted-foreground">
        {h.ip}
        {h.device && <> · {h.device}{h.port ? ` · ${h.port}` : ""}</>}
        {h.site && !h.device && <> · {h.site}</>}
      </div>
    </div>
  );
}

// Barre de magnitude (une seule série → pas de légende ; valeur en texte à droite)
function Bar({ value, max, label, color = "bg-indigo-500" }: { value: number; max: number; label: string; color?: string }) {
  const pct = max > 0 ? Math.max(2, Math.round((value / max) * 100)) : 0;
  return (
    <div className="flex items-center gap-2">
      <div className="h-2 flex-1 overflow-hidden rounded-full bg-muted">
        <div className={cn("h-full rounded-full", color)} style={{ width: `${pct}%` }} />
      </div>
      <span className="w-16 shrink-0 text-right text-xs tabular-nums text-muted-foreground">{label}</span>
    </div>
  );
}

export function FluxContent() {
  const [activeTab, setActiveTab] = useState<"trace" | "netflow" | "ipfix">("trace");
  const [data, setData] = useState<FluxResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [hours, setHours] = useState(24);
  const [loading, setLoading] = useState(false);

  const load = useCallback((h: number) => {
    setLoading(true);
    apiGet<FluxResponse>(`/api/v1/flux?hours=${h}`, { fresh: true })
      .then(setData)
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(hours); }, [hours, load]);

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full max-w-6xl space-y-4">
        {/* Navigation des sous-onglets Chemins & Flux */}
        <div className="flex flex-wrap items-center justify-between border-b pb-3 gap-2">
          <div className="flex items-center gap-2">
            <button
              onClick={() => setActiveTab("trace")}
              className={cn(
                "flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors",
                activeTab === "trace" ? "bg-primary text-primary-foreground shadow-sm" : "bg-card border hover:bg-muted text-muted-foreground"
              )}
            >
              <Network className="size-3.5" /> Tracé de chemin
            </button>
            <button
              onClick={() => setActiveTab("netflow")}
              className={cn(
                "flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors",
                activeTab === "netflow" ? "bg-primary text-primary-foreground shadow-sm" : "bg-card border hover:bg-muted text-muted-foreground"
              )}
            >
              <Activity className="size-3.5" /> Analyse des débits NetFlow
            </button>
            <button
              onClick={() => setActiveTab("ipfix")}
              className={cn(
                "flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors",
                activeTab === "ipfix" ? "bg-primary text-primary-foreground shadow-sm" : "bg-card border hover:bg-muted text-muted-foreground"
              )}
            >
              <Radio className="size-3.5" /> Compatibilité NetFlow/IPFIX &amp; Top Talkers
            </button>
          </div>
        </div>

        {activeTab === "trace" ? (
          <PathTraceView />
        ) : activeTab === "ipfix" ? (
          <NetflowIntel />
        ) : error ? (
          <ErrorBox error={error} />
        ) : !data ? (
          <Loading />
        ) : (
          <NetFlowView data={data} hours={hours} setHours={setHours} load={load} loading={loading} />
        )}
      </div>
    </div>
  );
}

function NetFlowView({
  data,
  hours,
  setHours,
  load,
  loading,
}: {
  data: FluxResponse;
  hours: number;
  setHours: (h: number) => void;
  load: (h: number) => void;
  loading: boolean;
}) {
  const { summary, collector } = data;
  const noData = summary.records === 0;
  const maxSite = Math.max(1, ...data.sites.map((s) => s.bytes));
  const maxApp = Math.max(1, ...data.top_apps.map((a) => a.bytes));
  const maxTalk = Math.max(1, ...data.top_talkers.map((t) => t.bytes));

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1">
          {RANGES.map(([h, lbl]) => (
            <button
              key={h}
              onClick={() => setHours(h)}
              className={cn(
                "rounded-md border px-2.5 py-1 text-xs",
                hours === h ? "border-primary bg-primary text-primary-foreground" : "border-border bg-card text-muted-foreground hover:bg-muted"
              )}
            >
              {lbl}
            </button>
          ))}
        </div>
        <span className="text-xs text-muted-foreground">
          Analyse NetFlow · dernière donnée : {summary.last_seen ?? "—"}
        </span>
        <Button size="sm" variant="outline" className="ml-auto" onClick={() => load(hours)} disabled={loading}>
          {loading ? <Loader2 className="size-4 animate-spin" /> : <RefreshCw className="size-4" />}
          Rafraîchir
        </Button>
      </div>

      {/* Bandeau d'activation si NetFlow inactif / sans donnée */}
      {(!collector.enabled || noData) && (
        <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 text-sm">
          <AlertCircle className="mt-0.5 size-5 shrink-0 text-amber-500" />
          <div className="space-y-1">
            <p className="font-medium">
              {collector.enabled
                ? collector.running ? "En attente de flux NetFlow…" : "Collecteur NetFlow non démarré"
                : "Analyse de flux (NetFlow) désactivée"}
            </p>
            <p className="text-muted-foreground">
              Pour tracer les pics de bande passante (qui consomme, quelle appli, quel site), activez l&apos;export
              NetFlow vers NAICA :
            </p>
            <ul className="ml-4 list-disc text-xs text-muted-foreground">
              <li>Config NAICA : <code>flows.enabled: true</code> (Paramètres) — port d&apos;écoute {collector.listen_port}/UDP.</li>
              <li>Sur chaque routeur/switch L3 (Cisco) : <code className="font-mono">ip flow-export destination &lt;ip-naica&gt; {collector.listen_port}</code> + <code className="font-mono">ip flow-export version 9</code>, et <code className="font-mono">ip flow ingress/egress</code> sur les interfaces WAN.</li>
            </ul>
          </div>
        </div>
      )}

      {/* Synthèse */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat icon={<Activity className="size-4 text-indigo-500" />} n={fmtBytes(summary.bytes)} l="volume total" />
        <Stat icon={<Server className="size-4 text-emerald-500" />} n={String(summary.talkers)} l="émetteurs" />
        <Stat icon={<Radio className="size-4 text-sky-500" />} n={String(summary.exporters)} l="exportateurs" />
        <Stat icon={<Activity className="size-4 text-muted-foreground" />} n={String(summary.records)} l="conversations" />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Sites qui consomment le plus */}
        <Card title="Sites qui consomment le plus">
          {data.sites.length === 0 ? <Empty /> : (
            <div className="space-y-2">
              {data.sites.map((s) => (
                <div key={s.site} className="space-y-1">
                  <div className="flex justify-between text-xs">
                    <span className="font-medium">{s.site}</span>
                    <span className="text-muted-foreground">{s.exporters} exportateur(s)</span>
                  </div>
                  <Bar value={s.bytes} max={maxSite} label={fmtBytes(s.bytes)} color="bg-indigo-500" />
                </div>
              ))}
            </div>
          )}
        </Card>

        {/* Applications */}
        <Card title="Applications (services) les plus consommatrices">
          {data.top_apps.length === 0 ? <Empty /> : (
            <div className="space-y-2">
              {data.top_apps.map((a) => (
                <div key={a.app} className="space-y-1">
                  <div className="flex justify-between text-xs">
                    <span className="font-medium">{a.app}</span>
                    <span className="text-muted-foreground">{a.flows} flux</span>
                  </div>
                  <Bar value={a.bytes} max={maxApp} label={fmtBytes(a.bytes)} color="bg-emerald-500" />
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Top talkers : QUI consomme + trace jusqu'au switch · port */}
      <Card title="Top émetteurs — qui consomme (nom, type, point d'attache)">
        {data.top_talkers.length === 0 ? <Empty /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted-foreground">
                  <th className="pb-2">Équipement / endpoint</th>
                  <th className="pb-2">Volume</th>
                  <th className="hidden pb-2 sm:table-cell">Part</th>
                </tr>
              </thead>
              <tbody>
                {data.top_talkers.map((t, i) => (
                  <tr key={t.ip + i} className="border-b border-border/50">
                    <td className="py-1.5"><Ident h={t} /></td>
                    <td className="py-1.5 tabular-nums">{fmtBytes(t.bytes)}<span className="ml-1 text-[10px] text-muted-foreground">{t.flows} flux</span></td>
                    <td className="hidden w-40 py-1.5 sm:table-cell"><Bar value={t.bytes} max={maxTalk} label={`${Math.round((t.bytes / maxTalk) * 100)}%`} color="bg-sky-500" /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Conversations : source -> destination : application */}
      <Card title="Conversations les plus volumineuses (source → destination · service)">
        {data.conversations.length === 0 ? <Empty /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted-foreground">
                  <th className="pb-2">Source</th>
                  <th className="pb-2"></th>
                  <th className="pb-2">Destination</th>
                  <th className="pb-2">Service</th>
                  <th className="pb-2">Volume</th>
                </tr>
              </thead>
              <tbody>
                {data.conversations.map((c, i) => (
                  <tr key={i} className="border-b border-border/50 align-top">
                    <td className="py-1.5"><Ident h={c.src} /></td>
                    <td className="py-1.5 text-muted-foreground"><ArrowRight className="size-3.5" /></td>
                    <td className="py-1.5"><Ident h={c.dst} /></td>
                    <td className="py-1.5"><span className="rounded border border-border bg-muted px-1.5 py-0.5 text-[11px]">{c.app}</span></td>
                    <td className="py-1.5 tabular-nums">{fmtBytes(c.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <h3 className="mb-3 text-sm font-medium">{title}</h3>
      {children}
    </div>
  );
}
function Stat({ icon, n, l }: { icon: React.ReactNode; n: string; l: string }) {
  return (
    <div className="flex items-center gap-3 rounded-xl border border-border bg-card p-3">
      {icon}
      <div>
        <p className="text-lg font-medium tabular-nums">{n}</p>
        <p className="text-[11px] text-muted-foreground">{l}</p>
      </div>
    </div>
  );
}
function Empty() {
  return <p className="py-6 text-center text-xs text-muted-foreground">Aucune donnée sur la période.</p>;
}
