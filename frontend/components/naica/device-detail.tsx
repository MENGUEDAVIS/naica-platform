"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Network, FileCode2, TerminalSquare, ShieldCheck, Activity, ExternalLink, Sparkles, Route, AlertTriangle, Play, Loader2, Radio } from "lucide-react";
import { apiGet, apiPost, hasRole, pingDevice, type DeviceDetail, type DeviceFinding, type DeviceEvaluation, type LlmAnalysisContent } from "@/lib/api";
import { useApiGet } from "@/hooks/use-api";
import { getAccess } from "@/lib/api";
import { deviceSheetMode } from "@/lib/access";
import { StateBadge, GovernanceBadge } from "./compliance/bits";
import { formatDeviceIdentity } from "@/lib/format-device";
import { toast } from "@/lib/toast";
import { Button } from "@/components/ui/button";
import { ScorePill, SeverityBadge, Loading, ErrorBox, DeviceStatusBadge } from "./bits";
import { SwitchFaceplate } from "./switch-faceplate";
import { DeviceConsole } from "./device-console";
import { DeviceMetricsTab } from "./device-metrics";
import { cn } from "@/lib/utils";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

type Tab = "reseau" | "routage" | "trafic" | "config" | "console" | "conformite";

const TABS: { id: Tab; label: string; icon: typeof Network }[] = [
  { id: "reseau", label: "Réseau", icon: Network },
  { id: "routage", label: "Routage", icon: Route },
  { id: "trafic", label: "Trafic", icon: Activity },
  { id: "config", label: "Configuration", icon: FileCode2 },
  { id: "console", label: "Console / Édition", icon: TerminalSquare },
  { id: "conformite", label: "Conformité", icon: ShieldCheck },
];

export function DeviceDetailContent({ hostname }: { hostname: string }) {
  const [data, setData] = useState<DeviceDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>(() => {
    if (typeof window === "undefined") return "reseau";
    const q = new URLSearchParams(window.location.search).get("tab") as Tab | null;
    return q && TABS.some((t) => t.id === q) ? q : "reseau";
  });
  const [collecting, setCollecting] = useState(false);
  const [pinging, setPinging] = useState(false);
  // Composant chargé côté navigateur uniquement (ssr: false) : la lecture des droits au rendu est sûre.
  const readOnly = deviceSheetMode(getAccess()) === "preuve";
  const canOp = hasRole("operator") && !readOnly;
  const tabs = readOnly ? TABS.filter((t) => t.id !== "console") : TABS;

  function selectTab(next: Tab) {
    setTab(next);
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      url.searchParams.set("tab", next);
      window.history.replaceState(null, "", url.pathname + url.search);
    }
  }

  useEffect(() => {
    apiGet<DeviceDetail>(`/api/v1/device/${hostname}`).then(setData).catch((e) => setError(String(e)));
  }, [hostname]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const d = data.device;
  const vlans = data.vlans ?? [];
  const cdpNeighbors = data.cdp_neighbors ?? [];
  const lldpNeighbors = data.lldp_neighbors ?? [];
  const findings = data.findings ?? [];
  const cves = data.cves ?? [];
  const ports = data.ports ?? [];
  const routing = data.routing ?? {
    is_l3: false,
    no_default_route: false,
    blackholes: [],
    static_routes: [],
    table: { gateway_of_last_resort: null, routes: [], counts: {}, has_default: false, total: 0 },
    ospf: null,
    bgp: null,
  };
  const safeData = { ...data, vlans, cdp_neighbors: cdpNeighbors, lldp_neighbors: lldpNeighbors, findings, cves, ports, routing };
  const identity = formatDeviceIdentity(d.model, d.os_version, d.identity_label);

  async function handlePing() {
    setPinging(true);
    try {
      const res = await pingDevice(hostname);
      if (res.ok) {
        if (res.is_online) {
          toast.success(
            "Ping réussi",
            `${res.hostname} (${res.ip ?? ""}) est EN LIGNE · ${res.latency_ms ?? "?"} ms`
          );
        } else {
          toast.error(
            "Ping échoué",
            `${res.hostname} (${res.ip ?? ""}) ne répond pas (HORS LIGNE)`
          );
        }
        apiGet<DeviceDetail>(`/api/v1/device/${hostname}`).then(setData).catch(() => {});
      } else {
        toast.error("Erreur ping", res.error ?? "Échec du ping");
      }
    } catch (e) {
      toast.error("Erreur ping", String(e));
    } finally {
      setPinging(false);
    }
  }

  async function collectDevice(direct = false) {
    setCollecting(true);
    try {
      const res = await apiPost<{ ok: boolean; message: string }>("/api/v1/collections/trigger", {
        device: hostname,
        direct,
      });
      if (res.ok) {
        toast.info("Collecte lancee", res.message);
      } else {
        toast.error("Collecte impossible", res.message);
      }
    } catch (e) {
      toast.error("Erreur collecte", String(e));
    } finally {
      setCollecting(false);
    }
  }

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        {/* En-tête équipement */}
        <div className="rounded-xl border border-border bg-card p-4">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-lg font-semibold">{d.hostname}</h2>
                <DeviceStatusBadge
                  isOnline={d.is_online}
                  isReachable={d.reachable}
                  status={d.status}
                  freshness={d.freshness}
                  ageSeconds={d.observation_age_seconds}
                  pingLatency={d.ping_latency_ms}
                />
              </div>
              <p className="mt-1 text-sm text-muted-foreground">
                {d.ip} · {d.site} · {d.role} · {identity}
              </p>
            </div>
            <div className="flex flex-col items-end gap-2">
              <div className="flex gap-2">
                {!readOnly && (
                  <Button size="sm" variant="outline" onClick={handlePing} disabled={pinging}>
                    {pinging ? <Loader2 className="size-4 animate-spin" /> : <Radio className="size-4" />}
                    Pinger
                  </Button>
                )}
                {canOp && (
                  <Button size="sm" variant="outline" onClick={() => collectDevice(false)} disabled={collecting}>
                    {collecting ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />}
                    Collecter
                  </Button>
                )}
              </div>
            <div className="text-right">
              <p className="text-xs text-muted-foreground">Score de conformité</p>
              <p className="text-2xl font-medium">
                <ScorePill score={d.score} />
              </p>
            </div>
            </div>
          </div>
        </div>

        {readOnly && (
          <p role="note" className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-xs">
            Fiche consultée comme preuve, en lecture seule. Configuration collectée le {data.config?.collected_at ?? "— (jamais collectée)"}. Source : configuration relevée sur l&apos;équipement.
          </p>
        )}

        {/* Onglets */}
        <div className="flex flex-wrap gap-1 border-b border-border">
          {tabs.map((t) => (
            <button
              key={t.id}
              onClick={() => selectTab(t.id)}
              className={cn(
                "flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm transition-colors",
                tab === t.id
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              )}
            >
              <t.icon className="size-4" />
              {t.label}
            </button>
          ))}
        </div>

        {tab === "reseau" && <ReseauTab data={safeData} />}
        {tab === "routage" && <RoutageTab data={safeData} />}
        {tab === "trafic" && <DeviceMetricsTab hostname={d.hostname} />}
        {tab === "config" && <ConfigTab data={safeData} />}
        {tab === "console" && !readOnly && <DeviceConsole hostname={hostname} />}
        {tab === "conformite" && <ConformiteTab data={safeData} />}
      </div>
    </div>
  );
}

function ServiceDot({ status }: { status: "on" | "off" | "warn" }) {
  const c = status === "on" ? "bg-emerald-500" : status === "warn" ? "bg-amber-500" : "bg-zinc-500/40";
  return <span className={cn("inline-block size-2.5 rounded-full", c)} />;
}

function ReseauTab({ data }: { data: DeviceDetail }) {
  const vlans = data.vlans ?? [];
  const cdpNeighbors = data.cdp_neighbors ?? [];
  const lldpNeighbors = data.lldp_neighbors ?? [];
  const ports = data.ports ?? [];
  const services = data.services ?? [];
  const d = data.device;

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-border bg-muted/40 p-3 text-xs text-muted-foreground">
        <p className="font-medium text-foreground">Voisinage et ports (comment ca marche)</p>
        <ul className="mt-1 list-inside list-disc space-y-0.5">
          <li>Collecte Telnet : <code className="text-[10px]">show cdp neighbors</code>, <code className="text-[10px]">show lldp neighbors detail</code>, tables MAC/ARP.</li>
          <li>Chaque port affiche sa destination via CDP (voisin L2) ou MAC apprise (heuristique d&apos;attachement).</li>
          <li>La cartographie globale (/sites) reconstruit le graphe en croisant tous les CDP de la flotte.</li>
          <li>Le ping WAN (page Meteo WAN) teste chaque agence depuis le serveur NAICA — distinct du Telnet equipement.</li>
        </ul>
      </div>
      <SwitchFaceplate
        ports={ports}
        model={d.model ?? undefined}
        hostname={d.hostname}
        osVersion={d.os_version ?? undefined}
        identityLabel={d.identity_label}
      />

      {/* Protocoles & services */}
      {services.length > 0 && (
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border px-4 py-3 text-sm font-medium">Protocoles &amp; services de gestion</div>
          <div className="grid grid-cols-1 gap-px bg-border sm:grid-cols-2 lg:grid-cols-3">
            {services.map((s) => (
              <div key={s.name} className="flex items-center gap-3 bg-card px-4 py-2.5">
                <ServiceDot status={s.status} />
                <div className="flex-1">
                  <div className="flex items-center gap-1.5">
                    <span className="text-sm font-medium">{s.name}</span>
                    {s.port !== null && (
                      <span className="rounded bg-muted px-1 py-0.5 text-[10px] tabular-nums text-muted-foreground">
                        :{s.port}
                      </span>
                    )}
                  </div>
                  <p className={cn("text-xs", s.status === "warn" ? "text-amber-500" : "text-muted-foreground")}>
                    {s.detail}
                  </p>
                </div>
                <span className="text-[11px] uppercase text-muted-foreground">
                  {s.status === "on" ? "actif" : s.status === "warn" ? "à risque" : "inactif"}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* VLANs → ports */}
      <div className="rounded-xl border border-border bg-card">
        <div className="border-b border-border px-4 py-3 text-sm font-medium">
          VLANs ({vlans.length}) · STP : {data.stp_mode || "—"}
        </div>
        <div className="max-h-96 overflow-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-16">VLAN</TableHead>
                <TableHead>Nom</TableHead>
                <TableHead>Statut</TableHead>
                <TableHead>Ports rattachés</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {vlans.map((v, i) => {
                const ports = String(v.ports ?? "").trim();
                return (
                  <TableRow key={i}>
                    <TableCell className="tabular-nums font-medium">{String(v.id ?? "—")}</TableCell>
                    <TableCell>{String(v.name ?? "—")}</TableCell>
                    <TableCell className="text-muted-foreground">{String(v.status ?? "—")}</TableCell>
                    <TableCell>
                      {ports ? (
                        <div className="flex flex-wrap gap-1">
                          {ports.split(/,\s*/).map((p) => (
                            <span key={p} className="rounded border border-border bg-muted px-1 py-0.5 font-mono text-[10px] text-muted-foreground">
                              {p}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      </div>

      {/* Voisins CDP */}
      <div className="rounded-xl border border-border bg-card">
        <div className="border-b border-border px-4 py-3 text-sm font-medium">
          Voisins CDP ({cdpNeighbors.length})
        </div>
        <div className="max-h-72 overflow-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Voisin</TableHead>
                <TableHead>Port local</TableHead>
                <TableHead>Port distant</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {cdpNeighbors.map((c, i) => (
                <TableRow key={i}>
                  <TableCell className="font-medium">
                    {String(c.device ?? c.device_id ?? "—")}
                    <span className="ml-1 text-xs text-muted-foreground">{String(c.platform ?? "")}</span>
                  </TableCell>
                  <TableCell className="text-muted-foreground">{String(c.local_port ?? "—")}</TableCell>
                  <TableCell className="text-muted-foreground">{String(c.remote_port ?? "—")}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </div>

      {/* Voisins LLDP (LLDP-MED : AP, téléphones, imprimantes) */}
      {lldpNeighbors.length > 0 && (
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border px-4 py-3 text-sm font-medium">
            Voisins LLDP ({lldpNeighbors.length})
          </div>
          <div className="max-h-72 overflow-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Port local</TableHead>
                  <TableHead>Voisin</TableHead>
                  <TableHead>Type / capacités</TableHead>
                  <TableHead>Modèle</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {lldpNeighbors.map((n, i) => (
                  <TableRow key={i}>
                    <TableCell className="font-mono text-muted-foreground">{n.local_port || "—"}</TableCell>
                    <TableCell className="font-medium">
                      {n.system_name || "—"}
                      {n.mgmt_ip && <span className="ml-1 text-xs text-muted-foreground">{n.mgmt_ip}</span>}
                    </TableCell>
                    <TableCell className="text-muted-foreground">{(n.capabilities ?? []).join(", ") || "—"}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">{n.system_desc || "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </div>
      )}
    </div>
  );
}

function DiffView({ diff }: { diff: NonNullable<DeviceDetail["diff"]> }) {
  let sections: string[] = [];
  try {
    sections = JSON.parse(diff.affected_sections || "[]");
  } catch {
    sections = [];
  }
  const lines = (diff.diff_text || "").split("\n");
  return (
    <div className="rounded-xl border border-border bg-card">
      <div className="flex flex-wrap items-center gap-2 border-b border-border px-4 py-3">
        <span className="text-sm font-medium">Dernier changement détecté</span>
        <span className="text-xs text-muted-foreground">{diff.detected_at}</span>
        {sections.map((s) => (
          <span key={s} className="rounded bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">
            {s}
          </span>
        ))}
      </div>
      <pre className="max-h-[45vh] overflow-auto bg-zinc-950 p-3 font-mono text-[11px] leading-relaxed">
        {lines.map((l, i) => {
          const add = l.startsWith("+") && !l.startsWith("+++");
          const del = l.startsWith("-") && !l.startsWith("---");
          const hunk = l.startsWith("@@");
          const cls = add
            ? "bg-emerald-500/10 text-emerald-300"
            : del
              ? "bg-red-500/10 text-red-300"
              : hunk
                ? "text-blue-400"
                : "text-zinc-400";
          return (
            <div key={i} className={cls}>
              {l || " "}
            </div>
          );
        })}
      </pre>
    </div>
  );
}

function RoutageTab({ data }: { data: DeviceDetail }) {
  const r = data.routing ?? {
    is_l3: false,
    no_default_route: false,
    blackholes: [],
    static_routes: [],
    table: { gateway_of_last_resort: null, routes: [], counts: {}, has_default: false, total: 0 },
    ospf: null,
    bgp: null,
  };
  const t = r.table ?? { gateway_of_last_resort: null, routes: [], counts: {}, has_default: false, total: 0 };
  const blackholes = r.blackholes ?? [];
  const staticRoutes = r.static_routes ?? [];
  return (
    <div className="space-y-4">
      {!r.is_l3 && (
        <div className="rounded-xl border border-border bg-card p-4 text-sm text-muted-foreground">
          Équipement de niveau 2 (commutation) — aucun routage L3 configuré.
        </div>
      )}
      {r.no_default_route && (
        <div className="flex items-center gap-2 rounded-xl border border-red-500/20 bg-red-500/10 p-3 text-sm text-red-500">
          <AlertTriangle className="size-4" /> Aucune route par défaut sur un équipement L3 — risque d&apos;isolement / blackhole.
        </div>
      )}
      {blackholes.length > 0 && (
        <div className="flex items-center gap-2 rounded-xl border border-amber-500/20 bg-amber-500/10 p-3 text-sm text-amber-700 dark:text-amber-400">
          <AlertTriangle className="size-4" /> {blackholes.length} route(s) statique(s) vers Null0 (blackhole).
        </div>
      )}

      {/* Protocoles */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-border bg-card p-4">
          <h4 className="mb-2 text-sm font-medium">OSPF</h4>
          {r.ospf ? (
            <div className="text-xs text-muted-foreground">
              <p>Process {r.ospf.process}{r.ospf.router_id ? ` · RID ${r.ospf.router_id}` : ""}</p>
              <p className="mt-1">{(r.ospf.networks ?? []).length} réseau(x) annoncé(s)</p>
            </div>
          ) : <p className="text-xs text-muted-foreground">Non configuré</p>}
        </div>
        <div className="rounded-xl border border-border bg-card p-4">
          <h4 className="mb-2 text-sm font-medium">BGP</h4>
          {r.bgp ? (
            <div className="text-xs text-muted-foreground">
              <p>AS {r.bgp.asn}</p>
              <p className="mt-1">{(r.bgp.neighbors ?? []).length} voisin(s)</p>
              {(r.bgp.neighbors ?? []).slice(0, 4).map((n) => (
                <p key={n.ip} className="font-mono">{n.ip} → AS {n.remote_as}</p>
              ))}
            </div>
          ) : <p className="text-xs text-muted-foreground">Non configuré</p>}
        </div>
        <div className="rounded-xl border border-border bg-card p-4">
          <h4 className="mb-2 text-sm font-medium">Route par défaut</h4>
          <p className="text-xs text-muted-foreground">
            {t.gateway_of_last_resort ? (
              <>Passerelle : <span className="font-mono text-foreground">{t.gateway_of_last_resort}</span></>
            ) : t.has_default ? "Présente" : "Absente"}
          </p>
          <p className="mt-1 text-xs text-muted-foreground">{t.total ?? 0} routes · {Object.entries(t.counts ?? {}).map(([k, v]) => `${v} ${k}`).join(", ") || "—"}</p>
        </div>
      </div>

      {/* Table de routage */}
      {(t.routes ?? []).length > 0 && (
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border px-4 py-3 text-sm font-medium">Table de routage ({t.total})</div>
          <div className="max-h-[45vh] overflow-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Proto</TableHead>
                  <TableHead>Réseau</TableHead>
                  <TableHead>Via</TableHead>
                  <TableHead>Interface</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(t.routes ?? []).map((rt, i) => (
                  <TableRow key={i}>
                    <TableCell>
                      <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] uppercase text-muted-foreground">{rt.proto}</span>
                    </TableCell>
                    <TableCell className="font-mono">{rt.network}{rt.default ? " (défaut)" : ""}</TableCell>
                    <TableCell className="font-mono text-muted-foreground">{rt.via ?? "—"}</TableCell>
                    <TableCell className="text-muted-foreground">{rt.iface ?? "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </div>
      )}

      {/* Routes statiques */}
      {staticRoutes.length > 0 && (
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border px-4 py-3 text-sm font-medium">Routes statiques ({staticRoutes.length})</div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Réseau</TableHead>
                <TableHead>Masque</TableHead>
                <TableHead>Prochain saut</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {staticRoutes.map((s, i) => (
                <TableRow key={i} className={s.next_hop.toLowerCase().startsWith("null") ? "text-amber-700 dark:text-amber-400" : ""}>
                  <TableCell className="font-mono">{s.network}{s.default ? " (défaut)" : ""}</TableCell>
                  <TableCell className="font-mono text-muted-foreground">{s.mask}</TableCell>
                  <TableCell className="font-mono">{s.next_hop}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}

function ConfigTab({ data }: { data: DeviceDetail }) {
  if (!data.config)
    return (
      <div className="rounded-xl border border-border bg-card p-6 text-sm text-muted-foreground">
        Aucune configuration collectée pour cet équipement.
      </div>
    );
  return (
    <div className="space-y-3">
      {data.diff && <DiffView diff={data.diff} />}
      <div className="rounded-xl border border-border bg-card">
        <div className="border-b border-border px-4 py-3 text-sm font-medium">
          Configuration courante
          <span className="ml-2 text-xs font-normal text-muted-foreground">
            collectée le {data.config.collected_at ?? "—"}
          </span>
        </div>
        <pre className="max-h-[55vh] overflow-auto bg-zinc-950 p-4 font-mono text-[11px] leading-relaxed text-zinc-100">
          {data.config.running_config || "(vide)"}
        </pre>
      </div>
    </div>
  );
}

function parseLlm(raw?: string | null): LlmAnalysisContent | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as LlmAnalysisContent;
  } catch {
    return null;
  }
}

function FindingCard({ f }: { f: DeviceFinding }) {
  const llm = parseLlm(f.llm_context);
  return (
    <div className="rounded-lg border border-border bg-card p-3">
      <div className="mb-1 flex flex-wrap items-center gap-2">
        <SeverityBadge severity={f.severity} />
        <span className="text-sm font-medium">{f.rule_name}</span>
        <a
          href={f.reference_url || "https://www.cisecurity.org/benchmark/cisco"}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1 rounded-md border border-border bg-muted px-1.5 py-0.5 text-[10px] font-mono text-muted-foreground hover:bg-accent"
          title={f.reference_label || "Référence normative"}
        >
          {f.rule_id} <ExternalLink className="size-3" />
        </a>
      </div>
      {f.reference_label && (
        <p className="mb-2 text-[11px] text-muted-foreground">Réf. : {f.reference_label}</p>
      )}
      {f.description && <p className="mb-2 text-xs text-muted-foreground">{f.description}</p>}

      {f.remediation_cmd && (
        <div className="mb-2">
          <p className="mb-1 text-[11px] font-medium text-muted-foreground">Commande de remédiation</p>
          <pre className="overflow-x-auto rounded-md border border-border bg-zinc-950 p-2 font-mono text-[11px] leading-relaxed text-emerald-300">
            {f.remediation_cmd}
          </pre>
        </div>
      )}

      {llm && (llm.summary || llm.priority_action) && (
        <div className="rounded-md border border-blue-500/20 bg-blue-500/5 p-2">
          <p className="mb-1 flex items-center gap-1 text-[11px] font-medium text-blue-500">
            <Sparkles className="size-3" /> Analyse IA
          </p>
          {llm.summary && <p className="text-xs text-muted-foreground">{llm.summary}</p>}
          {llm.priority_action && (
            <p className="mt-1 text-xs">
              <span className="font-medium">Action prioritaire :</span>{" "}
              <span className="text-muted-foreground">{llm.priority_action}</span>
            </p>
          )}
          {llm.additional_risks && llm.additional_risks.length > 0 && (
            <ul className="mt-1 list-inside list-disc text-xs text-muted-foreground">
              {llm.additional_risks.slice(0, 4).map((r, i) => (
                <li key={i}>{typeof r === "string" ? r : r.risk}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

function ConformiteTab({ data }: { data: DeviceDetail }) {
  const findings = data.findings ?? [];
  const cves = data.cves ?? [];

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <div className="space-y-2">
        <h3 className="px-1 text-sm font-medium">Non-conformités ({findings.length})</h3>
        <div className="max-h-[65vh] space-y-2 overflow-auto pr-1">
          {findings.length === 0 && (
            <p className="rounded-lg border border-border bg-card p-4 text-sm text-muted-foreground">
              Aucune non-conformité active.
            </p>
          )}
          {findings.map((f) => (
            <FindingCard key={f.id} f={f} />
          ))}
        </div>
      </div>

      <DeviceEvaluations hostname={data.device.hostname} />
      <div className="space-y-2">
        <h3 className="px-1 text-sm font-medium">Vulnérabilités ({cves.length})</h3>
        <div className="rounded-xl border border-border bg-card">
          <div className="max-h-[65vh] overflow-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>CVE</TableHead>
                  <TableHead>Version</TableHead>
                  <TableHead className="text-right">CVSS</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {cves.map((c) => {
                  const url = c.advisory_url || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.cve_id)}`;
                  return (
                    <TableRow key={c.id}>
                      <TableCell className="font-medium">
                        <a href={url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 hover:underline">
                          {c.cve_id}
                          <ExternalLink className="size-3 text-muted-foreground" />
                        </a>
                      </TableCell>
                      <TableCell className="text-muted-foreground">{c.ios_version ?? "—"}</TableCell>
                      <TableCell className="text-right tabular-nums">{c.cvss_score}</TableCell>
                    </TableRow>
                  );
                })}
                {cves.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={3} className="py-6 text-center text-sm text-muted-foreground">
                      Aucune CVE active.
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        </div>
      </div>
    </div>
  );
}


/** États d'évaluation par politique (PASS / FAIL / INCONNU / sans objet / erreur) avec la preuve examinée. */
function DeviceEvaluations({ hostname }: { hostname: string }) {
  const { data } = useApiGet<{ evaluations: DeviceEvaluation[] }>(`/api/v1/compliance/devices/${encodeURIComponent(hostname)}`);
  if (!data || data.evaluations.length === 0) return null;
  return (
    <div className="space-y-2 lg:col-span-2">
      <h3 className="px-1 text-sm font-medium">Politiques évaluées ({data.evaluations.length})</h3>
      <div className="rounded-xl border border-border bg-card">
        <ul className="divide-y divide-border/50 text-xs">
          {data.evaluations.map((e) => (
            <li key={e.policy_id} className="px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <StateBadge state={e.state} />
                <GovernanceBadge status={e.governance_status} />
                <Link href={`/conformite/policy/${encodeURIComponent(e.policy_id)}`} className="font-medium hover:underline">{e.title}</Link>
                <span className="font-mono text-[10px] text-muted-foreground">{e.policy_id} · évaluateur v{e.evaluator_version}</span>
              </div>
              <p className="mt-0.5 text-muted-foreground">{e.reason}</p>
              {e.evidence.map((ev, i) => <p key={i} className="font-mono text-[10.5px] text-muted-foreground">↳ {ev.kind} ({ev.collected_at ?? "date inconnue"}){ev.excerpt[0] ? ` : ${ev.excerpt[0]}` : ""}</p>)}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
