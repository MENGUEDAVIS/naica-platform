"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Clock,
  ExternalLink,
  GitCompare,
  HelpCircle,
  Layers,
  Network,
  Radio,
  RefreshCw,
  Server,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { apiGet, apiPost } from "@/lib/api";
import { cn } from "@/lib/utils";

interface HopEvidence {
  state: string;
  source: string;
  confidence: number;
  detail: string;
}

interface Hop {
  hop_number: number;
  device_name: string;
  device_role: string;
  ingress_interface: string;
  egress_interface: string;
  encapsulation: string;
  status: string;
  confidence: number;
  site?: string;
  evidence: HopEvidence;
}

interface PathTraceResult {
  src_ip: string;
  dst_ip: string;
  src_endpoint?: { ip: string; site: string; switch?: string; port?: string; vlan?: string; status: string };
  dst_endpoint?: { ip: string; site: string; switch?: string; port?: string; vlan?: string; status: string };
  path_type: string;
  status: string;
  confidence: number;
  total_hops: number;
  hops: Hop[];
  message?: string;
  golden_rule_compliance?: boolean;
}

interface LiveTraceHop {
  hop_number: number;
  ip: string | null;
  rtts_ms: number[];
  avg_rtt_ms: number | null;
  loss_pct: number;
  timed_out: boolean;
  raw_line: string;
  device_id: number | null;
  hostname: string | null;
  site: string | null;
  role: string | null;
  vendor: string | null;
  model: string | null;
  known_in_naica: boolean;
  proof_state: "MEASURED" | "UNKNOWN";
  note: string | null;
}

interface LiveTraceModelComparison {
  src_ip_used?: string | null;
  modeled_status?: string | null;
  modeled_hops_count: number;
  matching_devices: string[];
  unexpected_live_hops: string[];
  missing_modeled_devices: string[];
  summary: string;
}

interface LiveTraceResult {
  dst: string;
  reached: boolean;
  probe_origin: {
    mode: "local" | "device";
    label: string;
    device_id: number | null;
    hostname: string | null;
    ip: string | null;
    site: string | null;
  };
  command: string;
  duration_ms: number;
  max_hops: number;
  timeout_ms: number;
  total_hops: number;
  responding_hops: number;
  silent_hops: number;
  proof_badge: string;
  hops: LiveTraceHop[];
  model_comparison: LiveTraceModelComparison | null;
  raw_output?: string;
  warnings?: string[];
}

interface DeviceOption {
  id: number;
  hostname: string;
  ip: string;
  site?: string;
  role?: string;
}

const PRESETS = [
  { label: "HQ → Site distant (Inter-site SD-WAN / IPsec)", src: "192.0.2.10", dst: "198.51.100.254" },
  { label: "Site local (Intra-site L2)", src: "192.0.2.1", dst: "192.0.2.2" },
  { label: "Agence → Datacenter", src: "203.0.113.10", dst: "198.51.100.12" },
];

type TraceMode = "live" | "model";

export function PathTraceView() {
  const [mode, setMode] = useState<TraceMode>("live");

  // --- État Sonde temps réel ---
  const [liveDst, setLiveDst] = useState("198.51.100.254");
  const [maxHops, setMaxHops] = useState(15);
  const [sourceDeviceId, setSourceDeviceId] = useState<string>("");
  const [compareWithModel, setCompareWithModel] = useState(true);
  const [devices, setDevices] = useState<DeviceOption[]>([]);
  const [liveLoading, setLiveLoading] = useState(false);
  const [liveResult, setLiveResult] = useState<LiveTraceResult | null>(null);
  const [liveError, setLiveError] = useState<string | null>(null);

  // --- État Modèle topologique (L2/L3) ---
  const [srcIp, setSrcIp] = useState("192.0.2.10");
  const [dstIp, setDstIp] = useState("198.51.100.254");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<PathTraceResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiGet<{ items?: DeviceOption[] }>("/api/v1/devices")
      .then((res) => {
        if (!active) return;
        const list = Array.isArray(res?.items) ? res.items : [];
        setDevices(
          list
            .filter((d) => typeof d.id === "number" && d.hostname)
            .sort((a, b) => a.hostname.localeCompare(b.hostname))
        );
      })
      .catch(() => {
        if (active) setDevices([]);
      });
    return () => {
      active = false;
    };
  }, []);

  async function runLiveProbe() {
    const trimmed = liveDst.trim();
    if (!trimmed) return;
    setLiveLoading(true);
    setLiveError(null);
    try {
      const payload = {
        dst: trimmed,
        max_hops: Math.max(1, Math.min(30, Number(maxHops) || 15)),
        timeout_ms: 1000,
        source_device_id: sourceDeviceId ? Number(sourceDeviceId) : null,
        compare_with_model: compareWithModel,
      };
      const res = await apiPost<LiveTraceResult>("/api/v1/topology/live-trace", payload);
      setLiveResult(res);
    } catch (e) {
      setLiveError(e instanceof Error ? e.message : String(e));
    } finally {
      setLiveLoading(false);
    }
  }

  async function runTrace(src = srcIp, dst = dstIp) {
    if (!src.trim() || !dst.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiGet<PathTraceResult>(
        `/api/v1/topology/path-trace?src=${encodeURIComponent(src.trim())}&dst=${encodeURIComponent(dst.trim())}`
      );
      setResult(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-5">
      {/* Sélecteur 2 modes */}
      <div className="inline-flex flex-wrap items-center gap-1 rounded-xl border bg-muted/40 p-1">
        <button
          type="button"
          onClick={() => setMode("live")}
          className={cn(
            "inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition-all",
            mode === "live"
              ? "bg-card text-foreground shadow-sm border border-border/60"
              : "text-muted-foreground hover:text-foreground"
          )}
        >
          <Radio className="size-3.5 text-emerald-500" />
          Sonde temps réel (paquet réseau)
        </button>
        <button
          type="button"
          onClick={() => setMode("model")}
          className={cn(
            "inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition-all",
            mode === "model"
              ? "bg-card text-foreground shadow-sm border border-border/60"
              : "text-muted-foreground hover:text-foreground"
          )}
        >
          <Layers className="size-3.5 text-indigo-500" />
          Modèle topologique (L2/L3)
        </button>
      </div>

      {/* ================================================================= */}
      {/* MODE 1 : SONDE TEMPS RÉEL (PAQUET RÉSEAU)                         */}
      {/* ================================================================= */}
      {mode === "live" && (
        <div className="space-y-5">
          <div className="rounded-xl border bg-card p-4 shadow-sm space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-foreground">
                  Sonde paquet temps réel (Traceroute enrichi NAICA)
                </h3>
                <p className="text-xs text-muted-foreground">
                  Envoie de vrais paquets sonde depuis le serveur NAICA ou un équipement réseau (lecture seule),
                  corrèle chaque saut avec l&apos;inventaire et détecte les divergences avec le modèle.
                </p>
              </div>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 dark:text-emerald-400">
                <Activity className="size-3" />
                Mesuré en direct (paquet sonde)
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-3 items-end">
              <div className="lg:col-span-4 space-y-1">
                <label className="text-xs font-medium text-muted-foreground">
                  Destination (IP ou nom d&apos;hôte)
                </label>
                <input
                  type="text"
                  value={liveDst}
                  onChange={(e) => setLiveDst(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") runLiveProbe();
                  }}
                  placeholder="ex: 198.51.100.254 ou core-hq.local"
                  className="w-full rounded-md border bg-background px-3 py-2 text-sm font-mono outline-none focus:ring-1 focus:ring-primary"
                />
              </div>

              <div className="lg:col-span-4 space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Origine de la sonde</label>
                <select
                  value={sourceDeviceId}
                  onChange={(e) => setSourceDeviceId(e.target.value)}
                  className="w-full rounded-md border bg-background px-3 py-2 text-sm outline-none focus:ring-1 focus:ring-primary"
                >
                  <option value="">Serveur NAICA (local)</option>
                  {devices.map((d) => (
                    <option key={d.id} value={String(d.id)}>
                      {d.hostname} ({d.ip}){d.site ? ` — ${d.site}` : ""}
                    </option>
                  ))}
                </select>
              </div>

              <div className="lg:col-span-2 space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Max sauts</label>
                <input
                  type="number"
                  min={1}
                  max={30}
                  value={maxHops}
                  onChange={(e) => setMaxHops(Number(e.target.value))}
                  className="w-full rounded-md border bg-background px-3 py-2 text-sm font-mono outline-none focus:ring-1 focus:ring-primary"
                />
              </div>

              <div className="lg:col-span-2">
                <button
                  type="button"
                  onClick={runLiveProbe}
                  disabled={liveLoading}
                  className="w-full flex items-center justify-center gap-1.5 rounded-md bg-primary hover:bg-primary/90 text-primary-foreground font-medium px-4 py-2 text-sm transition-colors disabled:opacity-50"
                >
                  {liveLoading ? <RefreshCw className="size-4 animate-spin" /> : <Radio className="size-4" />}
                  Envoyer la sonde
                </button>
              </div>
            </div>

            <label className="inline-flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
              <input
                type="checkbox"
                checked={compareWithModel}
                onChange={(e) => setCompareWithModel(e.target.checked)}
                className="rounded border-border"
              />
              Comparer automatiquement avec le chemin modélisé NAICA (L2/L3/SD-WAN)
            </label>
          </div>

          {liveError && (
            <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-600 dark:text-red-400">
              {liveError}
            </div>
          )}

          {liveResult && (
            <div className="space-y-4">
              {/* Bannière de synthèse */}
              <div className="rounded-xl border bg-card p-4 shadow-sm flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                  <div
                    className={cn(
                      "size-10 rounded-full flex items-center justify-center shrink-0",
                      liveResult.reached
                        ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                        : "bg-amber-500/10 text-amber-600 dark:text-amber-400"
                    )}
                  >
                    {liveResult.reached ? <CheckCircle2 className="size-5" /> : <XCircle className="size-5" />}
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-sm text-foreground">
                        {liveResult.reached ? "Destination atteinte" : "Destination non atteinte"}
                      </span>
                      <span className="font-mono text-xs text-muted-foreground">→ {liveResult.dst}</span>
                      <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-400">
                        {liveResult.proof_badge || "Mesuré en direct (paquet sonde)"}
                      </span>
                    </div>
                    <p className="text-xs text-muted-foreground mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span className="inline-flex items-center gap-1">
                        <Server className="size-3" />
                        Origine : <strong className="text-foreground">{liveResult.probe_origin.label}</strong>
                      </span>
                      <span className="inline-flex items-center gap-1">
                        <Clock className="size-3" />
                        Durée : <strong className="text-foreground">{liveResult.duration_ms} ms</strong>
                      </span>
                      <span>
                        Sauts : <strong className="text-foreground">{liveResult.total_hops}</strong> (
                        {liveResult.responding_hops} répondant(s), {liveResult.silent_hops} silencieux)
                      </span>
                    </p>
                  </div>
                </div>
              </div>

              {/* Carte de comparaison / divergence avec le modèle NAICA */}
              {liveResult.model_comparison && (
                <div className="rounded-xl border border-indigo-500/30 bg-indigo-500/5 p-4 space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-indigo-700 dark:text-indigo-300">
                    <GitCompare className="size-4" />
                    Comparaison Sonde temps réel vs Modèle topologique NAICA
                  </div>
                  <p className="text-xs text-foreground">{liveResult.model_comparison.summary}</p>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-xs">
                    <div className="rounded-lg border bg-card/80 p-2.5">
                      <div className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400 mb-1">
                        Concordants ({liveResult.model_comparison.matching_devices.length})
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        {liveResult.model_comparison.matching_devices.length > 0
                          ? liveResult.model_comparison.matching_devices.join(", ")
                          : "Aucun"}
                      </div>
                    </div>
                    <div className="rounded-lg border bg-card/80 p-2.5">
                      <div className="text-[11px] font-medium text-amber-600 dark:text-amber-400 mb-1">
                        Sauts live hors modèle ({liveResult.model_comparison.unexpected_live_hops.length})
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        {liveResult.model_comparison.unexpected_live_hops.length > 0
                          ? liveResult.model_comparison.unexpected_live_hops.join(", ")
                          : "Aucun"}
                      </div>
                    </div>
                    <div className="rounded-lg border bg-card/80 p-2.5">
                      <div className="text-[11px] font-medium text-muted-foreground mb-1">
                        Modélisés non observés ({liveResult.model_comparison.missing_modeled_devices.length})
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        {liveResult.model_comparison.missing_modeled_devices.length > 0
                          ? liveResult.model_comparison.missing_modeled_devices.join(", ")
                          : "Aucun"}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* Timeline saut par saut */}
              <div className="space-y-3">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground px-1">
                  Timeline Saut par Saut ({liveResult.hops.length} sauts)
                </h4>

                <div className="space-y-2">
                  {liveResult.hops.map((hop) => (
                    <div
                      key={`${hop.hop_number}-${hop.ip ?? "silent"}`}
                      className={cn(
                        "rounded-xl border p-3.5 shadow-sm transition-all",
                        hop.timed_out
                          ? "border-border/60 bg-muted/20"
                          : hop.known_in_naica
                          ? "border-emerald-500/25 bg-card hover:border-emerald-500/50"
                          : "bg-card hover:border-primary/40"
                      )}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="flex items-start gap-3">
                          <span
                            className={cn(
                              "size-7 rounded-full flex items-center justify-center text-xs font-bold shrink-0",
                              hop.timed_out
                                ? "bg-muted text-muted-foreground"
                                : hop.known_in_naica
                                ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                                : "bg-sky-500/15 text-sky-700 dark:text-sky-400"
                            )}
                          >
                            {hop.hop_number}
                          </span>

                          <div className="space-y-1">
                            {hop.timed_out ? (
                              <>
                                <div className="flex items-center gap-2">
                                  <span className="font-semibold text-sm text-muted-foreground">
                                    Saut silencieux (* * *)
                                  </span>
                                  <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold bg-muted text-muted-foreground">
                                    UNKNOWN
                                  </span>
                                </div>
                                <p className="text-xs text-muted-foreground flex items-center gap-1.5">
                                  <HelpCircle className="size-3.5 shrink-0" />
                                  {hop.note ||
                                    "Saut silencieux (ICMP Time Exceeded filtré ou équipement muet — pas forcément en panne)"}
                                </p>
                              </>
                            ) : (
                              <>
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-mono font-bold text-sm text-foreground">{hop.ip}</span>
                                  <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold bg-emerald-500/10 text-emerald-700 dark:text-emerald-400">
                                    MEASURED
                                  </span>
                                  {hop.known_in_naica && hop.hostname ? (
                                    <Link
                                      href={`/device/${encodeURIComponent(hop.hostname)}`}
                                      className="inline-flex items-center gap-1 rounded-md border border-primary/30 bg-primary/10 px-2 py-0.5 text-xs font-semibold text-primary hover:bg-primary/20 transition-colors"
                                    >
                                      {hop.hostname}
                                      <ExternalLink className="size-3" />
                                    </Link>
                                  ) : (
                                    <span className="rounded border bg-muted/40 px-2 py-0.5 text-[11px] text-muted-foreground">
                                      Équipement hors inventaire NAICA
                                    </span>
                                  )}
                                </div>

                                {hop.known_in_naica && (
                                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                                    {hop.site && <span>Site : <strong className="text-foreground">{hop.site}</strong></span>}
                                    {hop.role && <span>· Rôle : <strong className="text-foreground">{hop.role}</strong></span>}
                                    {hop.vendor && <span>· {hop.vendor}</span>}
                                    {hop.model && <span className="font-mono text-[11px]">({hop.model})</span>}
                                  </div>
                                )}
                              </>
                            )}
                          </div>
                        </div>

                        {/* Métriques RTT & Perte */}
                        <div className="flex flex-col items-end gap-1 text-xs">
                          {!hop.timed_out && (
                            <span className="font-mono font-semibold text-foreground">
                              {hop.avg_rtt_ms !== null ? `${hop.avg_rtt_ms} ms` : "—"}
                            </span>
                          )}
                          <span
                            className={cn(
                              "rounded-full px-2 py-0.5 text-[10px] font-semibold",
                              hop.loss_pct === 0
                                ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                                : hop.loss_pct < 100
                                ? "bg-amber-500/10 text-amber-700 dark:text-amber-400"
                                : "bg-muted text-muted-foreground"
                            )}
                          >
                            Perte : {hop.loss_pct}%
                          </span>
                          {hop.rtts_ms.length > 0 && (
                            <span className="text-[10px] font-mono text-muted-foreground">
                              RTT : {hop.rtts_ms.map((v) => `${v}ms`).join(" / ")}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* MODE 2 : MODÈLE TOPOLOGIQUE (L2/L3) — EXISTANT PRÉSERVÉ 100%      */}
      {/* ================================================================= */}
      {mode === "model" && (
        <div className="space-y-5">
          {/* Formulaire de recherche et presets */}
          <div className="rounded-xl border bg-card p-4 shadow-sm space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-foreground">Calculateur de Cheminement Dynamique</h3>
                <p className="text-xs text-muted-foreground">
                  Traversée saut par saut L2 (VLAN / LACP), L3, passerelles FortiGate et tunnels IPsec SD-WAN.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-muted-foreground mr-1">Exemples :</span>
                {PRESETS.map((p) => (
                  <button
                    key={p.label}
                    onClick={() => {
                      setSrcIp(p.src);
                      setDstIp(p.dst);
                      runTrace(p.src, p.dst);
                    }}
                    className="rounded-md border bg-muted/40 hover:bg-muted px-2 py-1 text-[11px] font-medium text-muted-foreground hover:text-foreground transition-colors"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 items-end">
              <div className="lg:col-span-2 space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Adresse IP Source</label>
                <input
                  type="text"
                  value={srcIp}
                  onChange={(e) => setSrcIp(e.target.value)}
                  placeholder="ex: 192.0.2.10"
                  className="w-full rounded-md border bg-background px-3 py-2 text-sm font-mono outline-none focus:ring-1 focus:ring-primary"
                />
              </div>

              <div className="lg:col-span-2 space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Adresse IP Destination</label>
                <input
                  type="text"
                  value={dstIp}
                  onChange={(e) => setDstIp(e.target.value)}
                  placeholder="ex: 198.51.100.254"
                  className="w-full rounded-md border bg-background px-3 py-2 text-sm font-mono outline-none focus:ring-1 focus:ring-primary"
                />
              </div>

              <div>
                <button
                  onClick={() => runTrace()}
                  disabled={loading}
                  className="w-full flex items-center justify-center gap-1.5 rounded-md bg-primary hover:bg-primary/90 text-primary-foreground font-medium px-4 py-2 text-sm transition-colors disabled:opacity-50"
                >
                  {loading ? <RefreshCw className="size-4 animate-spin" /> : <Network className="size-4" />}
                  Tracer
                </button>
              </div>
            </div>
          </div>

          {error && (
            <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-600">
              {error}
            </div>
          )}

          {/* Résultat du tracé */}
          {result && (
            <div className="space-y-4">
              {/* Synthèse du chemin */}
              <div className="rounded-xl border bg-card p-4 shadow-sm flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                  <div
                    className={cn(
                      "size-10 rounded-full flex items-center justify-center font-bold text-sm",
                      result.status === "COMPLETE"
                        ? "bg-emerald-500/10 text-emerald-600"
                        : result.status === "PARTIAL"
                        ? "bg-amber-500/10 text-amber-600"
                        : "bg-muted text-muted-foreground"
                    )}
                  >
                    {result.total_hops}
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm">
                        {result.src_ip} <ArrowRight className="inline size-3.5 text-muted-foreground mx-1" />{" "}
                        {result.dst_ip}
                      </span>
                      <span
                        className={cn(
                          "rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase",
                          result.path_type === "INTER_SITE"
                            ? "bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20"
                            : "bg-sky-500/10 text-sky-600 border border-sky-500/20"
                        )}
                      >
                        {result.path_type}
                      </span>
                    </div>
                    <p className="text-xs text-muted-foreground mt-0.5">
                      Statut : <span className="font-medium text-foreground">{result.status}</span> · Confiance
                      calculée : <span className="font-medium text-foreground">{Math.round(result.confidence * 100)}%</span>
                      {result.message && ` · ${result.message}`}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 text-xs">
                  <span className="rounded border bg-muted/40 px-2 py-1 text-muted-foreground">
                    Départ : <strong>{result.src_endpoint?.site || "Inconnu"}</strong>
                  </span>
                  <span className="rounded border bg-muted/40 px-2 py-1 text-muted-foreground">
                    Arrivée : <strong>{result.dst_endpoint?.site || "Inconnu"}</strong>
                  </span>
                </div>
              </div>

              {/* Stepper graphique saut par saut */}
              <div className="space-y-3">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground px-1">
                  Cheminement Détaillé Saut par Saut ({result.hops.length} sauts)
                </h4>

                <div className="space-y-2">
                  {result.hops.map((hop) => {
                    const isTunnel = hop.encapsulation?.includes("IPsec") || hop.device_role === "VPN_TUNNEL";
                    return (
                      <div key={hop.hop_number} className="relative">
                        <div
                          className={cn(
                            "rounded-xl border p-3.5 shadow-sm transition-all",
                            isTunnel ? "border-indigo-500/30 bg-indigo-500/5" : "bg-card hover:border-primary/40"
                          )}
                        >
                          <div className="flex flex-wrap items-start justify-between gap-3">
                            <div className="flex items-start gap-3">
                              <div className="flex flex-col items-center">
                                <span
                                  className={cn(
                                    "size-7 rounded-full flex items-center justify-center text-xs font-bold shrink-0",
                                    isTunnel ? "bg-indigo-500 text-white" : "bg-muted text-foreground"
                                  )}
                                >
                                  {hop.hop_number}
                                </span>
                              </div>

                              <div>
                                <div className="flex items-center gap-2">
                                  <span className="font-bold text-sm text-foreground">{hop.device_name}</span>
                                  <span className="rounded border px-1.5 py-0.2 text-[10px] font-medium text-muted-foreground bg-muted/40">
                                    {hop.device_role}
                                  </span>
                                  {hop.site && (
                                    <span className="text-[11px] text-muted-foreground font-medium">· {hop.site}</span>
                                  )}
                                </div>

                                <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">
                                  <span className="font-mono text-muted-foreground">
                                    Entrée : <strong className="text-foreground">{hop.ingress_interface}</strong>
                                  </span>
                                  <ArrowRight className="size-3 text-muted-foreground" />
                                  <span className="font-mono text-muted-foreground">
                                    Sortie : <strong className="text-foreground">{hop.egress_interface}</strong>
                                  </span>
                                </div>

                                {/* Preuve NAICA */}
                                <div className="mt-2 text-[11px] text-muted-foreground flex items-center gap-1.5">
                                  <ShieldCheck className="size-3.5 text-emerald-500 shrink-0" />
                                  <span>{hop.evidence.detail}</span>
                                  <span className="text-[10px] opacity-75 font-mono">({hop.evidence.source})</span>
                                </div>
                              </div>
                            </div>

                            <div className="flex flex-col items-end gap-1.5">
                              <span
                                className={cn(
                                  "rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider",
                                  hop.status === "UP"
                                    ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                                    : hop.status === "INFERRED"
                                    ? "bg-amber-500/10 text-amber-700 dark:text-amber-400"
                                    : "bg-muted text-muted-foreground"
                                )}
                              >
                                {hop.status}
                              </span>

                              <span
                                className={cn(
                                  "rounded border px-2 py-0.5 text-[10px] font-mono",
                                  isTunnel
                                    ? "border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-400 font-semibold"
                                    : "bg-muted/60 text-muted-foreground"
                                )}
                              >
                                {hop.encapsulation}
                              </span>
                            </div>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
