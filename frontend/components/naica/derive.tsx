"use client";

import { useState } from "react";
import Link from "next/link";
import { useApiGet } from "@/hooks/use-api";
import { apiPost, getRole, hasRole } from "@/lib/api";
import { DRIFT_STATUS_LABELS, canApplyAction, canDecideDrift, driftKindLabel } from "@/lib/outage";
import {
  GitCompare, Network, AlertTriangle, CheckCircle2, RefreshCw, Camera, ShieldAlert, HelpCircle, Play,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { Loading } from "./bits";

interface Finding {
  id: number;
  kind: string;
  site: string | null;
  subject: string;
  severity: string;
  status: string;
  title: string;
  details: Record<string, unknown>;
  action: { type?: string; [k: string]: unknown } | null;
  detected_at: string;
  handled_by: string | null;
  handled_at: string | null;
}
interface DriftResponse {
  count: number;
  findings: Finding[];
}

interface TopologyDriftReport {
  drift_score: number;
  severity: string;
  has_drift: boolean;
  added_links: Array<{ switch_a: string; port_a: string; switch_b: string; port_b: string; speed?: string }>;
  removed_links: Array<{ switch_a: string; port_a: string; switch_b: string; port_b: string; reason?: string }>;
  modified_links: Array<{ switch?: string; port?: string; change_type: string; description: string }>;
  stp_root_changes: Array<{ vlan: string; previous_root: string; current_root: string; description: string }>;
  alerts: Array<{ severity: string; title: string; description: string }>;
  summary: {
    total_added: number;
    total_removed: number;
    total_modified: number;
    total_stp_root_changes: number;
  };
  previous_snapshot_timestamp?: string | null;
  current_snapshot_timestamp?: string | null;
  message?: string;
}

export function DeriveContent() {
  const [activeTab, setActiveTab] = useState<"topology" | "inventory">("topology");

  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-6xl space-y-5 p-4 lg:p-6">
        {/* Navigation des sous-onglets de Dérive */}
        <div className="flex flex-wrap items-center justify-between border-b border-border pb-3 gap-2">
          <div>
            <h1 className="text-xl font-bold tracking-tight">Dérive &amp; Écarts Réseau</h1>
            <p className="text-xs text-muted-foreground">
              Détection continue des changements de topologie, de câblage et d&apos;inventaire par rapport à la référence.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setActiveTab("topology")}
              className={cn(
                "flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors",
                activeTab === "topology"
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "bg-card border border-border hover:bg-muted text-muted-foreground"
              )}
            >
              <Network className="size-3.5" /> Topologie &amp; Câblage L2/L3
            </button>
            <button
              onClick={() => setActiveTab("inventory")}
              className={cn(
                "flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors",
                activeTab === "inventory"
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "bg-card border border-border hover:bg-muted text-muted-foreground"
              )}
            >
              <GitCompare className="size-3.5" /> Dérive d&apos;inventaire
            </button>
            <Link
              href="/archives-config"
              className="flex items-center gap-1.5 rounded-lg border border-border bg-card px-3 py-1.5 text-xs font-medium text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              Archive des configurations →
            </Link>
            <Link
              href="/changements"
              className="flex items-center gap-1.5 rounded-lg border border-border bg-card px-3 py-1.5 text-xs font-medium text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              Demandes de changement →
            </Link>
          </div>
        </div>

        {activeTab === "topology" ? <TopologyDriftView /> : <InventoryDriftView />}
      </div>
    </div>
  );
}

function TopologyDriftView() {
  const { data: drift, error, loading, refresh } = useApiGet<TopologyDriftReport>("/api/v1/topology/drift");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const canOp = hasRole("operator");

  async function takeSnapshot() {
    if (!window.confirm("Figer un nouvel instantané de référence (Baseline) ? Les futures dérives seront mesurées par rapport à cet état.")) return;
    setBusy(true);
    setMsg(null);
    try {
      await apiPost("/api/v1/topology/snapshot", {});
      setMsg({ kind: "ok", text: "Point de référence figé avec succès. Les futures dérives seront comparées à cet état." });
      await refresh();
    } catch (e) {
      setMsg({ kind: "err", text: `Erreur : ${String(e)}` });
    } finally {
      setBusy(false);
    }
  }

  if (loading && !drift) {
    return <Loading label="Chargement de la dérive topologique…" />;
  }

  if (error || !drift) {
    return (
      <div className="rounded-xl border border-red-500/30 bg-red-500/5 p-5 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="size-5 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-semibold text-foreground">Données indisponibles — Dérive topologique</h2>
                <span className="rounded-full border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-red-700 dark:text-red-400">
                  Indisponible
                </span>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Le rapport de dérive topologique n&apos;a pas pu être calculé ({error || "aucune réponse du serveur"}). L&apos;absence de tableau ne signifie pas qu&apos;aucune dérive n&apos;existe.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => refresh()}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted"
            >
              <RefreshCw className="size-3.5" /> Réessayer
            </button>
            {canOp && (
              <Link
                href="/collections"
                className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90"
              >
                <Play className="size-3.5" /> Vérifier les collectes
              </Link>
            )}
          </div>
        </div>
      </div>
    );
  }

  // Cas explicite : aucun point de référence (baseline) figé → Non évalué (JAMAIS "100% conforme")
  if (!drift.previous_snapshot_timestamp) {
    return (
      <div className="space-y-4">
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <HelpCircle className="size-5 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5" />
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-sm font-semibold text-foreground">Dérive topologique non évaluée</h2>
                  <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-amber-800 dark:text-amber-300">
                    Non évalué
                  </span>
                </div>
                <p className="mt-1 text-xs text-muted-foreground max-w-2xl">
                  {drift.message || "Aucun point de référence (baseline) n'a encore été figé : la comparaison topologique ne peut pas encore être calculée."}{" "}
                  <strong className="text-foreground">Aucune conformité n&apos;est présumée</strong> tant qu&apos;une baseline n&apos;est pas enregistrée.
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => refresh()}
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted"
              >
                <RefreshCw className="size-3.5" /> Réévaluer
              </button>
              {canOp && (
                <button
                  onClick={takeSnapshot}
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90"
                >
                  <Camera className="size-3.5" /> Figer la première baseline
                </button>
              )}
            </div>
          </div>
          {!canOp && (
            <p className="text-xs text-amber-900/90 dark:text-amber-200/90 pl-7">
              Accès lecture seule — un opérateur ou administrateur doit figer une référence topologique pour activer la détection de dérive.
            </p>
          )}
        </div>
        {msg && (
          <p className={cn("text-xs font-medium", msg.kind === "ok" ? "text-emerald-600" : "text-red-600")}>
            {msg.text}
          </p>
        )}
      </div>
    );
  }

  const score = drift.drift_score ?? 100;
  const isHealthy = score >= 90;
  const isWarning = score >= 70 && score < 90;

  return (
    <div className="space-y-4">
      {/* Bandeau d'information et action baseline */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-card p-4 shadow-sm">
        <div className="flex items-center gap-3">
          <div className={cn(
            "size-12 rounded-full flex flex-col items-center justify-center font-bold text-sm",
            isHealthy ? "bg-emerald-500/10 text-emerald-600" :
            isWarning ? "bg-amber-500/10 text-amber-600" : "bg-red-500/10 text-red-600"
          )}>
            <span>{score.toFixed(0)}%</span>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-bold text-foreground">Score de Stabilité Topologique</h2>
              <span className={cn(
                "rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase",
                drift.severity === "CRITICAL" ? "bg-red-500/10 text-red-700 dark:text-red-400" :
                drift.severity === "WARNING" ? "bg-amber-500/10 text-amber-700 dark:text-amber-400" :
                "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
              )}>
                {drift.severity}
              </span>
            </div>
            <p className="text-xs text-muted-foreground mt-0.5">
              {drift.has_drift
                ? "Des écarts de câblage ou de configuration ont été constatés par rapport à la baseline."
                : "Topologie conforme à la référence figée (aucun écart de câblage détecté)."}
            </p>
            <p className="text-[11px] text-muted-foreground mt-0.5">
              Baseline : <span className="font-mono">{drift.previous_snapshot_timestamp}</span>
              {drift.current_snapshot_timestamp && (
                <> · État courant : <span className="font-mono">{drift.current_snapshot_timestamp}</span></>
              )}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => refresh()}
            disabled={busy}
            className="flex items-center gap-1.5 rounded-md border border-border bg-card hover:bg-muted px-3 py-1.5 text-xs font-medium"
          >
            <RefreshCw className="size-3.5" /> Réévaluer
          </button>
          {canOp && (
            <button
              onClick={takeSnapshot}
              disabled={busy}
              className="flex items-center gap-1.5 rounded-md bg-primary hover:bg-primary/90 text-primary-foreground px-3 py-1.5 text-xs font-medium transition-colors"
            >
              <Camera className="size-3.5" /> Figer Baseline
            </button>
          )}
        </div>
      </div>

      {msg && (
        <p className={cn("text-xs font-medium", msg.kind === "ok" ? "text-emerald-600" : "text-red-600")}>
          {msg.text}
        </p>
      )}

      {/* 4 Compteurs d'écarts */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-border bg-card p-3 shadow-sm">
          <span className="text-xs text-muted-foreground font-medium">Liens Déconnectés</span>
          <div className={cn("text-xl font-bold mt-1 tabular-nums", drift.summary.total_removed > 0 ? "text-red-600" : "text-foreground")}>
            {drift.summary.total_removed}
          </div>
        </div>
        <div className="rounded-xl border border-border bg-card p-3 shadow-sm">
          <span className="text-xs text-muted-foreground font-medium">Liens Ajoutés</span>
          <div className="text-xl font-bold mt-1 tabular-nums text-foreground">
            {drift.summary.total_added}
          </div>
        </div>
        <div className="rounded-xl border border-border bg-card p-3 shadow-sm">
          <span className="text-xs text-muted-foreground font-medium">Modifications VLAN/Débit</span>
          <div className={cn("text-xl font-bold mt-1 tabular-nums", drift.summary.total_modified > 0 ? "text-amber-600" : "text-foreground")}>
            {drift.summary.total_modified}
          </div>
        </div>
        <div className="rounded-xl border border-border bg-card p-3 shadow-sm">
          <span className="text-xs text-muted-foreground font-medium">Écarts Root STP</span>
          <div className={cn("text-xl font-bold mt-1 tabular-nums", drift.summary.total_stp_root_changes > 0 ? "text-red-600" : "text-foreground")}>
            {drift.summary.total_stp_root_changes}
          </div>
        </div>
      </div>

      {/* Détail des modifications si présentes */}
      {drift.has_drift ? (
        <div className="rounded-xl border border-border bg-card p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            Alertes de Dérive Détectées ({drift.alerts.length})
          </h3>
          <div className="space-y-2">
            {drift.alerts.map((a, i) => (
              <div key={i} className="flex items-start gap-2.5 rounded-lg border border-border p-3 bg-muted/20 text-xs">
                <AlertTriangle className={cn(
                  "size-4 shrink-0 mt-0.5",
                  a.severity === "CRITICAL" ? "text-red-500" : "text-amber-500"
                )} />
                <div>
                  <div className="font-semibold text-foreground">{a.title}</div>
                  <p className="text-muted-foreground mt-0.5">{a.description}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <div className="rounded-xl border border-border bg-card p-8 text-center space-y-2">
          <CheckCircle2 className="size-8 text-emerald-500 mx-auto" />
          <h3 className="text-sm font-semibold text-foreground">Aucune Dérive de Câblage Détectée</h3>
          <p className="text-xs text-muted-foreground max-w-md mx-auto">
            Toutes les liaisons physiques, les vitesses négociées, les VLANs et les rôles Spanning-Tree correspondent au point de référence figé.
          </p>
        </div>
      )}
    </div>
  );
}

function InventoryDriftView() {
  const { data, error, loading, refresh } = useApiGet<DriftResponse>("/api/v1/inventory/drift");
  const [filter, setFilter] = useState<string>("OPEN");
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const canDecide = canDecideDrift(getRole());
  const canOp = hasRole("operator");
  const allFindings = data?.findings ?? [];
  const rows = allFindings.filter((f) => filter === "ALL" || f.status === filter);

  async function act(f: Finding, verb: "apply" | "dismiss") {
    const what = verb === "apply" ? "Appliquer cette proposition ?" : "Écarter ce constat ?";
    if (!window.confirm(`${what}\n\n${f.title}`)) return;
    setBusy(f.id);
    try {
      await apiPost(`/api/v1/inventory/drift/${f.id}/${verb}`, {});
      setMsg({ kind: "ok", text: verb === "apply" ? "Proposition appliquée et tracée à votre nom." : "Constat écarté et tracé à votre nom." });
      await refresh();
    } catch (e) {
      setMsg({ kind: "err", text: `Action refusée : ${String(e)}` });
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4">
      <p className="rounded-lg border border-border bg-card p-3 text-xs text-muted-foreground">
        Les corrections sûres (champ manquant, équipement vu en CDP/LLDP) sont faites automatiquement et listées ici. Tout le reste est une <b>proposition</b> :
        rien n&apos;est modifié tant qu&apos;un administrateur ne l&apos;applique pas. Chaque décision est enregistrée avec son auteur.
      </p>
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <div className="flex flex-wrap items-center gap-1.5">
          {["OPEN", "AUTO_APPLIED", "APPLIED", "DISMISSED", "ALL"].map((s) => (
            <button
              key={s}
              onClick={() => setFilter(s)}
              className={cn(
                "rounded border border-border px-2.5 py-1 text-xs font-medium",
                filter === s ? "bg-primary text-primary-foreground border-primary" : "bg-card hover:bg-muted text-muted-foreground"
              )}
            >
              {s === "ALL" ? `Tous (${allFindings.length})` : DRIFT_STATUS_LABELS[s]}
            </button>
          ))}
        </div>
        <button
          onClick={() => refresh()}
          className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium hover:bg-muted"
        >
          <RefreshCw className="size-3.5" /> Actualiser
        </button>
      </div>

      {msg && (
        <p role="status" className={cn("text-xs font-medium", msg.kind === "ok" ? "text-emerald-600" : "text-red-600")}>
          {msg.text}
        </p>
      )}

      {loading && !data ? (
        <Loading label="Chargement de la dérive d'inventaire…" />
      ) : error || !data ? (
        <div className="rounded-xl border border-red-500/30 bg-red-500/5 p-5 space-y-2.5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <ShieldAlert className="size-5 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
              <div>
                <h3 className="text-sm font-semibold text-foreground">Données indisponibles — Dérive d&apos;inventaire</h3>
                <p className="mt-1 text-xs text-muted-foreground">
                  Impossible de charger les constats de dérive d&apos;inventaire ({error || "réponse vide"}).
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => refresh()}
                className="inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted"
              >
                <RefreshCw className="size-3.5" /> Réessayer
              </button>
              {canOp && (
                <Link
                  href="/collections"
                  className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90"
                >
                  Collectes →
                </Link>
              )}
            </div>
          </div>
        </div>
      ) : rows.length === 0 ? (
        <div className="rounded-xl border border-border bg-card p-6 text-center space-y-1.5">
          <CheckCircle2 className="size-6 text-emerald-500 mx-auto" />
          <p className="text-sm font-medium text-foreground">
            Aucun constat d&apos;inventaire dans l&apos;état « {filter === "ALL" ? "Tous" : DRIFT_STATUS_LABELS[filter]} »
          </p>
          <p className="text-xs text-muted-foreground">
            {allFindings.length > 0
              ? `${allFindings.length} constat(s) existent dans d'autres états — utilisez les filtres ci-dessus pour les consulter.`
              : "Aucun écart entre les équipements observés et l'inventaire déclaré."}
          </p>
        </div>
      ) : (
        <ul className="space-y-2.5">
          {rows.map((f) => (
            <li key={f.id} className="rounded-lg border border-border bg-card p-4 text-sm shadow-sm">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <span className="font-medium text-foreground">{f.title}</span>
                <span className="text-xs text-muted-foreground">
                  {driftKindLabel(f.kind)} · {f.site ?? "—"} · détecté {f.detected_at}
                </span>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                {DRIFT_STATUS_LABELS[f.status] ?? f.status}
                {f.handled_by ? ` par ${f.handled_by} (${f.handled_at})` : ""}
              </p>
              {f.status === "OPEN" && (
                canDecide ? (
                  <div className="mt-2 flex gap-2">
                    {canApplyAction(f.action?.type) ? (
                      <button
                        disabled={busy === f.id}
                        onClick={() => act(f, "apply")}
                        className="rounded bg-primary px-3 py-1 text-xs text-primary-foreground hover:bg-primary/90"
                      >
                        Appliquer
                      </button>
                    ) : (
                      <span className="text-xs text-muted-foreground">
                        Traitement manuel requis (aucune application automatique possible).
                      </span>
                    )}
                    <button
                      disabled={busy === f.id}
                      onClick={() => act(f, "dismiss")}
                      className="rounded border border-border px-3 py-1 text-xs hover:bg-muted"
                    >
                      Écarter
                    </button>
                  </div>
                ) : (
                  <p className="mt-2 text-xs text-muted-foreground">Seul un administrateur peut décider.</p>
                )
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
