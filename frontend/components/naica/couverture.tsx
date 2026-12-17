"use client";

import { ModuleCoverage } from "./module-coverage";
import { useEffect, useState } from "react";
import Link from "next/link";
import { AlertTriangle, CheckCircle2, HelpCircle, Play, RefreshCw, ShieldAlert } from "lucide-react";
import {
  apiGet, apiPost, hasRole,
  type SiteCoverage, type KnowledgeGapT, type LayerStatus, type DiscoverySession, type DiscoveryDevice,
} from "@/lib/api";
import { Loading } from "./bits";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

const pct = (r: number | null) => (r === null ? "n/a" : `${Math.round(r * 100)} %`);

function SiteKnowledge({ onOpenValidation }: { onOpenValidation: () => void }) {
  const [sites, setSites] = useState<string[]>([]);
  const [sitesLoaded, setSitesLoaded] = useState(false);
  const [site, setSite] = useState<string>("");
  const [cov, setCov] = useState<SiteCoverage | null>(null);
  const [covLoading, setCovLoading] = useState(false);
  const [gaps, setGaps] = useState<KnowledgeGapT[]>([]);
  const [layers, setLayers] = useState<LayerStatus[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const canOp = hasRole("operator");

  useEffect(() => {
    setSitesLoaded(false);
    setError(null);
    apiGet<{ sites: { site: string }[] }>("/api/v1/sites")
      .then((r) => {
        const names = (r.sites ?? []).map((x) => x.site).filter(Boolean);
        setSites(names);
        if (names[0] && !site) setSite(names[0]);
      })
      .catch((e) => setError(String(e)))
      .finally(() => setSitesLoaded(true));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reloadKey]);

  useEffect(() => {
    if (!site) return;
    let cancelled = false;
    setCovLoading(true);
    setError(null);
    const q = encodeURIComponent(site);
    Promise.all([
      apiGet<SiteCoverage>(`/api/v1/discovery/coverage?site=${q}`).catch((e) => {
        if (!cancelled) setError(String(e));
        return null;
      }),
      apiGet<{ gaps: KnowledgeGapT[] }>(`/api/v1/knowledge-gaps?site=${q}`).catch(() => ({ gaps: [] })),
      apiGet<{ layers: LayerStatus[] }>(`/api/v1/discovery/layers?site=${q}`).catch(() => ({ layers: [] })),
    ])
      .then(([c, g, l]) => {
        if (cancelled) return;
        setCov(c);
        setGaps(g.gaps ?? []);
        setLayers(l.layers ?? []);
      })
      .finally(() => {
        if (!cancelled) setCovLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [site, reloadKey]);

  if (error) {
    return (
      <div className="rounded-xl border border-red-500/30 bg-red-500/5 p-4 text-xs space-y-2">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-start gap-2">
            <ShieldAlert className="size-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-semibold text-foreground">Projection de couverture indisponible</h3>
              <p className="text-muted-foreground mt-0.5">{error}</p>
            </div>
          </div>
          <Button size="sm" variant="outline" onClick={() => setReloadKey((k) => k + 1)}>
            <RefreshCw className="size-3.5" /> Réessayer
          </Button>
        </div>
      </div>
    );
  }

  if (!sitesLoaded) return <Loading label="Chargement des sites…" />;

  if (sites.length === 0) {
    return (
      <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-5 text-xs space-y-2">
        <div className="flex items-center gap-2">
          <HelpCircle className="size-4 text-amber-600 dark:text-amber-400" />
          <h3 className="text-sm font-semibold">Couverture &amp; lacunes non évaluées — aucun site recensé</h3>
        </div>
        <p className="text-muted-foreground">
          Aucun site n&apos;est encore présent dans l&apos;inventaire. L&apos;absence de lacunes affichées ne signifie pas 0 lacune.
        </p>
        {canOp ? (
          <Link href="/collections" className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90">
            Aller aux collectes →
          </Link>
        ) : (
          <p className="text-muted-foreground">Mode lecture seule : un opérateur ou administrateur doit lancer une première collecte.</p>
        )}
      </div>
    );
  }

  const isEvaluated =
    cov !== null &&
    cov.site === site &&
    cov.score !== null &&
    cov.score !== undefined &&
    (cov.components ?? []).some((c) => c.applicable && c.ratio !== null);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <label htmlFor="cov-site-select" className="text-xs font-medium text-muted-foreground">Site :</label>
          <select
            id="cov-site-select"
            className="rounded-md border border-border bg-background px-2.5 py-1.5 text-sm font-medium"
            value={site}
            onChange={(e) => setSite(e.target.value)}
          >
            {sites.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <Button size="sm" variant="outline" onClick={() => setReloadKey((k) => k + 1)} disabled={covLoading}>
          <RefreshCw className={cn("size-3.5", covLoading && "animate-spin")} /> Actualiser
        </Button>
      </div>

      {covLoading || !cov || cov.site !== site ? (
        <Loading label={`Chargement de la couverture pour ${site}…`} />
      ) : (
        <>
          {/* Bandeau explicite : évalué vs non évalué (JAMAIS "0 lacune" si non évalué) */}
          {!isEvaluated ? (
            <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="size-4 text-amber-700 dark:text-amber-400 shrink-0" />
                  <h3 className="text-sm font-semibold text-foreground">
                    Couverture &amp; lacunes non évaluées ({site})
                  </h3>
                  <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-800 dark:text-amber-300">
                    Lacunes non évaluées
                  </span>
                </div>
              </div>
              <p className="text-xs text-muted-foreground">
                {cov.caveat || "La projection de couverture n'a pas encore été calculée ou aucune collecte exploitable n'est disponible pour ce site."}{" "}
                <strong className="text-foreground">L&apos;absence de lacunes listées ne signifie pas 0 lacune</strong> : tant que les couches de preuve ne sont pas collectées, la complétude reste inconnue.
              </p>
              <div className="flex flex-wrap items-center gap-2 pt-1">
                {canOp ? (
                  <>
                    <Link
                      href="/collections"
                      className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90"
                    >
                      <Play className="size-3.5" /> Lancer une collecte
                    </Link>
                    <Button size="sm" variant="outline" onClick={onOpenValidation}>
                      Ouvrir la validation en réel
                    </Button>
                  </>
                ) : (
                  <p className="text-xs text-amber-900/90 dark:text-amber-200/90">
                    Accès lecture seule — contactez un opérateur réseau pour déclencher une collecte de découverte sur {site}.
                  </p>
                )}
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-border bg-card p-4 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span>Couverture de connaissance :</span>
                  <b className="tabular-nums">{cov.score} / 100</b>
                  <span className="text-muted-foreground">·</span>
                  <span>
                    <b>{cov.gap_summary?.total ?? gaps.length}</b> lacune{(cov.gap_summary?.total ?? gaps.length) > 1 ? "s" : ""} (
                    {cov.gap_summary?.limits_analysis ?? 0} limitent l&apos;analyse)
                  </span>
                  <span className="text-xs italic text-muted-foreground">— pas des alertes</span>
                </div>
              </div>
              {cov.caveat && <p className="text-xs text-muted-foreground">{cov.caveat}</p>}
            </div>
          )}

          {/* Composantes de couverture */}
          <div className="grid gap-2 md:grid-cols-2 lg:grid-cols-3">
            {(cov.components ?? []).map((c) => {
              const unmeasured = !c.applicable || c.ratio === null;
              return (
                <div key={c.id} className="rounded-lg border border-border bg-card p-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium">{c.label}</span>
                    {unmeasured ? (
                      <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800 dark:text-amber-300">
                        Non évalué
                      </span>
                    ) : (
                      <b className="tabular-nums">{pct(c.ratio)}</b>
                    )}
                  </div>
                  <div className="mt-1.5 h-1.5 rounded bg-muted">
                    {!unmeasured && (
                      <div className="h-1.5 rounded bg-primary" style={{ width: `${(c.ratio ?? 0) * 100}%` }} />
                    )}
                  </div>
                  <div className="mt-1 text-muted-foreground">
                    couche {c.layer} · {unmeasured ? "aucune donnée exploitable" : `${c.numerator}/${c.denominator}`}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Couches de découverte */}
          <div className="rounded-xl border border-border bg-card p-4 space-y-2">
            <h4 className="text-sm font-semibold">Couches de découverte</h4>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border text-left text-muted-foreground">
                    <th className="py-1.5 pr-2">#</th>
                    <th className="py-1.5 pr-2">Couche</th>
                    <th className="py-1.5 pr-2">Source de preuve</th>
                    <th className="py-1.5 pr-2">Accès requis</th>
                    <th className="py-1.5 pr-2">Statut</th>
                    <th className="py-1.5">Lacunes</th>
                  </tr>
                </thead>
                <tbody>
                  {layers.map((l) => (
                    <tr key={l.layer} className="border-t border-border/40">
                      <td className="py-1.5 pr-2 tabular-nums">{l.layer}</td>
                      <td className="py-1.5 pr-2 font-medium">{l.name}</td>
                      <td className="py-1.5 pr-2 text-muted-foreground">{l.evidence_source}</td>
                      <td className="py-1.5 pr-2 text-muted-foreground">{l.required_access}</td>
                      <td className="py-1.5 pr-2">{l.status}</td>
                      <td className="py-1.5">
                        {l.gap_codes.length > 0
                          ? l.gap_codes.join(", ")
                          : l.coverage_ratio === null
                            ? <span className="text-amber-700 dark:text-amber-400">Non évalué</span>
                            : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Lacunes de connaissance */}
          <div className="rounded-xl border border-border bg-card p-4 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-sm font-semibold">Lacunes de connaissance</h4>
              {!isEvaluated ? (
                <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-semibold text-amber-800 dark:text-amber-300">
                  Lacunes non évaluées
                </span>
              ) : (
                <span className="text-xs text-muted-foreground tabular-nums">
                  {gaps.length} lacune{gaps.length > 1 ? "s" : ""}
                </span>
              )}
            </div>
            {gaps.length > 0 ? (
              <ul className="space-y-1.5 text-xs">
                {gaps.map((g, i) => (
                  <li key={i} className="rounded-lg border border-border p-2.5">
                    <b>{g.code}</b>{" "}
                    <span className="text-muted-foreground">(couche {g.layer} · {g.impact})</span> — {g.message}
                    {g.how_to_resolve && <div className="mt-0.5 text-muted-foreground">→ {g.how_to_resolve}</div>}
                  </li>
                ))}
              </ul>
            ) : !isEvaluated ? (
              <div className="rounded-lg border border-dashed border-amber-500/40 bg-amber-500/5 p-4 text-xs text-muted-foreground">
                <strong className="text-foreground">Lacunes non évaluées :</strong> aucune couche n&apos;ayant pu être mesurée sur {site}, le moteur ne peut pas conclure à l&apos;absence de lacunes.
              </div>
            ) : (
              <div className="flex items-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="size-4 shrink-0" />
                Aucune lacune de connaissance détectée sur les couches évaluées pour {site}.
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function ValidationConsole() {
  const [sessions, setSessions] = useState<DiscoverySession[]>([]);
  const [sel, setSel] = useState<DiscoverySession | null>(null);
  const [device, setDevice] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const canOp = hasRole("operator");

  const load = () =>
    apiGet<{ items: DiscoverySession[] }>("/api/v1/discovery/sessions")
      .then((r) => setSessions(r.items ?? []))
      .catch((e) => setMsg(String(e)));

  useEffect(() => {
    load();
  }, []);

  const open = (id: string) => apiGet<DiscoverySession>(`/api/v1/discovery/sessions/${id}`).then(setSel);

  const start = async (mode: "dry_inventory" | "read_only") => {
    if (!device) return;
    if (mode === "read_only" && !window.confirm(`Lancer une découverte LECTURE SEULE (commandes « show » uniquement) sur ${device} ?`)) return;
    const r = await apiPost<{ session_id: string }>("/api/v1/discovery/sessions", { mode, scope: { kind: "device", value: device }, max_workers: 1 });
    setMsg(`Session ${r.session_id} créée`);
    load();
    open(r.session_id);
  };

  const stop = async (id: string) => {
    await apiPost(`/api/v1/discovery/sessions/${id}/stop`, {});
    load();
  };

  return (
    <div className="space-y-4">
      <p className="text-xs text-muted-foreground">
        Outil de diagnostic pour les sessions de validation : seules des commandes « show » sont envoyées ; chaque commande est journalisée ; aucune alerte n&apos;est créée.
      </p>
      {canOp ? (
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="rounded-md border border-border bg-background px-2.5 py-1 text-sm"
            placeholder="hostname"
            value={device}
            onChange={(e) => setDevice(e.target.value)}
          />
          <Button size="sm" variant="outline" onClick={() => start("dry_inventory")}>Plan (sans accès)</Button>
          <Button size="sm" onClick={() => start("read_only")}>Découverte lecture seule</Button>
          {msg && <span className="text-xs text-muted-foreground">{msg}</span>}
        </div>
      ) : (
        <div className="rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
          Accès lecture seule : vous pouvez consulter l&apos;historique des sessions de validation, mais seul un opérateur ou administrateur peut en lancer une nouvelle.
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-[18rem_1fr]">
        <ul className="space-y-1 text-xs">
          {sessions.length === 0 ? (
            <li className="rounded border border-dashed border-border p-3 text-muted-foreground">Aucune session de validation enregistrée.</li>
          ) : (
            sessions.map((s) => (
              <li
                key={s.id}
                className={cn("cursor-pointer rounded border border-border p-2", sel?.id === s.id && "bg-muted/40")}
                onClick={() => open(s.id)}
              >
                <div className="font-medium">{s.id}</div>
                <div className="text-muted-foreground">{s.mode} · {s.status} · {s.progress?.done ?? 0}/{s.progress?.total ?? 0}</div>
                {canOp && ["running", "queued"].includes(s.status) && (
                  <button className="mt-1 text-red-500 underline" onClick={(e) => { e.stopPropagation(); stop(s.id); }}>
                    Arrêter
                  </button>
                )}
              </li>
            ))
          )}
        </ul>
        <div className="space-y-3">
          {!sel ? (
            <p className="text-sm text-muted-foreground">Sélectionner une session pour inspecter les commandes exécutées.</p>
          ) : (
            (sel.devices ?? []).map((d: DiscoveryDevice) => (
              <div key={d.hostname} className="rounded-lg border border-border p-3 text-xs">
                <div className="flex justify-between"><b>{d.hostname}</b><span>{d.status}</span></div>
                <div className="mt-1 text-muted-foreground">
                  tentées {d.attempted ?? 0} · ok {d.supported ?? 0} · non prises en charge {d.unsupported ?? 0} · erreurs {d.errors ?? 0} · {d.response_ms_avg ?? "—"} ms moy. · auth {JSON.stringify(d.auth ?? {})}
                </div>
                <div>
                  preuves mises à jour : {(d.evidence_updated ?? []).join(", ") || "—"} · lacunes levées : {(d.gaps_resolved ?? []).join(", ") || "—"} · restantes : {(d.gaps_remaining ?? []).join(", ") || "—"}
                </div>
                {(d.parser_errors ?? []).length > 0 && (
                  <div className="text-red-500">erreurs de parseur : {d.parser_errors!.map((p) => `${p.key}: ${p.error}`).join(" ; ")}</div>
                )}
                <table className="mt-2 w-full">
                  <tbody>
                    {d.commands.map((c, i) => (
                      <tr key={i} className="border-t border-border/40">
                        <td className="font-mono">{c.command}</td>
                        <td>{c.status}</td>
                        <td className="text-right tabular-nums">{c.duration_ms} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

export function CouvertureContent() {
  const [tab, setTab] = useState<"coverage" | "validation">("coverage");
  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full max-w-6xl space-y-4">
        <div className="flex gap-1 border-b border-border">
          {[["coverage", "Couverture & lacunes"], ["validation", "Validation en réel (diagnostic)"]].map(([id, label]) => (
            <button
              key={id}
              onClick={() => setTab(id as "coverage" | "validation")}
              className={cn(
                "px-3 py-1.5 text-sm",
                tab === id ? "border-b-2 border-primary font-medium" : "text-muted-foreground hover:text-foreground"
              )}
            >
              {label}
            </button>
          ))}
        </div>
        {tab === "coverage" ? (
          <>
            <ModuleCoverage />
            <SiteKnowledge onOpenValidation={() => setTab("validation")} />
          </>
        ) : (
          <ValidationConsole />
        )}
      </div>
    </div>
  );
}
