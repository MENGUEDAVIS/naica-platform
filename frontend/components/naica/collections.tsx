"use client";

import { useEffect, useRef, useState, useCallback } from "react";
import { Play, Loader2 } from "lucide-react";
import { apiGet, apiPost, hasRole, clearApiCache, type CollectionsResponse, type CveScanState } from "@/lib/api";
import { toast } from "@/lib/toast";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Loading, ErrorBox } from "./bits";

export function CollectionsContent() {
  const [data, setData] = useState<CollectionsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [site, setSite] = useState("");
  const [direct, setDirect] = useState(false);
  const logRef = useRef<HTMLPreElement>(null);
  const canOp = hasRole("operator");

  const load = useCallback((fresh = false) => {
    apiGet<CollectionsResponse>("/api/v1/collections", fresh ? { fresh: true } : undefined)
      .then(setData)
      .catch((e) => setError(String(e)));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  // Polling du log tant qu'une collecte tourne
  useEffect(() => {
    if (!data?.running) return;
    const id = setInterval(() => {
      apiGet<{ running: boolean; log: string[]; cve_scan?: CveScanState }>("/api/v1/collections/log", { fresh: true })
        .then((r) => setData((prev) => (prev ? { ...prev, running: r.running, log: r.log, cve_scan: r.cve_scan } : prev)))
        .then(() => {
          if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
        })
        .catch(() => {});
    }, 1500);
    return () => clearInterval(id);
  }, [data?.running]);

  // Quand la collecte se termine : purger le cache API (score/findings/CVE des fiches)
  // puis recharger l'historique — la collecte tourne en thread backend, donc l'invalidation
  // au moment du POST seul ne suffit pas (elle arrive trop tôt, sur d'anciennes données).
  const running = data?.running;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (running) wasRunning.current = true;
    if (running === false && wasRunning.current) {
      wasRunning.current = false;
      clearApiCache();
      load(true);
      toast.success("Collecte terminee", "Scores et analyses mis a jour — rechargez la fiche equipement.");
    }
  }, [running, load]);

  async function trigger() {
    try {
      const res = await apiPost<{ ok: boolean; message: string }>("/api/v1/collections/trigger", {
        site: site || null,
        direct,
      });
      if (res.ok) {
        toast.info("Collecte lancee", res.message);
        setData((prev) => (prev ? { ...prev, running: true, log: [res.message] } : prev));
      } else {
        toast.error("Collecte impossible", res.message);
      }
    } catch (e) {
      toast.error("Collecte impossible", String(e));
    }
  }

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        {/* Déclenchement */}
        <div className="rounded-xl border border-border bg-card p-4">
          <h3 className="mb-3 text-sm font-medium">Lancer une collecte</h3>
          {canOp ? (
            <div className="flex flex-wrap items-center gap-2">
              <select value={site} onChange={(e) => setSite(e.target.value)} className="rounded-md border border-border bg-card px-2 py-1.5 text-sm" disabled={data.running}>
                <option value="">Tous les sites</option>
                {data.sites.map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
              <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <input type="checkbox" checked={direct} onChange={(e) => setDirect(e.target.checked)} disabled={data.running} />
                Mode direct (sur site, sans pivot)
              </label>
              <Button size="sm" onClick={trigger} disabled={data.running} className="ml-auto">
                {data.running ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />}
                {data.running ? "Collecte en cours…" : "Lancer"}
              </Button>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">Le déclenchement d&apos;une collecte requiert le rôle operator/admin.</p>
          )}
        </div>

        {/* Log en direct */}
        {(data.log.length > 0 || data.running) && (
          <div className="rounded-xl border border-border bg-card p-4">
            <div className="mb-2 flex items-center gap-2">
              <h3 className="text-sm font-medium">Journal de collecte</h3>
              {data.running && <Loader2 className="size-3.5 animate-spin text-muted-foreground" />}
              {!data.running && data.cve_scan && data.cve_scan.status !== "not_run" && (
                <span
                  data-testid="cve-scan-state"
                  className="ml-auto text-xs text-muted-foreground"
                >
                  Scan CVE :{" "}
                  {data.cve_scan.count === null
                    ? "Indisponible"
                    : `${data.cve_scan.count} nouvelle${data.cve_scan.count > 1 ? "s" : ""} CVE`}
                </span>
              )}
            </div>
            <pre ref={logRef} className="h-72 overflow-auto rounded-lg border border-border bg-zinc-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
              {data.log.join("\n") || "(en attente…)"}
            </pre>
          </div>
        )}

        {/* Historique */}
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border px-4 py-3 text-sm font-medium">Historique des collectes</div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Date</TableHead>
                <TableHead className="text-right">Équipements collectés</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.history.map((c, i) => (
                <TableRow key={i}>
                  <TableCell className="font-medium tabular-nums">{c.started_at}</TableCell>
                  <TableCell className="text-right tabular-nums">{c.total}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </div>
    </div>
  );
}
