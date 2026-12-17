"use client";

import { useEffect, useState } from "react";
import { ShieldAlert, FileJson, Wifi, Loader2 } from "lucide-react";
import { apiGet, apiPost, hasRole, type FortiInfo, type FortiReport } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";
import { SecurityHygiene } from "./security-hygiene";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

export function FortigateContent() {
  const [tab, setTab] = useState<"hygiene" | "scan">("hygiene");
  const [info, setInfo] = useState<FortiInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<FortiReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [paste, setPaste] = useState("");
  const [history, setHistory] = useState<Array<Record<string, unknown>>>([]);
  const canOp = hasRole("operator");

  useEffect(() => {
    apiGet<FortiInfo>("/api/v1/fortigate").then(setInfo).catch((e) => setError(String(e)));
    apiGet<{ scans: Array<Record<string, unknown>> }>("/api/v1/fortigate/history").then((d) => setHistory(d.scans)).catch(() => {});
  }, []);

  async function run(path: string, body: unknown) {
    setBusy(true);
    setReport(null);
    try {
      const r = await apiPost<FortiReport>(path, body);
      setReport(r);
      apiGet<{ scans: Array<Record<string, unknown>> }>("/api/v1/fortigate/history").then((d) => setHistory(d.scans)).catch(() => {});
    } catch (e) {
      setReport({ ok: false, error: String(e) });
    } finally {
      setBusy(false);
    }
  }

  if (error) return <ErrorBox error={error} />;
  if (!info) return <Loading />;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        <div className="flex flex-wrap items-center gap-2 border-b border-border pb-2.5">
          <button
            onClick={() => setTab("hygiene")}
            className={cn(
              "rounded-lg px-3.5 py-2 text-xs font-semibold transition-all",
              tab === "hygiene"
                ? "bg-foreground text-background shadow-sm"
                : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            Hygiène pare-feux &amp; Port-Security L2
          </button>
          <button
            onClick={() => setTab("scan")}
            className={cn(
              "rounded-lg px-3.5 py-2 text-xs font-semibold transition-all",
              tab === "scan"
                ? "bg-foreground text-background shadow-sm"
                : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            Import manuel &amp; historique des analyses
          </button>
        </div>

        {tab === "hygiene" && <SecurityHygiene />}

        {tab === "scan" && (
          <>
        {!canOp && (
          <div className="rounded-xl border border-border bg-card p-4 text-sm text-muted-foreground">
            L&apos;analyse FortiGate requiert le rôle operator/admin.
          </div>
        )}

        {canOp && (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {/* Fichiers exportés */}
            <div className="rounded-xl border border-border bg-card p-4">
              <div className="mb-2 flex items-center gap-2">
                <FileJson className="size-4 text-muted-foreground" />
                <h3 className="text-sm font-medium">Exports disponibles</h3>
              </div>
              {info.files.length === 0 && <p className="text-xs text-muted-foreground">Aucun fichier dans forti/.</p>}
              <div className="space-y-1">
                {info.files.map((f) => (
                  <button
                    key={f.file}
                    disabled={busy}
                    onClick={() => run("/api/v1/fortigate/analyze-file", { file: f.file })}
                    className="flex w-full items-center justify-between rounded-md border border-border px-2 py-1.5 text-left text-xs hover:bg-muted disabled:opacity-50"
                  >
                    <span className="truncate">{f.site}</span>
                    <span className="text-muted-foreground">Analyser</span>
                  </button>
                ))}
              </div>
            </div>

            {/* Lecture API */}
            <div className="rounded-xl border border-border bg-card p-4">
              <div className="mb-2 flex items-center gap-2">
                <Wifi className="size-4 text-muted-foreground" />
                <h3 className="text-sm font-medium">Lecture en direct (API)</h3>
              </div>
              {!info.enabled ? (
                <p className="text-xs text-muted-foreground">API FortiGate désactivée (Paramètres → FortiGate).</p>
              ) : info.firewalls.length === 0 ? (
                <p className="text-xs text-muted-foreground">Aucun pare-feu dans l&apos;inventaire.</p>
              ) : (
                <div className="space-y-1">
                  {info.firewalls.map((fw) => (
                    <button
                      key={fw.hostname}
                      disabled={busy}
                      onClick={() => run("/api/v1/fortigate/fetch", { host: fw.hostname })}
                      className="flex w-full items-center justify-between rounded-md border border-border px-2 py-1.5 text-left text-xs hover:bg-muted disabled:opacity-50"
                    >
                      <span>{fw.hostname}</span>
                      <span className="text-muted-foreground">{fw.ip}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Coller un export */}
            <div className="rounded-xl border border-border bg-card p-4">
              <h3 className="mb-2 text-sm font-medium">Coller un export</h3>
              <textarea
                value={paste}
                onChange={(e) => setPaste(e.target.value)}
                placeholder="config firewall policy…"
                className="h-24 w-full rounded-md border border-border bg-zinc-950 p-2 font-mono text-[11px] text-zinc-100 outline-none"
              />
              <Button size="sm" className="mt-2 w-full" disabled={busy || !paste.trim()} onClick={() => run("/api/v1/fortigate/analyze", { config: paste })}>
                Analyser
              </Button>
            </div>
          </div>
        )}

        {busy && (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" /> Analyse en cours…
          </div>
        )}

        {report && (report.ok ? <ReportView r={report} /> : <div className="rounded-xl border border-red-500/20 bg-red-500/10 p-4 text-sm text-red-500">{report.error}</div>)}

        {/* Historique */}
        {history.length > 0 && (
          <div className="rounded-xl border border-border bg-card">
            <div className="border-b border-border px-4 py-3 text-sm font-medium">Historique des analyses</div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Date</TableHead>
                  <TableHead>Site</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead className="text-right">Règles</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {history.map((h, i) => (
                  <TableRow key={i}>
                    <TableCell className="tabular-nums">{String(h.scanned_at ?? "")}</TableCell>
                    <TableCell className="font-medium">{String(h.site ?? "")}</TableCell>
                    <TableCell className="text-muted-foreground">{String(h.source ?? "")}</TableCell>
                    <TableCell className="text-right tabular-nums">{String(h.policy_count ?? "—")}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
          </>
        )}
      </div>
    </div>
  );
}

function ReportView({ r }: { r: FortiReport }) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <ShieldAlert className="size-4 text-muted-foreground" />
        <h3 className="text-sm font-medium">Résultat — {r.policy_count ?? 0} règles</h3>
      </div>
      {r.counts && (
        <div className="mb-3 flex flex-wrap gap-2 text-xs">
          {Object.entries(r.counts).map(([k, v]) => (
            <span key={k} className="rounded-md border border-border bg-muted px-2 py-1">{k} : <strong>{v}</strong></span>
          ))}
        </div>
      )}
      {r.findings && r.findings.length > 0 && (
        <div className="max-h-96 space-y-1 overflow-auto">
          {r.findings.map((f, i) => (
            <div key={i} className="rounded-md border border-border bg-muted/30 p-2 text-xs">
              <span className="font-medium">{String(f.severity ?? f.level ?? "")}</span>{" "}
              {String(f.title ?? f.message ?? f.rule ?? JSON.stringify(f))}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
