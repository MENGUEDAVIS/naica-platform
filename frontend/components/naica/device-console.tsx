"use client";

import Link from "next/link";

import { useEffect, useState } from "react";
import { Terminal, Play, ShieldCheck, Send, Loader2, Lock } from "lucide-react";
import { apiGet, apiPost, hasRole, type ShowResult, type ExecResult } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { isLiveApplyLocked, directApplyNeedsChange, LIVE_APPLY_LOCK_MESSAGE, type EditCapabilities } from "@/lib/truth";

const TERMINAL_STATUSES = new Set(["success", "failed", "refused", "dry_run_ok"]);

export function DeviceConsole({ hostname }: { hostname: string }) {
  const [mode, setMode] = useState<"read" | "edit">("read");
  const canEdit = hasRole("operator");

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <ModeButton active={mode === "read"} onClick={() => setMode("read")} icon={Terminal}>
          Console (lecture)
        </ModeButton>
        {canEdit && (
          <ModeButton active={mode === "edit"} onClick={() => setMode("edit")} icon={ShieldCheck}>
            Édition (configuration)
          </ModeButton>
        )}
      </div>
      {mode === "edit" && canEdit ? (
        <EditConsole hostname={hostname} />
      ) : (
        <ReadConsole hostname={hostname} canEdit={canEdit} />
      )}
    </div>
  );
}

function ModeButton({
  active,
  onClick,
  icon: Icon,
  children,
}: {
  active: boolean;
  onClick: () => void;
  icon: typeof Terminal;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      className={cn(
        "flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs transition-colors",
        active
          ? "border-primary bg-primary text-primary-foreground"
          : "border-border bg-card text-muted-foreground hover:bg-muted"
      )}
    >
      <Icon className="size-3.5" />
      {children}
    </button>
  );
}

function ReadConsole({ hostname, canEdit }: { hostname: string; canEdit: boolean }) {
  const [cmd, setCmd] = useState("show version");
  const [out, setOut] = useState("");
  const [busy, setBusy] = useState(false);

  if (!canEdit)
    return (
      <div className="rounded-lg border border-border bg-card p-4 text-sm text-muted-foreground">
        La console (exécution de commandes sur l&apos;équipement) est réservée aux rôles
        <strong> operator</strong> et <strong>admin</strong>. Votre compte est en lecture seule
        (viewer).
      </div>
    );

  async function run() {
    if (!cmd.trim() || busy) return;
    setBusy(true);
    setOut((o) => o + `\n$ ${cmd}\n`);
    try {
      const res = await apiPost<ShowResult>(`/api/v1/device/${hostname}/show`, { command: cmd });
      setOut((o) => o + (res.ok ? res.output ?? "" : `Erreur : ${res.error}`) + "\n");
    } catch (e) {
      setOut((o) => o + `Erreur : ${String(e)}\n`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2">
        <Input
          value={cmd}
          onChange={(e) => setCmd(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && run()}
          placeholder="show ip interface brief, ping 8.8.8.8…"
          className="font-mono text-xs"
          disabled={busy}
        />
        <Button onClick={run} disabled={busy} size="sm">
          <Play className="size-4" /> Exécuter
        </Button>
      </div>
      <pre className="h-80 overflow-auto rounded-lg border border-border bg-zinc-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
        {out || "Console lecture seule — commandes de consultation uniquement (show, ping, traceroute…)."}
      </pre>
      <p className="text-[11px] text-muted-foreground">
        Seules les commandes de consultation sont autorisées. Aucune modification n&apos;est possible ici.
      </p>
    </div>
  );
}

type JobPoll = ExecResult & {
  output?: string;
  error?: string;
  message?: string;
};

async function pollJob(jobId: number, onTick: (j: JobPoll) => void, maxMs = 180_000): Promise<JobPoll> {
  const start = Date.now();
  let last: JobPoll = { job_id: jobId, status: "queued", ok: true };
  while (Date.now() - start < maxMs) {
    const j = await apiGet<JobPoll>(`/api/v1/jobs/${jobId}`, { fresh: true });
    last = j;
    onTick(j);
    if (j.status && TERMINAL_STATUSES.has(j.status)) return j;
    await new Promise((r) => setTimeout(r, 1500));
  }
  return { ...last, status: last.status ?? "timeout", ok: false, errors: ["Délai dépassé en attendant le job"] };
}

function statusTone(status?: string, ok?: boolean): "good" | "bad" | "busy" {
  if (status === "success" || status === "dry_run_ok") return "good";
  if (status === "queued" || status === "running") return "busy";
  if (status === "failed" || status === "refused" || ok === false) return "bad";
  return "busy";
}

function EditConsole({ hostname }: { hostname: string }) {
  const [commands, setCommands] = useState("");
  const [saveConfig, setSaveConfig] = useState(false);
  const [res, setRes] = useState<JobPoll | null>(null);
  const [busy, setBusy] = useState(false);
  // Fail-closed : tant que la capacité n'est pas lue (ou en cas d'erreur), l'apply reste verrouillé.
  const [cap, setCap] = useState<EditCapabilities | null>(null);
  const liveLocked = isLiveApplyLocked(cap);
  const needsChange = directApplyNeedsChange(cap);

  useEffect(() => {
    let alive = true;
    apiGet<EditCapabilities>("/api/v1/edit/capabilities", { fresh: true })
      .then((c) => alive && setCap(c))
      .catch(() => alive && setCap(null));
    return () => {
      alive = false;
    };
  }, []);

  async function submit(dryRun: boolean) {
    if (!commands.trim() || busy) return;
    if (!dryRun && needsChange) return;   // le serveur refuse aussi (403 APPROVED_CHANGE_REQUIRED)
    if (!dryRun && liveLocked) return; // le serveur refuse de toute façon (403 LIVE_CONFIG_APPLY_LOCKED)
    if (!dryRun && !confirm("Appliquer réellement ces commandes sur l'équipement ?")) return;
    setBusy(true);
    setRes(null);
    try {
      const r = await apiPost<JobPoll>(`/api/v1/device/${hostname}/exec`, {
        commands,
        dry_run: dryRun,
        save_config: saveConfig,
      });
      setRes(r);

      // Apply réel : le backend met le job en file — on poll jusqu'au résultat final
      if (!dryRun && r.job_id && (r.status === "queued" || r.status === "running")) {
        const final = await pollJob(r.job_id, setRes);
        setRes(final);
      }
    } catch (e) {
      const locked = String(e).includes("→ 403");
      setRes({
        ok: false,
        status: locked ? "refused" : "failed",
        errors: [locked ? LIVE_APPLY_LOCK_MESSAGE : String(e)],
      });
    } finally {
      setBusy(false);
    }
  }

  const tone = statusTone(res?.status, res?.ok);
  const allErrors = [
    ...(res?.errors ?? []),
    ...((res?.violations as string[] | undefined) ?? []),
    ...(res?.error ? [res.error] : []),
  ].filter(Boolean);

  return (
    <div className="space-y-2">
      <textarea
        value={commands}
        onChange={(e) => setCommands(e.target.value)}
        placeholder={
          "enable secret MonMotDePasseFort\n" +
          "service password-encryption\n" +
          "! une commande par ligne — remplacez les <PLACEHOLDERS>"
        }
        className="h-40 w-full rounded-lg border border-border bg-zinc-950 p-3 font-mono text-xs text-zinc-100 outline-none focus:ring-1 focus:ring-primary"
        disabled={busy}
      />
      {liveLocked && (
        <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-700 dark:text-amber-400">
          <Lock className="mt-0.5 size-3.5 shrink-0" />
          <p>{cap?.reason || LIVE_APPLY_LOCK_MESSAGE}</p>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={() => submit(true)} disabled={busy} variant="secondary" size="sm">
          <ShieldCheck className="size-4" /> Valider (dry-run)
        </Button>
        {needsChange ? (
          <Link href="/changements" className="rounded-md border border-border px-3 py-1.5 text-xs underline">
            Pour appliquer : créer une demande de changement
          </Link>
        ) : (<Button
          onClick={() => submit(false)}
          disabled={busy || liveLocked}
          size="sm"
          title={liveLocked ? LIVE_APPLY_LOCK_MESSAGE : undefined}
        >
          {busy ? <Loader2 className="size-4 animate-spin" /> : liveLocked ? <Lock className="size-4" /> : <Send className="size-4" />}
          {busy ? "Application…" : liveLocked ? "Appliquer (verrouillé)" : "Appliquer"}
        </Button>)}
        <label className="ml-2 flex items-center gap-1.5 text-xs text-muted-foreground">
          <input
            type="checkbox"
            checked={saveConfig}
            onChange={(e) => setSaveConfig(e.target.checked)}
            disabled={busy}
          />
          write memory (rend le changement permanent)
        </label>
      </div>

      {res && (
        <div
          className={cn(
            "rounded-lg border p-3 text-xs",
            tone === "good" && "border-emerald-500/20 bg-emerald-500/10",
            tone === "bad" && "border-red-500/20 bg-red-500/10",
            tone === "busy" && "border-amber-500/20 bg-amber-500/10"
          )}
        >
          <p className="mb-1 flex items-center gap-2 font-medium">
            {(res.status === "queued" || res.status === "running") && (
              <Loader2 className="size-3.5 animate-spin" />
            )}
            {res.message || res.status || (res.ok ? "OK" : "Échec")}
            {res.job_id ? ` · job #${res.job_id}` : ""}
          </p>
          {allErrors.map((e, i) => (
            <p key={i} className="text-red-500">
              • {e}
            </p>
          ))}
          {res.warnings?.map((w, i) => (
            <p key={i} className="text-amber-500">
              ⚠ {w}
            </p>
          ))}
          {res.output ? (
            <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap rounded border border-border/50 bg-zinc-950/60 p-2 font-mono text-[11px] text-emerald-300">
              {res.output}
            </pre>
          ) : null}
          {res.diff ? (
            <pre className="mt-2 overflow-auto whitespace-pre-wrap font-mono">{String(res.diff)}</pre>
          ) : null}
        </div>
      )}
      <div className="space-y-1 text-[11px] text-muted-foreground">
        <p>
          <strong>Dry-run</strong> : valide les garde-fous sans rien envoyer.{" "}
          <strong>Appliquer</strong> : demande approuvée → backup → config avec retour automatique → contrôle → confirmation →
          (optionnel) write memory → re-collecte + re-score. Rôle <em>operator</em>/<em>admin</em> requis.
        </p>
        <p>
          Pour <code className="rounded bg-muted px-1">enable secret</code>, saisissez le{" "}
          <strong>vrai</strong> mot de passe (pas le texte{" "}
          <code className="rounded bg-muted px-1">&lt;MOTDEPASSE&gt;</code> de la remédiation). NAICA
          mettra à jour le coffre pour les prochaines sessions.
        </p>
      </div>
    </div>
  );
}
