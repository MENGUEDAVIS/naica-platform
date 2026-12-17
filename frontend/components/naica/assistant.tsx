"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Send, Bot, User, Database, ExternalLink, Plus, Trash2, MessageSquare, ScanSearch, FileDown, ShieldCheck } from "lucide-react";
import {
  apiGet,
  apiPost,
  apiDelete,
  downloadPost,
  type AiMeta,
  type AssistantResponse,
  type AssistantSource,
  type ChatSessionItem,
  type ChatMessageItem,
  type DeviceRow,
  getAccess,
} from "@/lib/api";
import { canRunFullAudit } from "@/lib/access";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { MarkdownText } from "@/components/naica/markdown-text";
import { cn } from "@/lib/utils";
import { AI_DISCLAIMER, groundingView } from "@/lib/truth";

const SESSION_KEY = "naica_chat_session_id";

interface Msg {
  role: "user" | "assistant";
  content: string;
  grounded?: boolean;
  llm?: boolean;
  /** État d'ancrage honnête (naica.ai_meta) ; absent = origine non enregistrée. */
  groundingState?: string;
  aiGenerated?: boolean;
  aiFallback?: boolean;
  sourcesLabel?: string;
  model?: string | null;
  providerMode?: string | null;
  sources?: AssistantSource[];
  audit?: boolean;
}

/** Métadonnées IA d'une réponse API -> champs d'affichage du message. */
function aiFields(r: Partial<AiMeta> & { grounded?: boolean; llm_used?: boolean }): Partial<Msg> {
  return {
    grounded: r.grounded,
    llm: r.llm_used,
    groundingState: r.grounding_state,
    aiGenerated: r.ai_generated,
    aiFallback: r.ai_fallback,
    sourcesLabel: r.sources_label,
    model: r.model,
    providerMode: r.provider_mode,
  };
}

function scoreTone(score?: number | null) {
  if (score === null || score === undefined) return "text-muted-foreground";
  return score >= 80 ? "text-emerald-500" : score >= 50 ? "text-amber-500" : "text-red-500";
}

function SourceLinks({ sources }: { sources: AssistantSource[] }) {
  const seen = new Set<string>();
  const devices = sources.filter((s) => {
    const h = s.hostname;
    if (!h || seen.has(h)) return false;
    seen.add(h);
    return true;
  });
  if (devices.length === 0) return null;
  return (
    <div className="mt-2 border-t border-border pt-2">
      <p className="mb-1 text-[11px] font-medium text-muted-foreground">Equipements concernes</p>
      <div className="flex flex-wrap gap-1.5">
        {devices.map((s) => (
          <Link
            key={s.hostname}
            href={`/device/${encodeURIComponent(String(s.hostname))}`}
            className="inline-flex items-center gap-1 rounded-md border border-border bg-background px-1.5 py-0.5 text-[11px] hover:bg-accent"
          >
            <span className="font-medium">{s.hostname}</span>
            {typeof s.score === "number" && (
              <span className={cn("tabular-nums", scoreTone(s.score))}>{s.score}%</span>
            )}
            <ExternalLink className="size-3 text-muted-foreground" />
          </Link>
        ))}
      </div>
    </div>
  );
}

function toMsgs(rows: ChatMessageItem[]): Msg[] {
  return rows.map((m) => ({
    role: m.role,
    content: m.content,
    // Historique : l'origine vient des métadonnées enregistrées ; absentes = non enregistrée (jamais « ancré »).
    ...(m.role === "assistant" && m.ai ? aiFields(m.ai as Partial<AiMeta> & { grounded?: boolean }) : {}),
    sources: m.sources ?? [],
  }));
}

export function AssistantContent({ compact = false, initialInput = "", allowAudit }: { compact?: boolean; initialInput?: string; allowAudit?: boolean } = {}) {
  // Chargé après connexion : sans valeur fournie, le droit est relu dans la session.
  const [auditAllowed, setAuditAllowed] = useState(allowAudit ?? false);
  useEffect(() => {
    setAuditAllowed(allowAudit ?? canRunFullAudit(getAccess()));
  }, [allowAudit]);
  const [sessions, setSessions] = useState<ChatSessionItem[]>([]);
  const [messages, setMessages] = useState<Msg[]>([]);
  const [input, setInput] = useState(initialInput);
  const [busy, setBusy] = useState(false);
  const [auditing, setAuditing] = useState(false);
  const [loadingSession, setLoadingSession] = useState(false);
  const sessionRef = useRef<number | undefined>(undefined);
  const bottomRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const [devices, setDevices] = useState<DeviceRow[]>([]);
  const [mention, setMention] = useState<{ query: string; start: number } | null>(null);
  const [mIdx, setMIdx] = useState(0);

  useEffect(() => {
    apiGet<{ items: DeviceRow[] }>("/api/v1/devices").then((d) => setDevices(d.items ?? [])).catch(() => {});
  }, []);

  const mentionMatches = mention
    ? devices
        .filter((d) => d.hostname.toLowerCase().includes(mention.query.toLowerCase()))
        .slice(0, 6)
    : [];

  function onInputChange(e: React.ChangeEvent<HTMLInputElement>) {
    const v = e.target.value;
    setInput(v);
    const caret = e.target.selectionStart ?? v.length;
    let i = caret - 1;
    while (i >= 0 && !/\s/.test(v[i])) i--;
    const start = i + 1;
    const token = v.slice(start, caret);
    setMention(token.startsWith("@") ? { query: token.slice(1), start } : null);
    setMIdx(0);
  }

  function selectMention(hostname: string) {
    if (!mention) return;
    const el = inputRef.current;
    const caret = el?.selectionStart ?? input.length;
    const before = input.slice(0, mention.start);
    const after = input.slice(caret);
    const inserted = `@${hostname} `;
    setInput(before + inserted + after);
    setMention(null);
    requestAnimationFrame(() => {
      el?.focus();
      const pos = (before + inserted).length;
      el?.setSelectionRange(pos, pos);
    });
  }

  function onInputKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (mention && mentionMatches.length > 0) {
      if (e.key === "ArrowDown") { e.preventDefault(); setMIdx((mIdx + 1) % mentionMatches.length); return; }
      if (e.key === "ArrowUp") { e.preventDefault(); setMIdx((mIdx - 1 + mentionMatches.length) % mentionMatches.length); return; }
      if (e.key === "Enter" || e.key === "Tab") { e.preventDefault(); selectMention(mentionMatches[mIdx].hostname); return; }
      if (e.key === "Escape") { setMention(null); return; }
    }
    if (e.key === "Enter") send();
  }

  const loadSessions = useCallback(async () => {
    try {
      const res = await apiGet<{ items: ChatSessionItem[] }>("/api/v1/assistant/sessions", { fresh: true });
      setSessions(res.items ?? []);
    } catch {
      setSessions([]);
    }
  }, []);

  const loadSession = useCallback(async (id: number) => {
    setLoadingSession(true);
    try {
      const res = await apiGet<{ session: ChatSessionItem; messages: ChatMessageItem[] }>(
        `/api/v1/assistant/sessions/${id}`,
        { fresh: true }
      );
      sessionRef.current = id;
      localStorage.setItem(SESSION_KEY, String(id));
      setMessages(toMsgs(res.messages ?? []));
    } catch {
      sessionRef.current = undefined;
      localStorage.removeItem(SESSION_KEY);
      setMessages([]);
    } finally {
      setLoadingSession(false);
    }
  }, []);

  useEffect(() => {
    loadSessions().then(() => {
      const saved = localStorage.getItem(SESSION_KEY);
      if (saved) {
        const id = parseInt(saved, 10);
        if (!Number.isNaN(id)) loadSession(id);
      }
    });
  }, [loadSessions, loadSession]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, busy]);

  function newChat() {
    sessionRef.current = undefined;
    localStorage.removeItem(SESSION_KEY);
    setMessages([]);
    setInput("");
  }

  async function removeSession(id: number) {
    try {
      await apiDelete(`/api/v1/assistant/sessions/${id}`);
      if (sessionRef.current === id) newChat();
      await loadSessions();
    } catch {
      /* ignore */
    }
  }

  // Audit asynchrone : POST démarre la tâche (retour immédiat), puis on interroge le
  // résultat toutes les 3 s. Chaque requête reste courte → pas de timeout proxy (~30 s).
  async function runAuditJob(path: string, userMsg: string) {
    if (busy) return;
    setMessages((m) => [...m, { role: "user", content: userMsg }]);
    setBusy(true);
    setAuditing(true);
    try {
      const start = await apiPost<{ job_id: string }>(path, { session_id: sessionRef.current });
      for (let i = 0; i < 100; i++) {
        await new Promise((r) => setTimeout(r, 3000));
        const j = await apiGet<AssistantResponse & { status: string }>(
          `/api/v1/assistant/audit/job/${start.job_id}`,
          { fresh: true }
        );
        if (j.status !== "running") {
          sessionRef.current = j.session_id ?? sessionRef.current;
          if (sessionRef.current) localStorage.setItem(SESSION_KEY, String(sessionRef.current));
          setMessages((m) => [
            ...m,
            { role: "assistant", content: j.answer, ...aiFields(j), sources: j.sources ?? [], audit: true },
          ]);
          await loadSessions();
          return;
        }
      }
      setMessages((m) => [...m, { role: "assistant", content: "Délai dépassé pour la génération de l'audit." }]);
    } catch (e) {
      setMessages((m) => [...m, { role: "assistant", content: `Erreur : ${String(e)}` }]);
    } finally {
      setBusy(false);
      setAuditing(false);
    }
  }

  async function runAudit() {
    return runAuditJob("/api/v1/assistant/audit", "Analyse globale du parc");
  }
  async function runTypeAudit() {
    return runAuditJob("/api/v1/assistant/audit/by-type", "Configuration standardisée par type d'équipement");
  }

  async function exportPdf(content: string) {
    try {
      await downloadPost("/api/v1/assistant/pdf", { content }, "NAICA_audit.pdf");
    } catch {
      /* ignore */
    }
  }

  // Chat asynchrone : POST démarre la génération (retour immédiat avec un job_id),
  // puis on interroge le résultat toutes les 2 s. Le LLM peut mettre 40-60 s (surtout
  // avec un équipement taggé @ = contexte enrichi) : chaque requête reste courte, donc
  // pas de timeout du proxy front (~30 s).
  async function send() {
    const q = input.trim();
    if (!q || busy) return;
    setInput("");
    setMention(null);
    setMessages((m) => [...m, { role: "user", content: q }]);
    setBusy(true);
    try {
      const start = await apiPost<{ job_id: string }>("/api/v1/assistant", {
        question: q,
        session_id: sessionRef.current,
      });
      for (let i = 0; i < 100; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        const res = await apiGet<AssistantResponse & { status: string }>(
          `/api/v1/assistant/job/${start.job_id}`,
          { fresh: true }
        );
        if (res.status !== "running") {
          sessionRef.current = res.session_id ?? sessionRef.current;
          if (sessionRef.current) {
            localStorage.setItem(SESSION_KEY, String(sessionRef.current));
          }
          setMessages((m) => [
            ...m,
            {
              role: "assistant",
              content: res.answer,
              ...aiFields(res),
              sources: res.sources ?? [],
            },
          ]);
          await loadSessions();
          return;
        }
      }
      setMessages((m) => [...m, { role: "assistant", content: "Délai dépassé pour la génération de la réponse." }]);
    } catch (e) {
      setMessages((m) => [...m, { role: "assistant", content: `Erreur : ${String(e)}` }]);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex h-full w-full min-h-0">
      <aside className={cn("hidden w-56 shrink-0 flex-col border-r border-border bg-card/50", !compact && "md:flex")}>
        <div className="flex items-center justify-between border-b border-border px-3 py-2">
          <span className="text-xs font-medium text-muted-foreground">Conversations</span>
          <Button variant="ghost" size="icon" className="size-7" onClick={newChat} title="Nouvelle conversation">
            <Plus className="size-4" />
          </Button>
        </div>
        <div className="flex-1 overflow-y-auto p-2 space-y-1">
          {sessions.length === 0 && (
            <p className="px-2 py-4 text-xs text-muted-foreground">Aucune conversation</p>
          )}
          {sessions.map((s) => (
            <div
              key={s.id}
              className={cn(
                "group flex items-start gap-1 rounded-md border px-2 py-1.5 text-left",
                sessionRef.current === s.id ? "border-primary bg-primary/5" : "border-transparent hover:bg-muted"
              )}
            >
              <button
                type="button"
                className="min-w-0 flex-1 text-left"
                onClick={() => loadSession(s.id)}
              >
                <p className="truncate text-xs font-medium">{s.title || "Conversation"}</p>
                <p className="text-[10px] text-muted-foreground">
                  {s.message_count ?? 0} message(s)
                </p>
              </button>
              <button
                type="button"
                className="opacity-0 group-hover:opacity-100 p-0.5 text-muted-foreground hover:text-red-500"
                onClick={() => removeSession(s.id)}
                title="Supprimer"
              >
                <Trash2 className="size-3.5" />
              </button>
            </div>
          ))}
        </div>
      </aside>

      <div className="flex min-h-0 flex-1 flex-col">
        <div className={cn("flex items-center gap-2 border-b border-border px-4 py-2", !compact && "md:hidden")}>
          <MessageSquare className="size-4 text-muted-foreground" />
          <Button variant="outline" size="sm" onClick={newChat}>
            <Plus className="size-3.5 mr-1" /> Nouveau
          </Button>
        </div>

        <div className="flex-1 overflow-y-auto p-4">
          <div className="mx-auto max-w-3xl space-y-4">
            {loadingSession && (
              <p className="text-center text-xs text-muted-foreground">Chargement de la conversation...</p>
            )}
            {!loadingSession && messages.length === 0 && (
              <div className="rounded-xl border border-border bg-card p-6 text-sm text-muted-foreground">
                <p className="mb-2 font-medium text-foreground">Assistant NAICA</p>
                Conversations persistantes par utilisateur. Posez une question sur le parc, la conformite
                ou les vulnerabilites.
                {auditAllowed && !compact && (<>
                <div className="mt-3 flex flex-wrap gap-2">
                  <Button onClick={runAudit} disabled={busy} size="sm">
                    <ScanSearch className="size-4" /> Analyse globale du parc
                  </Button>
                  <Button onClick={runTypeAudit} disabled={busy} size="sm" variant="outline">
                    <ShieldCheck className="size-4" /> Config standardisée par type
                  </Button>
                </div>
                <p className="mt-1 text-[11px] text-muted-foreground">
                  Audit de toute la base (écarts systémiques, durcissement, CVE) ou génération des configurations types par rôle d&apos;équipement.
                </p>
                </>)}
                <div className="mt-3 flex flex-wrap gap-2">
                  {[
                    "Quels equipements ont un score inferieur a 20 ?",
                    "Combien de CVE critiques sur Bonaberi ?",
                    "Quelles regles CIS sont le plus enfreintes ?",
                  ].map((s) => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => setInput(s)}
                      className="rounded-md border border-border bg-muted px-2 py-1 text-xs hover:bg-accent"
                    >
                      {s}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {messages.map((m, i) => (
              <div key={i} className={cn("flex gap-3", m.role === "user" && "flex-row-reverse")}>
                <div
                  className={cn(
                    "flex size-8 shrink-0 items-center justify-center rounded-lg border border-border",
                    m.role === "assistant" ? "bg-primary text-primary-foreground" : "bg-muted"
                  )}
                >
                  {m.role === "assistant" ? <Bot className="size-4" /> : <User className="size-4" />}
                </div>
                <div
                  className={cn(
                    "max-w-[80%] rounded-xl border border-border px-3 py-2 text-sm",
                    m.role === "assistant" ? "bg-card" : "bg-muted"
                  )}
                >
                  {m.role === "assistant" ? (
                    <MarkdownText text={m.content} />
                  ) : (
                    <p className="whitespace-pre-wrap">{m.content}</p>
                  )}
                  {m.role === "assistant" && m.aiGenerated && (
                    <p className="mb-1.5 text-[11px] font-medium text-amber-700 dark:text-amber-400">
                      {AI_DISCLAIMER}
                      {m.model ? ` · ${m.model}` : ""}
                      {m.providerMode === "remote" ? " (traitement hors site)" : m.providerMode === "local" ? " (traitement sur site)" : ""}
                    </p>
                  )}
                  {m.role === "assistant" && (
                    <>
                      <div className="mt-2 flex items-center gap-2 text-[11px] text-muted-foreground">
                        <Database className="size-3" />
                        {m.groundingState ? (
                          <span
                            className={cn(
                              "rounded px-1.5 py-0.5 font-medium",
                              groundingView(m.groundingState).tone === "warn"
                                ? "bg-amber-500/10 text-amber-700 dark:text-amber-400"
                                : "bg-muted text-foreground/80"
                            )}
                            title="L'ancrage d'une réponse IA n'est pas vérifié : les sources sont fournies au modèle, elles ne prouvent pas chaque affirmation."
                          >
                            {groundingView(m.groundingState).badge}
                          </span>
                        ) : (
                          <span className="rounded bg-muted px-1.5 py-0.5">Origine non enregistrée</span>
                        )}
                        {m.sources && m.sources.length > 0 &&
                          ` · ${m.sources.length} ${m.aiGenerated ? (m.sourcesLabel ?? "Sources fournies au modèle").toLowerCase() : "source(s)"}`}
                        {m.aiFallback ? " · IA indisponible, réponse déterministe affichée" : ""}
                        {m.audit && (
                          <button
                            onClick={() => exportPdf(m.content)}
                            className="ml-auto inline-flex items-center gap-1 rounded-md border border-border px-1.5 py-0.5 hover:bg-muted"
                            title="Exporter l'audit en PDF"
                          >
                            <FileDown className="size-3" /> PDF
                          </button>
                        )}
                      </div>
                      {m.sources && m.sources.length > 0 && <SourceLinks sources={m.sources} />}
                    </>
                  )}
                </div>
              </div>
            ))}
            {busy && (
              <p className="text-center text-xs text-muted-foreground">
                {auditing ? "Analyse globale en cours (cela peut prendre 1 à 2 min)…" : "L'assistant reflechit..."}
              </p>
            )}
            <div ref={bottomRef} />
          </div>
        </div>

        <div className="border-t border-border p-3">
          <div className="mx-auto flex max-w-3xl items-center gap-2">
            {auditAllowed && !compact && (
              <Button variant="outline" size="icon" onClick={runAudit} disabled={busy} title="Analyse globale du parc">
                <ScanSearch className="size-4" />
              </Button>
            )}
            <div className="relative flex flex-1 items-center gap-2">
              {mention && mentionMatches.length > 0 && (
                <div className="absolute bottom-full left-0 mb-1 w-80 overflow-hidden rounded-lg border border-border bg-popover shadow-lg">
                  <div className="border-b border-border px-3 py-1 text-[10px] text-muted-foreground">Cibler un équipement</div>
                  {mentionMatches.map((d, i) => (
                    <button
                      key={d.id}
                      type="button"
                      onMouseEnter={() => setMIdx(i)}
                      onClick={() => selectMention(d.hostname)}
                      className={cn(
                        "flex w-full items-center justify-between px-3 py-1.5 text-left text-xs",
                        i === mIdx ? "bg-accent text-accent-foreground" : "hover:bg-muted"
                      )}
                    >
                      <span className="font-medium">{d.hostname}</span>
                      <span className="text-muted-foreground">{d.site ?? ""}{d.role ? ` · ${d.role}` : ""}</span>
                    </button>
                  ))}
                </div>
              )}
              <Input
                ref={inputRef}
                placeholder="Votre question…  (tapez @ pour cibler un équipement)"
                value={input}
                onChange={onInputChange}
                onKeyDown={onInputKeyDown}
                disabled={busy}
              />
            </div>
            <Button onClick={send} disabled={busy || !input.trim()} size="icon">
              <Send className="size-4" />
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}