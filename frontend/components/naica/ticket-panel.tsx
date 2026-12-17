"use client";

import { useCallback, useEffect, useState } from "react";
import { Ticket, Mail, RotateCcw, ChevronDown, ChevronRight, AlertCircle, CheckCircle2, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { apiGet, apiPost, type TicketItem, type TicketCreateResponse, type TicketsListing } from "@/lib/api";
import { ticketDeliveryLabel, ticketLifecycleLabel, ticketOutcome, ticketRequestErrorMessage } from "@/lib/truth";
import { HelpHint } from "./help-hint";
import { deliveryFailureHint } from "@/lib/errors";
import { cn } from "@/lib/utils";
import { Timestamp } from "@/components/naica/bits";

function deliveryBadgeLabel(state?: string | null, mode?: string | null): string {
  if (state === "SENT") return mode === "mock" ? "Envoi simulé" : "Envoyé";
  if (state === "FAILED") return "Échec d'envoi";
  return ticketDeliveryLabel(state, mode);
}

/**
 * Ticket GLPI d'une alerte ou d'un incident canonique.
 * - le destinataire affiché vient du BACKEND (aucune adresse codée en dur) ;
 * - la référence affichée est la référence LOCALE NAICA : le collecteur GLPI ne renvoie aucun numéro ;
 * - le succès reflète l'état de livraison réel (jamais « transmis » si la livraison a échoué) ;
 * - si un ticket existe déjà : affiché d'emblée, option « ticket supplémentaire » explicite.
 */
export function TicketPanel({
  entityType,
  entityId,
  canOp,
  canCreate = true,
}: {
  entityType: "incident" | "alert";
  entityId: string;
  canOp: boolean;
  canCreate?: boolean;
}) {
  const base = entityType === "incident" ? `/api/v1/incidents/${encodeURIComponent(entityId)}` : `/api/v1/alerts/${encodeURIComponent(entityId)}`;
  const [listing, setListing] = useState<TicketsListing | null>(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ tone: "success" | "info" | "error"; text: string } | null>(null);

  const load = useCallback(() => {
    apiGet<TicketsListing>(`${base}/tickets`, { fresh: true })
      .then((res) => {
        setListing(res);
        // Forme fonctionnelle : `open` ne fait pas partie des dépendances (sinon chaque ouverture relançait la requête).
        if (res?.tickets?.length) setOpen((cur) => cur ?? res.tickets[0].id);
      })
      .catch((e) => setMsg({ tone: "error", text: ticketRequestErrorMessage(String(e)) }));
  }, [base]);

  useEffect(() => {
    load();
  }, [load]);

  async function create(additional: boolean) {
    if (busy) return;
    const dest = listing?.recipient ? ` à ${listing.recipient}` : "";
    const q = additional
      ? `Créer un ticket SUPPLÉMENTAIRE pour cet élément${dest} ? Un ticket existe déjà.`
      : `Transmettre cet élément sous forme de ticket GLPI${dest} ?`;
    if (!confirm(q)) return;
    setBusy(true);
    setMsg(null);
    try {
      const res = await apiPost<TicketCreateResponse>(`${base}/tickets`, { additional });
      setMsg(ticketOutcome(res));
    } catch (e) {
      setMsg({ tone: "error", text: ticketRequestErrorMessage(String(e)) });
    } finally {
      setBusy(false);
      load();
    }
  }

  async function retry(t: TicketItem) {
    if (busy) return;
    setBusy(true);
    setMsg(null);
    try {
      const res = await apiPost<TicketCreateResponse>(`/api/v1/tickets/${encodeURIComponent(t.id)}/retry`, {});
      setMsg(ticketOutcome({ ...res, created_new: true }));
    } catch (e) {
      setMsg({ tone: "error", text: ticketRequestErrorMessage(String(e)) });
    } finally {
      setBusy(false);
      load();
    }
  }

  const tickets = listing?.tickets ?? [];
  const configured = listing ? listing.recipient_configured !== false && !!listing.recipient : true;
  const disabled = listing?.capabilities?.enabled === false;

  return (
    <div className="rounded-lg border border-border bg-card p-3 space-y-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-foreground">
          <Ticket className="size-4 text-primary" /> Ticket GLPI <HelpHint term="ticket" />
        </div>
        {canOp && canCreate && tickets.length === 0 && (
          <Button size="sm" variant="outline" className="h-7 text-xs gap-1" onClick={() => create(false)}
                  disabled={busy || !configured || disabled}
                  title={!configured ? "Aucun destinataire de ticket n'est configuré (administrateur)" : undefined}>
            {busy ? <Loader2 className="size-3.5 animate-spin" /> : <Mail className="size-3.5" />}
            {busy ? "Création…" : "Créer un ticket GLPI"}
          </Button>
        )}
      </div>

      {listing && (
        <p className="text-[11px] text-muted-foreground">
          {listing.recipient
            ? <>Destinataire configuré : <span className="font-mono">{listing.recipient}</span> (canal : collecteur GLPI par courriel)</>
            : <span className="text-amber-700 dark:text-amber-400">Aucun destinataire de ticket configuré — création impossible.</span>}
        </p>
      )}

      {msg && (
        <div className={cn("flex items-start gap-2 rounded p-2 border",
          msg.tone === "success" && "bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-400",
          msg.tone === "info" && "bg-blue-500/10 border-blue-500/30 text-blue-700 dark:text-blue-300",
          msg.tone === "error" && "bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-400")}>
          {msg.tone === "success" ? <CheckCircle2 className="size-3.5 mt-0.5 shrink-0" /> : <AlertCircle className="size-3.5 mt-0.5 shrink-0" />}
          <span>{msg.text}</span>
        </div>
      )}

      {tickets.length === 0 && listing && <p className="text-muted-foreground">Aucun ticket émis pour cet élément.</p>}

      {tickets.map((t) => (
        <div key={t.id} className="rounded border border-border/60 bg-muted/20 p-2 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-muted-foreground">Référence locale NAICA :</span>
            <span className="font-mono font-semibold">{t.local_reference || t.id}</span>
            <span className={cn("rounded px-1.5 py-0.5 text-[10px] font-medium",
              t.delivery_state === "SENT" ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                : t.delivery_state === "FAILED" ? "bg-red-500/10 text-red-700 dark:text-red-400" : "bg-amber-500/10 text-amber-700 dark:text-amber-400")}>
              {deliveryBadgeLabel(t.delivery_state, t.delivery_mode)}
            </span>
            <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">{ticketLifecycleLabel(t.status)}</span>
            <button className="ml-auto inline-flex items-center gap-0.5 text-primary" onClick={() => setOpen(open === t.id ? null : t.id)}>
              {open === t.id ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />} {open === t.id ? "Masquer" : "Voir le ticket"}
            </button>
          </div>
          {t.delivery_state === "FAILED" && (
            <div className="flex flex-wrap items-center gap-2 text-red-700 dark:text-red-400">
              <span>
                Échec d&apos;envoi : {t.failure_reason || "motif inconnu"} ({t.send_attempts} tentative(s)).{" "}
                <span className="text-muted-foreground">{deliveryFailureHint(t.failure_reason)}</span>
              </span>
              {canOp && (
                <Button size="sm" variant="outline" className="h-6 px-2 text-[11px] gap-1" onClick={() => retry(t)} disabled={busy}>
                  <RotateCcw className="size-3" /> Relancer l&apos;envoi
                </Button>
              )}
            </div>
          )}
          {open === t.id && (
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[11px] text-muted-foreground pt-1 border-t border-border/40">
              <dt className="font-medium text-foreground">Destinataire</dt><dd className="font-mono">{t.recipient_email}</dd>
              <dt className="font-medium text-foreground">Fournisseur</dt><dd>{t.provider ? `${t.provider} (${t.provider_source ?? "?"}${typeof t.provider_confidence === "number" ? ` · certitude ${Math.round(t.provider_confidence * 100)}%` : ""})` : "Non spécifique"}</dd>
              <dt className="font-medium text-foreground">État local</dt><dd>{ticketLifecycleLabel(t.status)}</dd>
              <dt className="font-medium text-foreground">Livraison</dt><dd>{deliveryBadgeLabel(t.delivery_state, t.delivery_mode)} ({t.send_attempts ?? 1} tentative(s))</dd>
              {t.failure_reason && <><dt className="font-medium text-red-700 dark:text-red-400">Motif d&apos;échec</dt><dd className="text-red-700 dark:text-red-400">{t.failure_reason}</dd></>}
              <dt className="font-medium text-foreground">Créé le</dt><dd><Timestamp value={t.created_at} /> par {t.created_by}{t.source === "auto" ? " (politique automatique)" : " (création manuelle)"}</dd>
              <dt className="font-medium text-foreground">Transmis le</dt><dd>{t.sent_at ? <Timestamp value={t.sent_at} /> : "non transmis"}</dd>
              <dt className="font-medium text-foreground">Canal</dt><dd>Collecteur GLPI par courriel (Mail-to-Ticket)</dd>
              <dt className="font-medium text-foreground">Réf. externe GLPI</dt><dd>{t.external_reference ? t.external_reference : "non disponible (aucun retour GLPI)"}</dd>
              <dt className="font-medium text-foreground">Objet</dt><dd className="break-all">{t.subject}</dd>
            </dl>
          )}
        </div>
      ))}

      {canOp && canCreate && tickets.length > 0 && (
        <div className="pt-1">
          <button className="text-[11px] text-muted-foreground hover:text-foreground underline" onClick={() => create(true)} disabled={busy}>
            + Créer un ticket supplémentaire pour cet élément
          </button>
        </div>
      )}
    </div>
  );
}
