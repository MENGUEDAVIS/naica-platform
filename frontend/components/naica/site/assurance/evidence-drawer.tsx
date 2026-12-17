"use client";

import { X, Shield, Clock, Hash, Cpu, FileText, CheckCircle2, AlertTriangle } from "lucide-react";
import { Modal } from "@/components/naica/modal";

export interface DrawerEvidenceData {
  title: string;
  category?: string;
  device?: string;
  role?: string;
  source?: string;
  sessionId?: string | null;
  observedAt?: string | null;
  /** true = obsolète, false = frais, null/undefined = inconnu (jamais présumé frais). */
  stale?: boolean | null;
  /** null/undefined = inconnue : n'est jamais remplacée par une valeur par défaut. */
  confidence?: number | null;
  excerpts?: string[];
  rawSafeText?: string;
  note?: string;
}

interface EvidenceDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  data: DrawerEvidenceData | null;
}

export function EvidenceDrawer({ isOpen, onClose, data }: EvidenceDrawerProps) {
  if (!isOpen || !data) return null;

  return (
    <Modal onClose={onClose} labelledBy="evidence-drawer-title" variant="drawer">
      <div className="flex h-full w-full max-w-xl flex-col border-l border-border bg-card p-6 shadow-2xl animate-in slide-in-from-right duration-200">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-border pb-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="rounded bg-primary/10 px-2 py-0.5 text-xs font-semibold uppercase tracking-wider text-primary">
                {data.category ?? "Preuve d'Assurance"}
              </span>
              {data.stale === true ? (
                <span className="flex items-center gap-1 rounded bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-500">
                  <AlertTriangle className="size-3" /> Obsolète (&gt; 48h)
                </span>
              ) : data.stale === false && data.observedAt ? (
                <span className="flex items-center gap-1 rounded bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-500">
                  <CheckCircle2 className="size-3" /> Fraîche
                </span>
              ) : (
                <span className="flex items-center gap-1 rounded bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground">
                  <AlertTriangle className="size-3" /> Fraîcheur inconnue
                </span>
              )}
            </div>
            <h2 id="evidence-drawer-title" className="mt-1.5 text-base font-semibold leading-tight">{data.title}</h2>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <X className="size-5" />
          </button>
        </div>

        {/* Content */}
        <div className="flex-1 space-y-5 overflow-y-auto py-4 text-xs">
          {/* Metadata Grid */}
          <div className="grid grid-cols-2 gap-3 rounded-lg border border-border/60 bg-muted/30 p-3">
            <div>
              <p className="flex items-center gap-1 text-[11px] text-muted-foreground">
                <Cpu className="size-3" /> Équipement cible
              </p>
              <p className="font-mono font-medium">{data.device ?? "Non spécifié"}</p>
              {data.role && <p className="text-[10px] text-muted-foreground">Rôle : {data.role}</p>}
            </div>
            <div>
              <p className="flex items-center gap-1 text-[11px] text-muted-foreground">
                <Clock className="size-3" /> Observé le
              </p>
              <p className="font-medium">{data.observedAt ?? "Non disponible"}</p>
            </div>
            <div>
              <p className="flex items-center gap-1 text-[11px] text-muted-foreground">
                <FileText className="size-3" /> Commande / Source
              </p>
              <p className="font-mono font-medium">{data.source ?? "Non disponible"}</p>
            </div>
            <div>
              <p className="flex items-center gap-1 text-[11px] text-muted-foreground">
                <Hash className="size-3" /> Session de découverte
              </p>
              {data.sessionId ? (
                <p className="font-mono font-medium">{data.sessionId}</p>
              ) : (
                <p className="font-medium text-muted-foreground">Non disponible — provenance inconnue</p>
              )}
            </div>
            {typeof data.confidence === "number" ? (
              <div className="col-span-2">
                <p className="flex items-center gap-1 text-[11px] text-muted-foreground">
                  <Shield className="size-3" /> Indice de confiance
                </p>
                <div className="mt-1 flex items-center gap-2">
                  <div className="h-1.5 flex-1 rounded-full bg-muted">
                    <div
                      className="h-1.5 rounded-full bg-primary"
                      style={{ width: `${Math.round(data.confidence * 100)}%` }}
                    />
                  </div>
                  <span className="font-mono text-[11px]">{Math.round(data.confidence * 100)}%</span>
                </div>
              </div>
            ) : (
              <div className="col-span-2">
                <p className="flex items-center gap-1 text-[11px] text-muted-foreground">
                  <Shield className="size-3" /> Indice de confiance
                </p>
                <p className="font-medium text-muted-foreground">Non disponible</p>
              </div>
            )}
          </div>

          {/* Note or Reason */}
          {data.note && (
            <div className="rounded-lg border border-border/80 bg-background p-3">
              <p className="font-medium text-muted-foreground">Justification & Contexte :</p>
              <p className="mt-1 leading-relaxed">{data.note}</p>
            </div>
          )}

          {/* Excerpts */}
          {data.excerpts && data.excerpts.length > 0 && (
            <div>
              <p className="mb-1.5 font-medium text-muted-foreground">Lignes de configuration extraites :</p>
              <div className="rounded-lg border border-border bg-black/90 p-3 font-mono text-[11px] text-emerald-400">
                {data.excerpts.map((line, idx) => (
                  <div key={idx} className="flex gap-2">
                    <span className="select-none text-muted-foreground/40">{idx + 1}</span>
                    <span className="break-all">{line}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Raw Safe Text */}
          {data.rawSafeText && (
            <div>
              <p className="mb-1.5 font-medium text-muted-foreground">Extrait brut de sortie :</p>
              <pre className="max-h-60 overflow-x-auto rounded-lg border border-border bg-muted/40 p-3 font-mono text-[11px] leading-relaxed">
                {data.rawSafeText}
              </pre>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="border-t border-border pt-3 text-right">
          <button
            onClick={onClose}
            className="rounded-lg bg-muted px-4 py-1.5 text-xs font-medium hover:bg-muted/80"
          >
            Fermer l&apos;inspecteur
          </button>
        </div>
      </div>
    </Modal>
  );
}
