"use client";

import {
  Network,
  ShieldCheck,
  AlertTriangle,
  Clock,
  TrendingUp,
  Wrench,
  CheckCircle2,
  XCircle,
  HelpCircle,
} from "lucide-react";
import type { SiteAssuranceCards } from "@/lib/api";

interface SummaryCardsProps {
  cards: SiteAssuranceCards;
  onSelectSection?: (sectionId: string) => void;
}

export function SummaryCards({ cards, onSelectSection }: SummaryCardsProps) {
  const { truth, compliance, vulnerabilities, lifecycle, renewal, treatment } = cards;

  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
      {/* 0. Opérations & Alertes */}
      {cards.operations && (
        <div
          onClick={() => onSelectSection?.("operations")}
          className="group cursor-pointer rounded-xl border border-border bg-card p-4 transition-all hover:border-primary/50 hover:shadow-xs"
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <div className="rounded-lg bg-red-500/10 p-2 text-red-500">
                <AlertTriangle className="size-4" />
              </div>
              <h3 className="text-xs font-semibold text-foreground group-hover:text-primary transition-colors">
                {cards.operations.title}
              </h3>
            </div>
            <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
              cards.operations.status === "critical"
                ? "bg-red-500/15 text-red-700 dark:text-red-400 font-bold"
                : cards.operations.status === "warning"
                ? "bg-amber-500/15 text-amber-700 dark:text-amber-400"
                : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
            }`}>
              {cards.operations.status === "critical" ? "Critique" : cards.operations.status === "warning" ? "Attention" : "Opérationnel"}
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-1.5">
            <span className="text-2xl font-bold tracking-tight">{cards.operations.count}</span>
            <span className="text-xs text-muted-foreground">{cards.operations.unit}</span>
          </div>
          <div className="mt-2.5 flex flex-wrap gap-1.5 text-[10px]">
            <span className="rounded bg-muted/60 px-1.5 py-0.5">
              {cards.operations.distribution.incidents || 0} incident(s)
            </span>
            <span className="rounded bg-muted/60 px-1.5 py-0.5">
              {cards.operations.distribution.acknowledged || 0} acquittée(s)
            </span>
            <span className="rounded bg-muted/60 px-1.5 py-0.5">
              {cards.operations.distribution.suppressed || 0} supprimée(s)
            </span>
          </div>
          <p className="mt-3 border-t border-border/50 pt-2 text-[10px] text-muted-foreground">
            Surveillance : <strong className="text-foreground">{cards.operations.freshness}</strong>
          </p>
        </div>
      )}

      {/* 1. Vérité Réseau */}
      <div
        onClick={() => onSelectSection?.("structure")}
        className="group cursor-pointer rounded-xl border border-border bg-card p-4 transition-all hover:border-primary/50 hover:shadow-xs"
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="rounded-lg bg-blue-500/10 p-2 text-blue-500">
              <Network className="size-4" />
            </div>
            <h3 className="text-xs font-semibold text-foreground group-hover:text-primary transition-colors">
              {truth.title}
            </h3>
          </div>
          <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            truth.status === "healthy"
              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
              : truth.status === "degraded"
              ? "bg-amber-500/15 text-amber-700 dark:text-amber-400"
              : "bg-blue-500/15 text-blue-700 dark:text-blue-400"
          }`}>
            {truth.status === "healthy" ? "Complète" : truth.status === "degraded" ? "Obsolescence" : "Restreinte"}
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-1.5">
          <span className="text-2xl font-bold tracking-tight">{truth.count}</span>
          <span className="text-xs text-muted-foreground">{truth.unit}</span>
        </div>
        <div className="mt-2.5 flex flex-wrap gap-1.5 text-[10px] text-muted-foreground">
          <span className="rounded bg-muted/60 px-1.5 py-0.5">
            {truth.details.nodes} nœuds
          </span>
          <span className="rounded bg-muted/60 px-1.5 py-0.5">
            {truth.details.vlans} VLANs
          </span>
          <span className="rounded bg-muted/60 px-1.5 py-0.5">
            {truth.details.fhrp_groups} FHRP
          </span>
          {truth.details.stale_links > 0 ? (
            <span className="rounded bg-amber-500/10 px-1.5 py-0.5 font-medium text-amber-700 dark:text-amber-400">
              {truth.details.stale_links} lien(s) obsolète(s)
            </span>
          ) : (
            <span className="rounded bg-emerald-500/10 px-1.5 py-0.5 font-medium text-emerald-700 dark:text-emerald-400">
              0 obsolète
            </span>
          )}
        </div>
        <p className="mt-3 border-t border-border/50 pt-2 text-[10px] text-muted-foreground">
          Fraîcheur : <strong className="text-foreground">{truth.freshness}</strong>
        </p>
      </div>

      {/* 2. Conformité Technique */}
      <div
        onClick={() => onSelectSection?.("compliance")}
        className="group cursor-pointer rounded-xl border border-border bg-card p-4 transition-all hover:border-primary/50 hover:shadow-xs"
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="rounded-lg bg-emerald-500/10 p-2 text-emerald-500">
              <ShieldCheck className="size-4" />
            </div>
            <h3 className="text-xs font-semibold text-foreground group-hover:text-primary transition-colors">
              {compliance.title}
            </h3>
          </div>
          <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            compliance.status === "compliant"
              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
              : "bg-red-500/15 text-red-700 dark:text-red-400"
          }`}>
            {compliance.status === "compliant" ? "Conforme" : "Non conforme"}
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-1.5">
          <span className="text-2xl font-bold tracking-tight">{compliance.count}</span>
          <span className="text-xs text-muted-foreground">{compliance.unit}</span>
        </div>
        <div className="mt-2.5 flex flex-wrap gap-1.5 text-[10px]">
          <span className="flex items-center gap-1 rounded bg-emerald-500/10 px-1.5 py-0.5 font-medium text-emerald-700 dark:text-emerald-400">
            <CheckCircle2 className="size-2.5" /> {compliance.distribution.PASS} PASS
          </span>
          <span className="flex items-center gap-1 rounded bg-red-500/10 px-1.5 py-0.5 font-medium text-red-700 dark:text-red-400">
            <XCircle className="size-2.5" /> {compliance.distribution.FAIL} FAIL
          </span>
          <span className="flex items-center gap-1 rounded bg-amber-500/10 px-1.5 py-0.5 font-medium text-amber-700 dark:text-amber-400">
            <HelpCircle className="size-2.5" /> {compliance.distribution.UNKNOWN} UNKNOWN
          </span>
        </div>
        <p className="mt-3 border-t border-border/50 pt-2 text-[10px] text-muted-foreground">
          Fraîcheur : <strong className="text-foreground">{compliance.freshness}</strong>
        </p>
      </div>

      {/* 3. Vulnérabilités & PSIRT */}
      <div
        onClick={() => onSelectSection?.("vulnerabilities")}
        className="group cursor-pointer rounded-xl border border-border bg-card p-4 transition-all hover:border-primary/50 hover:shadow-xs"
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="rounded-lg bg-red-500/10 p-2 text-red-500">
              <AlertTriangle className="size-4" />
            </div>
            <h3 className="text-xs font-semibold text-foreground group-hover:text-primary transition-colors">
              {vulnerabilities.title}
            </h3>
          </div>
          <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            vulnerabilities.status === "critical"
              ? "bg-red-500/15 text-red-700 dark:text-red-400 font-semibold"
              : vulnerabilities.status === "warning"
              ? "bg-amber-500/15 text-amber-700 dark:text-amber-400"
              : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
          }`}>
            {vulnerabilities.status === "critical"
              ? "Critique Confirmée"
              : vulnerabilities.status === "warning"
              ? "Expositions Possibles"
              : "Sain"}
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-1.5">
          <span className="text-2xl font-bold tracking-tight">{vulnerabilities.count}</span>
          <span className="text-xs text-muted-foreground">{vulnerabilities.unit}</span>
        </div>
        <div className="mt-2.5 flex flex-wrap gap-1.5 text-[10px]">
          <span className="rounded bg-red-500/10 px-1.5 py-0.5 font-medium text-red-700 dark:text-red-400">
            {vulnerabilities.distribution.critical_confirmed} critique (confirmée)
          </span>
          <span className="rounded bg-amber-500/10 px-1.5 py-0.5 font-medium text-amber-700 dark:text-amber-400">
            {vulnerabilities.distribution.possible} possible(s)
          </span>
          <span className="rounded bg-muted px-1.5 py-0.5 text-muted-foreground">
            {vulnerabilities.distribution.confirmed} confirmée(s)
          </span>
        </div>
        <p className="mt-3 border-t border-border/50 pt-2 text-[10px] text-muted-foreground">
          Applicabilité : <strong className="text-foreground">croisement fonction activée</strong>
        </p>
      </div>

      {/* 4. Cycle de Vie */}
      <div
        onClick={() => onSelectSection?.("lifecycle")}
        className="group cursor-pointer rounded-xl border border-border bg-card p-4 transition-all hover:border-primary/50 hover:shadow-xs"
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="rounded-lg bg-orange-500/10 p-2 text-orange-500">
              <Clock className="size-4" />
            </div>
            <h3 className="text-xs font-semibold text-foreground group-hover:text-primary transition-colors">
              {lifecycle.title}
            </h3>
          </div>
          <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            lifecycle.status === "obsolete"
              ? "bg-red-500/15 text-red-700 dark:text-red-400"
              : lifecycle.status === "attention"
              ? "bg-amber-500/15 text-amber-700 dark:text-amber-400"
              : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
          }`}>
            {lifecycle.status === "obsolete" ? "Obsolescence EoL" : lifecycle.status === "attention" ? "Fin de support" : "Supporté"}
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-1.5">
          <span className="text-2xl font-bold tracking-tight">{lifecycle.count}</span>
          <span className="text-xs text-muted-foreground">{lifecycle.unit}</span>
        </div>
        <div className="mt-2.5 flex flex-wrap gap-1.5 text-[10px]">
          {lifecycle.distribution.past_eol > 0 && (
            <span className="rounded bg-red-500/10 px-1.5 py-0.5 font-medium text-red-700 dark:text-red-400">
              {lifecycle.distribution.past_eol} EoL
            </span>
          )}
          {lifecycle.distribution.past_eos > 0 && (
            <span className="rounded bg-amber-500/10 px-1.5 py-0.5 font-medium text-amber-700 dark:text-amber-400">
              {lifecycle.distribution.past_eos} EoS
            </span>
          )}
          <span className="rounded bg-muted px-1.5 py-0.5 text-muted-foreground">
            {lifecycle.distribution.unknown} inconnu(s)
          </span>
        </div>
        <p className="mt-3 border-t border-border/50 pt-2 text-[10px] text-muted-foreground">
          Calcul : <strong className="text-foreground">{lifecycle.freshness}</strong>
        </p>
      </div>

      {/* 5. Plan de Renouvellement */}
      <div
        onClick={() => onSelectSection?.("renewal")}
        className="group cursor-pointer rounded-xl border border-border bg-card p-4 transition-all hover:border-primary/50 hover:shadow-xs"
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="rounded-lg bg-indigo-500/10 p-2 text-indigo-500">
              <TrendingUp className="size-4" />
            </div>
            <h3 className="text-xs font-semibold text-foreground group-hover:text-primary transition-colors">
              {renewal.title}
            </h3>
          </div>
          <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            renewal.status === "urgent"
              ? "bg-red-500/15 text-red-700 dark:text-red-400"
              : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
          }`}>
            {renewal.status === "urgent" ? "Immédiat requis" : "Sous contrôle"}
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-1.5">
          <span className="text-2xl font-bold tracking-tight">{renewal.count}</span>
          <span className="text-xs text-muted-foreground">{renewal.unit}</span>
        </div>
        <div className="mt-2.5 flex flex-wrap gap-1.5 text-[10px]">
          <span className="rounded bg-red-500/10 px-1.5 py-0.5 font-medium text-red-700 dark:text-red-400">
            {renewal.distribution.immediate ?? 0} immédiat
          </span>
          <span className="rounded bg-amber-500/10 px-1.5 py-0.5 font-medium text-amber-700 dark:text-amber-400">
            {renewal.distribution["0-6 months"] ?? 0} (0-6m)
          </span>
          <span className="rounded bg-muted px-1.5 py-0.5 text-muted-foreground">
            {renewal.distribution.monitor ?? 0} monitor
          </span>
        </div>
        <p className="mt-3 border-t border-border/50 pt-2 text-[10px] text-muted-foreground">
          Priorité : <strong className="text-foreground">pondérée cœur &gt; accès</strong>
        </p>
      </div>

      {/* 6. Préparation aux Traitements */}
      <div
        onClick={() => onSelectSection?.("treatment")}
        className="group cursor-pointer rounded-xl border border-border bg-card p-4 transition-all hover:border-primary/50 hover:shadow-xs"
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="rounded-lg bg-teal-500/10 p-2 text-teal-500">
              <Wrench className="size-4" />
            </div>
            <h3 className="text-xs font-semibold text-foreground group-hover:text-primary transition-colors">
              {treatment.title}
            </h3>
          </div>
          <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            treatment.status === "ready"
              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
              : "bg-amber-500/15 text-amber-700 dark:text-amber-400"
          }`}>
            {treatment.status === "ready" ? "Actionnable" : "Garde-fous bloquants"}
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-1.5">
          <span className="text-2xl font-bold tracking-tight">{treatment.count}</span>
          <span className="text-xs text-muted-foreground">{treatment.unit}</span>
        </div>
        <div className="mt-2.5 flex flex-wrap gap-1.5 text-[10px]">
          <span className="rounded bg-emerald-500/10 px-1.5 py-0.5 font-medium text-emerald-700 dark:text-emerald-400">
            {treatment.distribution.ready} prêt(s)
          </span>
          <span className="rounded bg-amber-500/10 px-1.5 py-0.5 font-medium text-amber-700 dark:text-amber-400">
            {treatment.distribution.blocked} bloqué(s)
          </span>
          <span className="rounded bg-blue-500/10 px-1.5 py-0.5 text-blue-700 dark:text-blue-400">
            {treatment.distribution.assisted} assisté(s)
          </span>
        </div>
        <p className="mt-3 border-t border-border/50 pt-2 text-[10px] text-muted-foreground">
          Sécurité : <strong className="text-foreground">{treatment.freshness}</strong>
        </p>
      </div>
    </div>
  );
}
