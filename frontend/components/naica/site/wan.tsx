import type { SiteTopology } from "@/lib/api";
import { WanPill } from "../topology/status";
import { EvidenceBadge } from "../topology/evidence";
import { Empty, Section, Unknown } from "./section";
import { cn } from "@/lib/utils";

const STATUS_CLS = (s: string | null) => (s === "down" ? "text-red-500" : s === "degraded" ? "text-amber-500" : s ? "text-emerald-500" : "text-muted-foreground");

/** WAN : déclaré (wan_links) et observé (SD-WAN FortiGate) séparés ; la technologie n'est jamais affichée sans source. */
export function WanSection({ data }: { data: SiteTopology }) {
  const w = data.wan;
  return (
    <Section id="wan" title="WAN" right={<WanPill state={w.state} />}
      hint="Opérateur et cible = déclarés (table wan_links) ; statut, latence, gigue, perte = mesurés par le FortiGate (SD-WAN).">
      {w.links.length === 0 ? <Empty>Aucun lien WAN déclaré ni mesuré pour ce site.</Empty> : (
        <ul className="divide-y divide-border/50 text-xs">
          {w.links.map((l, i) => (
            <li key={`${l.local_interface}-${l.operator}-${i}`} className="grid gap-2 px-4 py-2.5 md:grid-cols-[1.2fr_1fr_1fr]">
              <div>
                <p className="font-medium">
                  {l.operator ?? <Unknown>opérateur inconnu</Unknown>}{" "}
                  <EvidenceBadge evidence={l.operator_evidence} />
                </p>
                <p className="text-muted-foreground">
                  {l.local_interface ? `${l.local_interface}${l.interface_info?.alias ? ` « ${l.interface_info.alias} »` : ""}` : <Unknown>interface locale inconnue</Unknown>}
                  {l.interface_info?.ip ? ` · ${l.interface_info.ip}` : ""}
                </p>
                <p className="text-muted-foreground">passerelle {l.gateway ?? <Unknown>inconnue</Unknown>} · cible de sonde {l.probe_target ?? <Unknown>inconnue</Unknown>}</p>
                <p className="text-muted-foreground">technologie <Unknown title="Aucune source explicite (ni inventaire, ni FortiGate) : MPLS, fibre, FH, 4G… ne sont pas supposés">non collectée</Unknown></p>
              </div>
              <div>
                <p className="text-[10.5px] font-medium uppercase tracking-wide text-muted-foreground">Inventaire (non vérifié)</p>
                {l.declared ? (
                  <p>{l.declared.operator} → {l.declared.target ?? "—"}{l.declared.source_ip ? ` (source ${l.declared.source_ip})` : ""}</p>
                ) : <Unknown>non déclaré</Unknown>}
              </div>
              <div>
                <p className="text-[10.5px] font-medium uppercase tracking-wide text-muted-foreground">Observé {l.observed && <EvidenceBadge evidence={l.observed.evidence} />}</p>
                {l.observed ? (
                  <p>
                    <span className={cn("font-medium", STATUS_CLS(l.observed.status))}>{l.observed.status ?? "?"}</span>
                    {" · "}{l.observed.latency_ms != null ? `${Math.round(l.observed.latency_ms)} ms` : "— ms"}
                    {l.observed.jitter_ms != null ? ` · gigue ${Math.round(l.observed.jitter_ms)} ms` : ""}
                    {l.observed.loss_pct ? ` · ${l.observed.loss_pct}% perte` : ""}
                    <span className="block text-muted-foreground">mesuré {l.observed.observed_at ?? "?"}</span>
                  </p>
                ) : <Unknown>non mesuré</Unknown>}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
