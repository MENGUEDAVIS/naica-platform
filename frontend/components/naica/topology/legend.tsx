import { BUNDLE_COLOR, TRUNK_COLOR } from "./site-canvas";
import { EvidenceLegend } from "./evidence";

/** Légende : style du trait = état de la preuve ; forme = nature de la relation. */
export function TopologyLegend() {
  return (
    <div className="space-y-1">
      <EvidenceLegend />
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
        <span className="flex items-center gap-1.5" title="Un lien physique par paire de ports observée (CDP/LLDP…)">
          <svg width="26" height="8" aria-hidden="true"><line x1="1" y1="4" x2="25" y2="4" stroke="#64748b" strokeWidth="1.8" strokeLinecap="round" /></svg>
          Lien physique
        </span>
        <span className="flex items-center gap-1.5" title="Liens membres d'un port-channel : traits parallèles + halo + pastille (protocole indiqué seulement si la sortie CLI le dit)">
          <svg width="26" height="12" aria-hidden="true">
            <line x1="1" y1="6" x2="25" y2="6" stroke={BUNDLE_COLOR} strokeWidth="7" opacity="0.2" strokeLinecap="round" />
            <line x1="1" y1="6" x2="25" y2="6" stroke="#64748b" strokeWidth="1.8" strokeLinecap="round" />
          </svg>
          Port-channel
        </span>
        <span className="flex items-center gap-1.5" title="Trunk 802.1Q observé (show interfaces trunk, y compris via le port-channel)">
          <svg width="14" height="14" aria-hidden="true"><rect x="0.6" y="0.6" width="12.8" height="12.8" rx="3" fill="none" stroke={TRUNK_COLOR} strokeWidth="1.2" />
            <text x="7" y="10.2" fontSize="8.5" fontWeight="700" textAnchor="middle" fill={TRUNK_COLOR}>T</text></svg>
          Trunk
        </span>
        <span className="flex items-center gap-1.5" title="Même sous-réseau sur deux interfaces L3 (ex. pare-feu ⇄ cœur) : relation de routage, pas un câble">
          <svg width="26" height="14" aria-hidden="true"><path d="M1,12 Q13,0 25,12" fill="none" stroke="#64748b" strokeWidth="1.2" />
            <rect x="8" y="1" width="10" height="7" rx="3.5" fill="none" stroke="#64748b" strokeWidth="0.8" /></svg>
          Adjacence L3
        </span>
      </div>
    </div>
  );
}
