/** Règles d'affichage pures (testées) : pannes localisées et dérive d'inventaire. */

export const DRIFT_KIND_LABELS: Record<string, string> = {
  HOSTNAME_MISMATCH: "Nom différent de celui observé",
  UNREGISTERED_DEVICE: "Équipement observé non inventorié",
  UNREGISTERED_AP_GROUP: "Groupe de bornes non inventorié",
  FIELD_BACKFILL: "Champ manquant renseignable",
  PHANTOM_DEVICE: "Équipement inventorié jamais vu",
  IP_CONFLICT: "Conflit d'adresse IP",
  SUSPECTED_PHANTOM: "Équipement peut-être inexistant",
  SERVER_ABSENT: "Serveur hors ligne durablement (peut-être retiré)",
  UNREGISTERED_SERVER: "Serveur vu sur le réseau, non inventorié",
};

export function driftKindLabel(kind: string): string {
  return DRIFT_KIND_LABELS[kind] ?? kind;
}

export const DRIFT_STATUS_LABELS: Record<string, string> = {
  OPEN: "À traiter", AUTO_APPLIED: "Corrigé automatiquement", APPLIED: "Appliqué par un humain", DISMISSED: "Écarté", RESOLVED: "Résolu",
};

/** Seule une action appliquable côté serveur ouvre le bouton « Appliquer » ; le reste est manuel. */
export function canApplyAction(actionType: string | undefined): boolean {
  return actionType === "update_fields" || actionType === "add_device" || actionType === "rename_device";
}

/** Appliquer/écarter une proposition est une décision humaine réservée à l'administrateur. */
export function canDecideDrift(role: string | null): boolean {
  return role === "admin";
}

export function outageStateLabel(state: string): { label: string; tone: "ok" | "warn" | "bad" | "muted" } {
  switch (state) {
    case "OK": case "NO_OUTAGE": return { label: "Aucune panne", tone: "ok" };
    case "LOCALIZED": case "OUTAGE": return { label: "Panne localisée", tone: "bad" };
    case "SITE_ISOLATED": return { label: "Site probablement isolé", tone: "bad" };
    case "UNLOCALIZED": return { label: "Panne non localisée", tone: "warn" };
    case "NO_DATA": case "UNKNOWN": return { label: "Données insuffisantes", tone: "muted" };
    default: return { label: state, tone: "muted" };
  }
}

export function formatHeadline(headline: string | undefined, state: string): string {
  if (headline) return headline;
  return outageStateLabel(state).label;
}

const CONFIDENCE_LABELS: Record<string, string> = { HIGH: "élevée", MEDIUM: "moyenne", LOW: "faible" };

/** Cause(s) d'un domaine de panne, telles que le moteur les renvoie (`root_candidates`) ; absentes = dit tel quel. */
export function rootCauseLabel(domain: { root_candidates?: Array<{ id: string }>; confidence?: string }): string {
  const ids = (domain.root_candidates ?? []).map((c) => c.id);
  if (!ids.length) return "non localisée";
  const confidence = CONFIDENCE_LABELS[domain.confidence ?? ""];
  return ids.join(", ") + (confidence ? ` (confiance ${confidence})` : "");
}

/** Équipements instables (flapping) : trié par nombre de transitions décroissant. */
export function sortFlapping<T extends { transitions: number }>(rows: T[]): T[] {
  return [...rows].sort((a, b) => b.transitions - a.transitions);
}

/** Fiche serveur : seul un administrateur la modifie ; retirer un serveur exige un motif. */
export function canEditServer(role: string | null): boolean {
  return role === "admin";
}
export function decommissionError(reason: string): string | null {
  return reason.trim().length < 5 ? "Indiquez le motif du retrait (5 caractères minimum)." : null;
}
export function networkTraceLabel(evidence: string): string {
  return evidence === "arp_mac" ? "Vu sur le réseau (ARP/MAC)" : "Ping seul — aucune trace réseau";
}
