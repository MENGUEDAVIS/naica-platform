/**
 * Classification des erreurs d'API (fonctions pures, testables avec `node --test`).
 * Chaque cas a un message utile à un utilisateur normal ; le détail technique n'est montré qu'aux administrateurs.
 * Aucun message ne renvoie l'utilisateur vers l'infrastructure (serveur, port) : seul le détail technique, réservé aux admins, la nomme.
 */

export type ErrorKind =
  | "unauthorized" // 401 : session expirée
  | "forbidden" // 403 : droits insuffisants
  | "not_found" // 404
  | "config_missing" // 409 / 422 : fonction désactivée ou configuration manquante
  | "timeout" // délai dépassé côté navigateur ou 408/504
  | "unavailable" // réseau coupé, 502/503
  | "server" // 5xx autre
  | "unknown";

export class ApiError extends Error {
  readonly status: number; // 0 = pas de réponse HTTP
  readonly path: string;
  readonly kind: ErrorKind;
  constructor(path: string, status: number, kindOverride?: ErrorKind) {
    const label = kindOverride === "timeout" ? "timeout" : status === 0 ? "réseau" : String(status);
    super(`API ${path} → ${label}`);
    this.name = "ApiError";
    this.status = status;
    this.path = path;
    this.kind = kindOverride ?? kindOfStatus(status);
  }
}

export function kindOfStatus(status: number): ErrorKind {
  if (status === 401) return "unauthorized";
  if (status === 403) return "forbidden";
  if (status === 404) return "not_found";
  if (status === 409 || status === 422) return "config_missing";
  if (status === 408 || status === 504) return "timeout";
  if (status === 0 || status === 502 || status === 503) return "unavailable";
  if (status >= 500) return "server";
  return "unknown";
}

export interface ErrorView {
  kind: ErrorKind;
  status: number | null;
  title: string;
  message: string;
  tone: "warn" | "error" | "neutral";
  /** Action proposée : réessayer, se reconnecter, ou rien. */
  action: "retry" | "login" | "none";
  technical: string;
}

const NETWORK_RE = /failed to fetch|networkerror|load failed|network request failed|réseau/i;

/** Accepte un Error, un ApiError ou le texte d'une erreur (« Error: API /x → 403 »). */
export function classifyError(err: unknown): ErrorView {
  const text = err instanceof Error ? `${err.name}: ${err.message}` : String(err ?? "");
  let kind: ErrorKind = "unknown";
  let status: number | null = null;
  if (err instanceof ApiError) {
    kind = err.kind;
    status = err.status || null;
  } else {
    const m = text.match(/→\s*(\d{3})/);
    if (/→\s*timeout/i.test(text) || /délai dépassé|timeout|aborterror/i.test(text)) kind = "timeout";
    else if (m) {
      status = Number(m[1]);
      kind = kindOfStatus(status);
    } else if (NETWORK_RE.test(text)) kind = "unavailable";
  }
  return { ...COPY[kind], kind, status, technical: text };
}

const COPY: Record<ErrorKind, Omit<ErrorView, "kind" | "status" | "technical">> = {
  unauthorized: {
    title: "Session expirée",
    message: "Votre session a expiré ou n'est plus valide. Reconnectez-vous pour continuer : vous reviendrez sur cette page.",
    tone: "warn",
    action: "login",
  },
  forbidden: {
    title: "Accès refusé",
    message: "Votre rôle ne permet pas de consulter ou de faire cela. Si vous en avez besoin, demandez les droits à un administrateur.",
    tone: "warn",
    action: "none",
  },
  not_found: {
    title: "Élément introuvable",
    message: "Cet élément n'existe pas ou n'existe plus (lien ancien, objet supprimé). Revenez à la liste pour le retrouver.",
    tone: "neutral",
    action: "none",
  },
  config_missing: {
    title: "Configuration manquante ou fonction désactivée",
    message: "L'action ne peut pas aboutir avec la configuration actuelle du serveur. Rien n'a été envoyé ni modifié ; contactez un administrateur.",
    tone: "warn",
    action: "none",
  },
  timeout: {
    title: "Le serveur met trop de temps à répondre",
    message: "La demande a dépassé le délai. Les données affichées peuvent être incomplètes ; réessayez dans un instant.",
    tone: "warn",
    action: "retry",
  },
  unavailable: {
    title: "Service NAICA momentanément indisponible",
    message: "Impossible de joindre le service. Vérifiez votre connexion réseau puis réessayez ; si le problème persiste, prévenez un administrateur.",
    tone: "error",
    action: "retry",
  },
  server: {
    title: "Erreur interne du service",
    message: "Le service a rencontré une erreur en traitant la demande. Réessayez ; si elle persiste, transmettez l'heure et la page concernée à un administrateur.",
    tone: "error",
    action: "retry",
  },
  unknown: {
    title: "Chargement impossible",
    message: "Une erreur inattendue est survenue. Réessayez ; si elle persiste, prévenez un administrateur.",
    tone: "error",
    action: "retry",
  },
};

/** Domaine IA : indisponible n'est jamais une erreur bloquante (repli déterministe). */
export function aiUnavailableNotice(reason?: string | null): string {
  return `Analyse IA indisponible${reason ? ` (${reason})` : ""} : l'explication déterministe reste valable et affichée.`;
}

/** Livraison e-mail / ticket : traduit le motif brut en conséquence et action. */
export function deliveryFailureHint(reason?: string | null): string {
  const r = (reason || "").toLowerCase();
  if (!r) return "Motif non enregistré. Relancez l'envoi ; si cela échoue encore, vérifiez la configuration e-mail.";
  if (/destinataire|recipient|ticket_recipient|unconfigured|non configur/.test(r))
    return "Aucun destinataire valide n'est configuré : un administrateur doit le définir. Rien n'a été envoyé.";
  if (/refus|refused|auth|535|550|relay/.test(r)) return "Le relais e-mail a refusé le message : à signaler à un administrateur (relais, expéditeur autorisé).";
  if (/timeout|timed out|délai/.test(r)) return "Le relais e-mail n'a pas répondu à temps : relancez l'envoi.";
  if (/connect|smtp|socket|dns|unreachable|injoignable/.test(r)) return "Le relais e-mail est injoignable depuis le serveur : relancez plus tard ou prévenez un administrateur.";
  return "Échec d'envoi. Relancez l'envoi ; si cela persiste, prévenez un administrateur.";
}

/** Rapport / page dont certaines sections n'ont pas pu être lues : on le dit, on ne comble pas. */
export function partialDataNotice(failedSections: string[] | null | undefined): string | null {
  const list = (failedSections ?? []).filter(Boolean);
  if (list.length === 0) return null;
  return `Données partielles : ${list.length} section(s) n'ont pas pu être lues (${list.join(", ")}). Elles sont vides ici, ce qui ne signifie pas « sain ».`;
}
