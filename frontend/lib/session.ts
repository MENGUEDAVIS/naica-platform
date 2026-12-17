/**
 * Expiration de session — règles pures (testables). Le stockage utilise sessionStorage (par onglet) ;
 * s'il est indisponible, l'utilisateur est simplement renvoyé à l'accueil après reconnexion.
 */

export const SESSION_EXPIRED_KEY = "naica_session_expired";
export const RETURN_TO_KEY = "naica_return_to";

/** N'accepte qu'un chemin interne : jamais d'URL externe, de `//hôte`, de retour vers /login ni de caractère de contrôle. */
export function safeReturnTo(path: string | null | undefined): string {
  if (!path || typeof path !== "string") return "/";
  if (!path.startsWith("/") || path.startsWith("//") || path.startsWith("/\\")) return "/";
  if (path === "/login" || path.startsWith("/login?") || path.startsWith("/login/")) return "/";
  if (/[\u0000-\u001f\\]/.test(path)) return "/";
  return path;
}

export function sessionExpiredMessage(flag: string | null | undefined): string | null {
  return flag === "1"
    ? "Votre session a expiré. Reconnectez-vous : vous reviendrez sur la page où vous étiez."
    : null;
}
