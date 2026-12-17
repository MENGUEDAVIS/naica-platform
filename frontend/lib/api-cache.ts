/**
 * Cache client NAICA — stale-while-revalidate.
 * Donnees servies depuis la memoire si recentes ; revalidation en arriere-plan si perimees.
 * Invalidation ciblee apres les mutations (POST/DELETE).
 */

type CacheEntry = {
  data: unknown;
  fetchedAt: number;
};

const store = new Map<string, CacheEntry>();
const inflight = new Map<string, Promise<unknown>>();
const listeners = new Set<(path: string) => void>();

/** Préviens les pages ouvertes quand une réponse fraîche remplace le cache. */
export function onCacheUpdate(fn: (path: string) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function notify(path: string): void {
  for (const fn of [...listeners]) fn(path);
}

/** TTL frais (secondes) par motif d'URL. 0 = pas de cache. */
const TTL_RULES: Array<{ match: RegExp; ttl: number }> = [
  { match: /\/auth\//, ttl: 0 },
  { match: /\/collections\/log/, ttl: 0 },
  { match: /\/device\/[^/]+\/(show|exec)/, ttl: 0 },
  { match: /\/assistant/, ttl: 0 },
  { match: /\/collections/, ttl: 8 },
  { match: /\/overview/, ttl: 30 },
  { match: /\/incidents/, ttl: 45 },
  { match: /\/alerts/, ttl: 30 },
  { match: /\/devices/, ttl: 60 },
  { match: /\/findings/, ttl: 60 },
  { match: /\/cves/, ttl: 90 },
  { match: /\/lifecycle/, ttl: 120 },
  { match: /\/sites/, ttl: 60 },
  { match: /\/wan/, ttl: 45 },
  { match: /\/topology/, ttl: 90 },
  { match: /\/ipam/, ttl: 120 },
  { match: /\/servers/, ttl: 60 },
  { match: /\/reports/, ttl: 60 },
  { match: /\/fortigate/, ttl: 90 },
  { match: /\/settings/, ttl: 120 },
  { match: /\/users/, ttl: 60 },
];

/** Duree max avant eviction (stale trop vieux pour etre affiche). */
const STALE_MAX_AGE_SEC = 600;

export function getCacheTtl(path: string): number {
  for (const { match, ttl } of TTL_RULES) {
    if (match.test(path)) return ttl;
  }
  return 45;
}

function sessionScope(): string {
  if (typeof window === "undefined") return "ssr";
  return window.localStorage.getItem("naica_user") ?? "anon";
}

export function cacheKey(path: string): string {
  return `${sessionScope()}:${path}`;
}

export function getCachedSync<T>(path: string): T | null {
  const entry = store.get(cacheKey(path));
  if (!entry) return null;
  const ageSec = (Date.now() - entry.fetchedAt) / 1000;
  if (ageSec > STALE_MAX_AGE_SEC) return null;
  return entry.data as T;
}

export function setCached<T>(path: string, data: T): void {
  const ttl = getCacheTtl(path);
  if (ttl <= 0) return;
  store.set(cacheKey(path), { data, fetchedAt: Date.now() });
  notify(path);
}

export function invalidateCachePath(path: string): void {
  store.delete(cacheKey(path));
  inflight.delete(cacheKey(path));
}

export function invalidateCachePrefix(pathPrefix: string): void {
  const scope = `${sessionScope()}:`;
  const fullPrefix = `${scope}${pathPrefix}`;
  for (const key of [...store.keys()]) {
    if (key.startsWith(fullPrefix)) store.delete(key);
  }
  for (const key of [...inflight.keys()]) {
    if (key.startsWith(fullPrefix)) inflight.delete(key);
  }
}

export function clearApiCache(): void {
  store.clear();
  inflight.clear();
}

/** Apres une mutation, invalider les lectures impactees. */
export function invalidateAfterMutation(mutationPath: string): void {
  if (mutationPath.includes("/collections")) {
    invalidateCachePrefix("/api/v1/overview");
    invalidateCachePrefix("/api/v1/devices");
    // Fiche équipement (score, findings, CVE) — sans ça la page reste sur l'ancien score
    // jusqu'à expiration du TTL (~45s), même après une collecte réussie.
    invalidateCachePrefix("/api/v1/device");
    invalidateCachePrefix("/api/v1/findings");
    invalidateCachePrefix("/api/v1/cves");
    invalidateCachePrefix("/api/v1/incidents");
    invalidateCachePrefix("/api/v1/lifecycle");
    invalidateCachePrefix("/api/v1/reports");
    invalidateCachePrefix("/api/v1/collections");
    invalidateCachePrefix("/api/v1/sites");
    invalidateCachePrefix("/api/v1/servers");
    invalidateCachePrefix("/api/v1/topology");
    return;
  }
  if (mutationPath.includes("/ping")) {
    invalidateCachePrefix("/api/v1/overview");
    invalidateCachePrefix("/api/v1/devices");
    invalidateCachePrefix("/api/v1/device");
    invalidateCachePrefix("/api/v1/servers");
    invalidateCachePrefix("/api/v1/sites");
    invalidateCachePrefix("/api/v1/incidents");
    invalidateCachePrefix("/api/v1/topology");
    return;
  }
  if (mutationPath.includes("/alerts")) {
    invalidateCachePrefix("/api/v1/alerts");
    invalidateCachePrefix("/api/v1/overview");
    return;
  }
  if (mutationPath.includes("/settings")) {
    invalidateCachePrefix("/api/v1/settings");
    return;
  }
  if (mutationPath.includes("/users")) {
    invalidateCachePrefix("/api/v1/users");
    return;
  }
  if (mutationPath.includes("/wan/probe")) {
    invalidateCachePrefix("/api/v1/wan");
    return;
  }
  if (mutationPath.includes("/fortigate")) {
    invalidateCachePrefix("/api/v1/fortigate");
    return;
  }
  if (mutationPath.includes("/assistant")) {
    invalidateCachePrefix("/api/v1/assistant");
    return;
  }
  if (mutationPath.includes("/reports/")) {
    invalidateCachePrefix("/api/v1/reports");
    return;
  }
  if (mutationPath.includes("/device/") && mutationPath.includes("/exec")) {
    invalidateCachePrefix("/api/v1/device/");
    invalidateCachePrefix("/api/v1/devices");
    invalidateCachePrefix("/api/v1/overview");
    return;
  }
}

export function isCacheFresh(path: string): boolean {
  const entry = store.get(cacheKey(path));
  if (!entry) return false;
  const ttl = getCacheTtl(path);
  if (ttl <= 0) return false;
  return Date.now() - entry.fetchedAt < ttl * 1000;
}

export function getInflight<T>(path: string): Promise<T> | null {
  const p = inflight.get(cacheKey(path));
  return (p as Promise<T>) ?? null;
}

export function setInflight<T>(path: string, promise: Promise<T>): Promise<T> {
  const key = cacheKey(path);
  inflight.set(key, promise);
  promise.finally(() => {
    if (inflight.get(key) === promise) inflight.delete(key);
  });
  return promise;
}

/** Prefetch silencieux (navigation, shell). */
export function prefetchApi(path: string, fetcher: () => Promise<unknown>): void {
  if (getCacheTtl(path) <= 0) return;
  if (isCacheFresh(path) || getInflight(path)) return;
  setInflight(path, fetcher().then((data) => {
    setCached(path, data);
    return data;
  }).catch(() => undefined));
}