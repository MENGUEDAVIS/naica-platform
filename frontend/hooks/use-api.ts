"use client";

import { useCallback, useEffect, useState } from "react";
import { apiGet, type ApiGetOptions } from "@/lib/api";
import { getCachedSync, onCacheUpdate } from "@/lib/api-cache";

export function useApiGet<T>(path: string | null, options?: ApiGetOptions) {
  const [data, setData] = useState<T | null>(() =>
    path ? getCachedSync<T>(path) : null
  );
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(() =>
    path ? getCachedSync<T>(path) === null : false
  );

  const refresh = useCallback(
    (fresh = true) => {
      if (!path) return Promise.resolve(null as T | null);
      setLoading(getCachedSync<T>(path) === null);
      return apiGet<T>(path, { ...options, fresh })
        .then((d) => {
          setData(d);
          setError(null);
          return d;
        })
        .catch((e) => {
          setError(String(e));
          throw e;
        })
        .finally(() => setLoading(false));
    },
    [path, options]
  );

  useEffect(() => {
    if (!path) return;
    return onCacheUpdate((updated) => {
      if (updated !== path) return;
      const next = getCachedSync<T>(path);
      if (next) setData(next);
    });
  }, [path]);

  useEffect(() => {
    if (!path) return;
    const cached = getCachedSync<T>(path);
    if (cached) {
      setData(cached);
      setLoading(false);
    }
    let cancelled = false;
    apiGet<T>(path, options)
      .then((d) => {
        if (!cancelled) {
          setData(d);
          setError(null);
        }
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  // eslint-disable-next-line react-hooks/exhaustive-deps -- fresh flag only
  }, [path, options?.fresh]);

  return { data, error, loading, refresh };
}