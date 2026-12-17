"use client";

import { Fragment, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { fetchMe, getToken, syncSessionMetadata } from "@/lib/api";
import { RETURN_TO_KEY } from "@/lib/session";

export function AuthGate({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [ready, setReady] = useState(false);
  const [sessionRev, setSessionRev] = useState(0);

  useEffect(() => {
    if (!getToken()) {
      // Lien profond ouvert sans session : on y revient après la connexion.
      try {
        window.sessionStorage.setItem(RETURN_TO_KEY, window.location.pathname + window.location.search);
      } catch {
        /* retour à l'accueil */
      }
      router.replace("/login");
      return;
    }
    setReady(true);

    // Rafraîchit silencieusement la matrice d'accès (RBAC) pour éviter un cache local périmé
    // lorsqu'une permission ou un persona évolue sans reconnexion manuelle.
    let cancelled = false;
    fetchMe()
      .then((me) => {
        if (cancelled) return;
        if (syncSessionMetadata(me)) {
          setSessionRev((r) => r + 1);
        }
      })
      .catch(() => {
        /* les 401 sont déjà gérés par fetchMe() ; les erreurs réseau restent silencieuses */
      });
    return () => {
      cancelled = true;
    };
  }, [router]);

  if (!ready)
    return (
      <div role="status" aria-live="polite" className="flex min-h-svh items-center justify-center text-sm text-muted-foreground">
        Vérification de la session…
      </div>
    );
  return <Fragment key={sessionRev}>{children}</Fragment>;
}
