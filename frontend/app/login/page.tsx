"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { ShieldCheck } from "lucide-react";
import { login } from "@/lib/api";
import { RETURN_TO_KEY, SESSION_EXPIRED_KEY, safeReturnTo, sessionExpiredMessage } from "@/lib/session";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Session expirée : message explicite (posé par le client API avant la redirection), lu une seule fois.
  useEffect(() => {
    const t = window.setTimeout(() => {
      try {
        setNotice(sessionExpiredMessage(window.sessionStorage.getItem(SESSION_EXPIRED_KEY)));
        window.sessionStorage.removeItem(SESSION_EXPIRED_KEY);
      } catch {
        /* stockage indisponible : pas de bandeau */
      }
    }, 0);
    return () => window.clearTimeout(t);
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const session = await login(username, password);
      let target = "/";
      try {
        target = safeReturnTo(window.sessionStorage.getItem(RETURN_TO_KEY));
        window.sessionStorage.removeItem(RETURN_TO_KEY);
      } catch {
        /* retour à l'accueil */
      }
      // Un lien profond reste respecté ; sinon on arrive sur l'accueil de la persona (DSI → /direction).
      router.push(target === "/" ? session.home || "/" : target);
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="relative flex min-h-svh items-center justify-center p-4">
      {/* Fond CFAO Mobility (plein cadre, centré) */}
      <div
        className="absolute inset-0 bg-cover bg-center bg-no-repeat"
        style={{ backgroundImage: "url(/login-bg.png)", backgroundColor: "#12122a" }}
      />
      <div className="absolute inset-0 bg-gradient-to-b from-black/40 via-black/50 to-black/70" />

      <p className="absolute bottom-4 left-0 right-0 z-10 text-center text-[11px] text-white/50">
        CFAO Mobility Cameroun · Supervision réseau LAN/WAN
      </p>

      <form
        onSubmit={submit}
        className="relative z-10 w-full max-w-sm space-y-4 rounded-xl border border-white/10 bg-card/95 p-6 shadow-2xl backdrop-blur"
      >
        <div className="flex items-center gap-2">
          <div className="flex size-9 items-center justify-center rounded-md bg-primary text-primary-foreground">
            <ShieldCheck className="size-5" />
          </div>
          <div className="leading-tight">
            <p className="font-semibold">NAICA</p>
            <p className="text-xs text-muted-foreground">Network AI &amp; Operations Agent</p>
          </div>
        </div>

        <div className="space-y-2">
          <label htmlFor="login-username" className="text-sm text-muted-foreground">Identifiant</label>
          <Input id="login-username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} autoFocus required />
        </div>
        <div className="space-y-2">
          <label htmlFor="login-password" className="text-sm text-muted-foreground">Mot de passe</label>
          <Input id="login-password" autoComplete="current-password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </div>

        {notice && (
          <p role="status" className="rounded-md border border-amber-500/30 bg-amber-500/10 p-2 text-sm text-amber-800 dark:text-amber-300">
            {notice}
          </p>
        )}
        {error && <p role="alert" className="text-sm text-red-500">{error}</p>}

        <Button type="submit" className="w-full" disabled={busy}>
          {busy ? "Connexion…" : "Se connecter"}
        </Button>
      </form>
    </div>
  );
}
