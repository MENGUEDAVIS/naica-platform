import Link from "next/link";

export default function NotFound() {
  return (
    <div className="flex min-h-svh items-center justify-center p-6">
      <div className="w-full max-w-md space-y-3 rounded-xl border border-border bg-card p-6 text-sm">
        <h1 className="text-base font-semibold">Page introuvable</h1>
        <p className="text-xs text-muted-foreground">
          Cette adresse n&apos;existe pas (lien ancien ou mal saisi). Utilisez la recherche rapide (Ctrl+K) ou revenez à l&apos;accueil.
        </p>
        <Link href="/" className="inline-block rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted">
          Retour à l&apos;accueil
        </Link>
      </div>
    </div>
  );
}
