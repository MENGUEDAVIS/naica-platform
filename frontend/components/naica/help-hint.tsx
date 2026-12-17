import Link from "next/link";
import { CircleHelp } from "lucide-react";
import { glossaryEntry, glossaryHref } from "@/lib/glossary";

/** Petit lien « ? » vers la définition d'un terme dans le glossaire du guide (info-bulle = définition courte). */
export function HelpHint({ term, className }: { term: string; className?: string }) {
  const g = glossaryEntry(term);
  if (!g) return null;
  return (
    <Link
      href={glossaryHref(term)}
      title={`${g.term} — ${g.definition}`}
      aria-label={`Aide : ${g.term}`}
      className={`inline-flex align-middle text-muted-foreground hover:text-primary ${className ?? ""}`}
    >
      <CircleHelp className="size-3.5" />
    </Link>
  );
}
