/**
 * Glossaire NAICA — français courant, fonctions pures (testables avec `node --test`).
 * Chaque définition décrit le comportement RÉEL du produit ; voir docs/remediation/rc2-onboarding-documentation.md
 * pour la source de chaque affirmation.
 */

export interface GlossaryEntry {
  id: string;
  term: string;
  /** Définition en une ou deux phrases, sans jargon. */
  definition: string;
  /** Ce que ça change concrètement pour vous. */
  why: string;
  /** Identifiants d'autres termes liés. */
  see?: string[];
}

export const GLOSSARY: GlossaryEntry[] = [
  {
    id: "evidence",
    term: "Preuve (evidence)",
    definition:
      "Ce que NAICA a réellement observé sur un équipement : une configuration collectée, une réponse au ping, une table de voisinage, une mesure du pare-feu. Chaque constat s'appuie sur une preuve datée.",
    why: "Sans preuve, NAICA ne conclut pas. Il dit « inconnu » plutôt que de deviner.",
    see: ["fresh", "stale", "unknown"],
  },
  {
    id: "fresh",
    term: "Frais (fresh)",
    definition: "Une preuve observée il y a moins de 48 heures.",
    why: "Vous pouvez raisonner dessus comme sur l'état actuel du réseau.",
    see: ["stale"],
  },
  {
    id: "stale",
    term: "Obsolète (stale)",
    definition:
      "Une preuve observée il y a plus de 48 heures. Elle a existé mais n'est plus garantie. Un contrôle qui était conforme sur une preuve obsolète est affiché « inconnu », pas « conforme ».",
    why: "Relancez une collecte avant de décider : un équipement a pu changer depuis.",
    see: ["fresh", "unknown"],
  },
  {
    id: "unknown",
    term: "Inconnu (unknown)",
    definition:
      "NAICA n'a pas la preuve nécessaire : équipement jamais mesuré, configuration absente, information non collectée. L'inconnu est toujours affiché en gris ou en bleu ardoise, jamais en vert.",
    why: "Inconnu ne veut pas dire « tout va bien ». Cela veut dire « à vérifier ou à collecter ».",
    see: ["evidence", "trust"],
  },
  {
    id: "trust",
    term: "Confiance du site (trust)",
    definition:
      "Le niveau de connaissance que NAICA a d'un site : Autoritaire (découverte complète et récente), Partielle (données anciennes ou écarts), Restreinte — LIMITED (seul un petit sous-ensemble est connu, par exemple le pare-feu seul) ou Indéterminée — UNKNOWN (données insuffisantes).",
    why: "Sur un site LIMITED ou UNKNOWN, l'absence d'alerte n'implique PAS une infrastructure saine : NAICA ne voit simplement pas tout.",
    see: ["coverage", "knowledge-gap"],
  },
  {
    id: "coverage",
    term: "Couverture",
    definition:
      "La part de l'infrastructure attendue d'un site que NAICA connaît réellement (score de 0 à 100, avec le détail par couche de découverte : inventaire, voisinages, VLAN, routage, etc.).",
    why: "Une couverture faible limite ce que NAICA peut affirmer sur le site, même si aucune alerte n'est levée.",
    see: ["trust", "knowledge-gap"],
  },
  {
    id: "finding",
    term: "Constat (finding)",
    definition:
      "Un écart détecté dans une configuration par une règle déterministe (par exemple « Telnet autorisé sur les lignes VTY »). C'est une observation technique, pas encore une demande d'action.",
    why: "Un constat alimente le score de conformité. Il ne devient une alerte que s'il remplit les conditions d'éligibilité.",
    see: ["alert"],
  },
  {
    id: "alert",
    term: "Alerte",
    definition:
      "Un signal opérationnel qui demande une action : lien WAN coupé, équipement injoignable, écart critique. Une alerte a un cycle de vie : ouverte, acquittée (prise en charge), mise en sourdine (masquée pour une durée), résolue (avec un motif), éventuellement rouverte.",
    why: "C'est l'unité de travail de l'opérateur : on l'examine, on l'acquitte, on la traite, on la résout en motivant.",
    see: ["incident", "finding"],
  },
  {
    id: "incident",
    term: "Incident",
    definition:
      "Un regroupement d'alertes liées (même site, même cause apparente), pour éviter d'être noyé sous les alertes d'une seule panne. Il porte l'équipement principal concerné, le périmètre touché et les tickets associés.",
    why: "Traitez la panne une fois, pas vingt alertes. Résoudre l'incident ne ferme pas de ticket GLPI.",
    see: ["alert", "candidate", "ticket"],
  },
  {
    id: "candidate",
    term: "Corrélation candidate",
    definition:
      "Une hypothèse de cause racine : NAICA pense qu'une alerte en explique d'autres, sans l'avoir prouvé. Les états sont confirmée, candidate, possible ou indéterminée. Une cause candidate n'est jamais présentée comme un fait établi.",
    why: "Vérifiez avant d'agir. Par défaut, la création automatique de ticket refuse une corrélation candidate.",
    see: ["incident"],
  },
  {
    id: "treatment",
    term: "Traitement",
    definition:
      "Un plan de correction proposé pour un écart de conformité, avec ses prérequis, ses commandes, ses risques et ses bloqueurs. NAICA prépare et contrôle le plan ; il n'applique rien en direct : l'application sur équipement réel est verrouillée par défaut et seule la simulation (dry-run) est disponible.",
    why: "Un traitement « bloqué » signale ce qu'il manque (prérequis inconnu, paramètre ouvert, identité non confirmée, preuve obsolète). La décision et l'exécution restent humaines.",
    see: ["unknown", "stale"],
  },
  {
    id: "ticket",
    term: "Ticket",
    definition:
      "Un message envoyé par courriel au collecteur Helpdesk GLPI pour une alerte ou un incident. NAICA lui donne une référence locale (tck-…) et suit deux états distincts : l'état de livraison (en file, envoyé, échoué) et l'état local (ouvert, rétablissement observé, résolu localement).",
    why: "« Résolu localement » signifie que NAICA a observé le rétablissement. Le ticket GLPI, lui, n'est ni lu ni modifié par NAICA : il se clôt côté Helpdesk.",
    see: ["incident"],
  },
  {
    id: "knowledge-gap",
    term: "Lacune de connaissance",
    definition:
      "Une limite documentée de l'analyse : une information que NAICA n'a pas pu obtenir (équipement attendu non résolu, commande non supportée, accès manquant). Ce n'est ni une alerte ni une non-conformité.",
    why: "Elle vous dit quoi collecter ou quel accès donner pour que NAICA puisse conclure.",
    see: ["coverage", "unknown"],
  },
  {
    id: "confirmed-cve",
    term: "CVE confirmée",
    definition:
      "Une vulnérabilité dont NAICA a établi qu'elle s'applique à l'équipement : version logicielle concernée et condition d'exposition vérifiées par la preuve.",
    why: "C'est un risque de sécurité établi. Seules les CVE confirmées sont comptées comme tel dans la vue Direction.",
    see: ["possible-cve"],
  },
  {
    id: "possible-cve",
    term: "CVE possible",
    definition:
      "Une vulnérabilité qui pourrait s'appliquer, mais dont l'applicabilité n'est pas établie par la preuve (condition d'exposition inconnue, par exemple). Ce n'est pas un risque confirmé.",
    why: "À vérifier avant d'agir ; ne la présentez pas comme une exposition avérée.",
    see: ["confirmed-cve", "unknown"],
  },
  {
    id: "ai",
    term: "Analyse générée par IA",
    definition:
      "Un texte produit par un modèle de langage à partir de faits fournis par NAICA. Il est toujours étiqueté « Analyse générée par IA — informative, non autoritaire ». L'ancrage n'étant pas vérifié (GROUNDING_NOT_VERIFIED), il ne prouve rien.",
    why: "L'IA explique, elle ne décide pas : elle ne change ni un état, ni une priorité, ni un ticket. Sans elle, NAICA affiche une explication déterministe.",
    see: ["evidence"],
  },
];

export function glossaryEntry(id: string): GlossaryEntry | undefined {
  return GLOSSARY.find((g) => g.id === id);
}

/** Ancre de la page de guide pour un terme (utilisée par les liens d'aide contextuels). */
export function glossaryHref(id: string): string {
  return `/documentation#glossaire-${id}`;
}

export function searchGlossary(query: string): GlossaryEntry[] {
  const q = query.trim().toLowerCase();
  if (!q) return GLOSSARY;
  return GLOSSARY.filter((g) => `${g.term} ${g.definition} ${g.why}`.toLowerCase().includes(q));
}
