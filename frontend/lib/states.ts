/**
 * États vides et de chargement — textes purs (testables). Règle : l'absence de donnée n'est jamais présentée comme « sain ».
 * "none" (rien à signaler) n'est affirmé que pour un objet observé ; sans preuve on dit « aucune donnée » ou « connaissance insuffisante ».
 */

export type EmptyKind =
  | "none" // l'objet est observé et il n'y en a aucun
  | "no_data" // rien n'a été collecté / mesuré
  | "insufficient_knowledge" // site ou périmètre trop peu connu pour conclure
  | "not_applicable" // la notion ne s'applique pas
  | "none_yet" // rien n'a encore été produit (rapport, ticket…)
  | "filtered"; // des éléments existent mais aucun ne correspond aux filtres

export interface EmptyCopy {
  kind: EmptyKind;
  title: string;
  message: string;
}

export interface EmptyOptions {
  /** Nom de l'objet au singulier, ex. « incident actif », « ticket ». */
  subject: string;
  /** Genre grammatical de l'objet (pour « aucun / aucune »). Défaut : masculin. */
  feminine?: boolean;
  /** Vrai si des sites à confiance limitée/inconnue existent : le « aucun » est alors tempéré. */
  limitedKnowledge?: boolean;
  /** Action suggérée pour obtenir la donnée. */
  hint?: string;
}

export function emptyStateCopy(kind: EmptyKind, o: EmptyOptions): EmptyCopy {
  const none = o.feminine ? "Aucune" : "Aucun";
  switch (kind) {
    case "none":
      return {
        kind,
        title: `${none} ${o.subject} enregistré${o.feminine ? "e" : ""}`,
        message: o.limitedKnowledge
          ? "Ceci ne couvre que ce que NAICA observe : sur les sites à connaissance limitée ou indéterminée, l'absence d'élément n'implique pas une infrastructure saine."
          : "Aucun élément n'est enregistré pour le périmètre observé.",
      };
    case "no_data":
      return {
        kind,
        title: "Aucune donnée collectée",
        message: `Rien n'a été collecté ou mesuré pour le moment : impossible de conclure sur ${o.subject}.${o.hint ? ` ${o.hint}` : ""}`,
      };
    case "insufficient_knowledge":
      return {
        kind,
        title: "Connaissance insuffisante",
        message: `NAICA ne connaît pas assez ce périmètre pour se prononcer sur ${o.subject}. Ce n'est pas un résultat favorable.${o.hint ? ` ${o.hint}` : ""}`,
      };
    case "not_applicable":
      return {
        kind,
        title: "Non applicable",
        message: `${o.subject[0].toUpperCase()}${o.subject.slice(1)} ne s'applique pas à ce périmètre d'après les preuves disponibles.`,
      };
    case "none_yet":
      return {
        kind,
        title: `${none} ${o.subject} pour le moment`,
        message: o.hint ?? "Rien n'a encore été produit.",
      };
    case "filtered":
      return {
        kind,
        title: "Aucun résultat pour ces filtres",
        message: `Des éléments existent peut-être : élargissez ou réinitialisez les filtres pour voir les ${o.subject}.`,
      };
  }
}
