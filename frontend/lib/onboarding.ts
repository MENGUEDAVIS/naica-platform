/**
 * Introduction de première connexion — contenu et règles d'affichage (fonctions pures, testables).
 * Volontairement court : 4 écrans, jamais bloquant, rouvrable depuis le guide.
 */

export type OnboardingRole = "viewer" | "operator" | "admin";

export interface OnboardingStep {
  id: string;
  title: string;
  /** Puces courtes ; chaque puce tient en une ligne ou deux. */
  points: string[];
  /** Identifiant de terme du glossaire à proposer en lien (facultatif). */
  glossary?: string[];
}

const COMMON_STEPS: OnboardingStep[] = [
  {
    id: "what",
    title: "Ce qu'est NAICA — et ce qu'il ne fait pas",
    points: [
      "NAICA supervise le réseau de CFAO Mobility Cameroun : il collecte les configurations, mesure la joignabilité et les liens WAN, évalue la conformité, les vulnérabilités et le cycle de vie, et vous aide à décider.",
      "Il ne remplace pas GLPI : il envoie des tickets par courriel au Helpdesk, mais ne lit pas GLPI et ne le clôt pas.",
      "Il n'applique aucune configuration en direct : l'application sur équipement réel est verrouillée par défaut, seule la simulation (dry-run) existe.",
      "Il n'invente rien : sans preuve, il affiche « inconnu ».",
    ],
  },
  {
    id: "read",
    title: "Lire l'état du réseau sans se tromper",
    points: [
      "Confiance du site : Autoritaire, Partielle, Restreinte (LIMITED) ou Indéterminée (UNKNOWN). Sur un site LIMITED ou UNKNOWN, l'absence d'alerte n'implique PAS un site sain.",
      "Fraîcheur : une preuve a moins de 48 h (fraîche) ou plus (obsolète). Relancez une collecte si elle est obsolète.",
      "Inconnu : jamais vert. Cela veut dire « non mesuré », pas « sans problème ».",
      "Alerte ≠ incident : l'alerte est un signal à traiter ; l'incident regroupe plusieurs alertes liées pour une même panne.",
    ],
    glossary: ["trust", "stale", "unknown", "alert", "incident"],
  },
  {
    id: "act",
    title: "Agir : traitements, tickets et IA",
    points: [
      "Traitement : un plan de correction avec ses prérequis et ses bloqueurs. NAICA le prépare et le contrôle, un humain décide et exécute.",
      "Ticket : envoyé par courriel au collecteur GLPI. NAICA le suit localement (envoyé, échoué, résolu localement) ; la clôture reste côté Helpdesk.",
      "IA : facultative et étiquetée « Analyse générée par IA — informative, non autoritaire ». Elle explique, elle ne décide jamais.",
    ],
    glossary: ["treatment", "ticket", "ai"],
  },
  {
    id: "help",
    title: "Où trouver de l'aide",
    points: [
      "Guide d'utilisation (menu Aide) : toutes les pages, les procédures pas à pas pour l'opérateur et l'administrateur.",
      "Glossaire (dans le guide) : les mots difficiles en français courant. Les icônes ⓘ à côté des notions clés y renvoient.",
      "Recherche rapide : Ctrl+K pour trouver une page, un site, un équipement (nom, IP, numéro de série), une alerte, un incident, une CVE, un ticket ou un traitement.",
      "Cette introduction se rouvre depuis le guide.",
    ],
  },
];

const ROLE_STEP: Record<OnboardingRole, OnboardingStep> = {
  viewer: {
    id: "role",
    title: "Votre rôle : lecteur",
    points: [
      "Vous consultez toutes les pages, téléchargez les rapports déjà générés et utilisez l'assistant.",
      "Les boutons d'action (acquitter, résoudre, créer un ticket, lancer une collecte) ne vous sont pas proposés : c'est une question de droits, pas une panne.",
      "Générer un rapport demande le rôle opérateur. Les rapports existent par public : Direction (synthèse courte), Auditeur (preuves), etc.",
    ],
  },
  operator: {
    id: "role",
    title: "Votre rôle : opérateur",
    points: [
      "Vous traitez les alertes et incidents : acquitter, mettre en sourdine, résoudre en motivant, rouvrir. Chaque action est inscrite au journal d'audit.",
      "Vous créez ou relancez un ticket Helpdesk depuis la fiche d'une alerte ou d'un incident.",
      "Vous lancez les collectes, sondez le WAN et gérez les liens supervisés.",
      "Le guide contient une partie « Guide de l'opérateur » avec les procédures détaillées.",
    ],
  },
  admin: {
    id: "role",
    title: "Votre rôle : administrateur",
    points: [
      "Vous avez tous les droits de l'opérateur, plus la gestion des utilisateurs et des paramètres.",
      "Changez le mot de passe du compte initial si ce n'est pas fait.",
      "Plusieurs réglages sont volontairement dans le fichier de configuration du serveur (billetterie, seuils WAN, rapports planifiés, verrou d'application live) : voir « Guide de l'administrateur ».",
      "Vous seul approuvez ou révoquez une exception de conformité.",
    ],
  },
};

/** Rôle inconnu ou absent => lecteur (le moins de droits annoncés). */
export function normalizeRole(role: string | null | undefined): OnboardingRole {
  const r = (role || "").toLowerCase();
  return r === "admin" || r === "operator" ? r : "viewer";
}

/** 4 écrans communs + 1 écran de rôle inséré avant l'écran d'aide. */
export function onboardingSteps(role: string | null | undefined): OnboardingStep[] {
  const steps = COMMON_STEPS.slice();
  steps.splice(steps.length - 1, 0, ROLE_STEP[normalizeRole(role)]);
  return steps;
}

export const ONBOARDING_VERSION = "1";

/** Clé de stockage navigateur par utilisateur et par version de contenu. */
export function onboardingStorageKey(username: string | null | undefined): string {
  return `naica.onboarding.v${ONBOARDING_VERSION}.${(username || "anonyme").toLowerCase()}`;
}

/** Affiché tant que la valeur stockée n'est pas posée ; un stockage illisible n'empêche jamais l'affichage unique de la session. */
export function shouldShowOnboarding(storedValue: string | null | undefined): boolean {
  return storedValue !== "done";
}
