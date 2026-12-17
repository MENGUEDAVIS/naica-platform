/** Règles de navigation clavier d'une boîte de dialogue (pures, testables). */

export const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Index à focaliser après Tab / Maj+Tab dans un piège à focus.
 * `current` = -1 quand le focus est hors de la liste (par ex. sur le conteneur) : Tab va au premier, Maj+Tab au dernier.
 */
export function nextFocusIndex(count: number, current: number, backwards: boolean): number {
  if (count <= 0) return -1;
  if (current < 0) return backwards ? count - 1 : 0;
  if (backwards) return current === 0 ? count - 1 : current - 1;
  return current === count - 1 ? 0 : current + 1;
}

/** Mappe une touche à l'action d'un menu de résultats (palette de commandes). */
export function listNavigation(key: string, active: number, count: number): { active: number; activate: boolean } {
  if (count <= 0) return { active: 0, activate: false };
  switch (key) {
    case "ArrowDown":
      return { active: Math.min(active + 1, count - 1), activate: false };
    case "ArrowUp":
      return { active: Math.max(active - 1, 0), activate: false };
    case "Home":
      return { active: 0, activate: false };
    case "End":
      return { active: count - 1, activate: false };
    case "Enter":
      return { active: Math.min(Math.max(active, 0), count - 1), activate: true };
    default:
      return { active, activate: false };
  }
}
