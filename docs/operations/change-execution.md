# Exécution des changements et retour arrière

## Parcours
Demande → simulation → approbation (auteur ≠ approbateur, sauf dérogation administrateur) → **Exécuter**.
Une écriture réelle n'est acceptée que pour les commandes exactes d'une demande `APPROVED`, sur un équipement qu'elle vise.
L'onglet « Édition » de la fiche équipement ne sert plus qu'à la simulation tant que `NAICA_REQUIRE_APPROVED_CHANGE` n'est pas `false`.
Le verrou `NAICA_LIVE_CONFIG_APPLY_ENABLED` reste nécessaire.

## Déroulement sur l'équipement
1. Sauvegarde de la configuration (sans elle, rien n'est envoyé).
2. Vérification de `show archive` (sans archive utilisable, rien n'est envoyé).
3. `configure terminal revert timer N`, arrêt à la première commande refusée.
4. Contrôle sur une nouvelle session, puis `configure confirm`. Sinon `configure revert now` ; à défaut le minuteur annule seul.
5. `write memory` seulement si demandé, après confirmation (non coché par défaut).
Un échec sur un équipement arrête les suivants de la même exécution.

## Prérequis sur chaque équipement Cisco IOS
```
archive
 path flash:naica-archive
 maximum 5
```
Sans ce prérequis, l'exécution est refusée. Le retour manuel (`manual_rollback: true` dans l'API) reste possible et explicite.

## Ce que le contrôle ne vérifie pas
Il prouve que l'administration répond encore, pas que le service des utilisateurs fonctionne.

## Validation avant production (non faite : aucun équipement réel contacté lors du développement)
Sur un switch de laboratoire du même modèle et de la même version :
1. Changement bénin (description de port) : statut `EXECUTED`, `show archive` et configuration vérifiés.
2. Commande invalide en deuxième position : la première doit être annulée.
3. Changement coupant l'accès d'administration : retour au bout du délai.
4. Équipement sans `archive` : refus, aucune commande envoyée.
5. Accès via rebond : vérifier la seconde session.
