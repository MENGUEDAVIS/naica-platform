# Processus de mise en production

1. **Vérifier en local** (depuis `backend/`) : `python -m pytest -q` (SQLite) puis `NAICA_PG_TEST_URL=... python -m pytest -q` (parité PostgreSQL, conteneur jetable). Depuis `frontend/` : `node --test --experimental-strip-types tests/*.test.ts`, `npx tsc --noEmit`, `npm run build`.
2. **Valider sur copie** : lancer l'application sur une copie de la base, parcourir `/pannes`, `/derive`, `/veille`, `/criticite`, `/ipam`, `/direction`.
3. **Commit** par lots cohérents sur `main` (voir l'historique), message en anglais `type(scope): résumé`.
4. **Push `main`** : la CI (`.github/workflows/ci.yml`) exécute le quality-gate puis construit et publie les images `ghcr.io/<propriétaire>/naica-backend` et `naica-frontend` (tags `latest` et `sha`).
5. **Déploiement** : tirer les nouvelles images sur le serveur de production ; **sauvegarder `naica.db` avant** (les migrations 0016 s'appliquent au démarrage, elles ne suppriment rien).
6. **Après déploiement** : `GET /api/v1/system/storage`, `GET /api/v1/notifications/validation`, ouvrir `/pannes` et `/derive`. Les effets externes (`notifications_live`, `ticketing_live`) restent à `false` jusqu'à validation écrite enregistrée via `POST /api/v1/validations`.
7. **Retour arrière** : redéployer le tag `sha` précédent ; restaurer la sauvegarde seulement si une migration a posé problème.
