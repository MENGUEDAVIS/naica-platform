# Bascule PostgreSQL en production — Kit & Runbook NAICA v2

> **Cible** : Serveur Windows équipé de Docker Desktop exécutant `docker-compose.prod.yml`.  
> **Moteur cible** : PostgreSQL 16 (`postgres:16-alpine`, conteneur `naica-postgres`, volume persistant `postgres-data`).  
> **Garantie de sécurité** : Le fichier `./data/naica.db` d'origine n'est **jamais modifié ni supprimé** durant la bascule. Le retour arrière vers SQLite s'effectue en moins de 2 minutes.

---

## 1. Vue d'ensemble et outils fournis

Ce kit accompagne le passage de la persistance SQLite (`./data/naica.db`) vers PostgreSQL 16 en production sans perte de données :

| Fichier | Rôle |
|---|---|
| `docker-compose.prod.yml` | Définition de la pile de production (`naica-postgres`, `naica-backend`, `naica-frontend`, `naica-prometheus`, `naica-grafana`) |
| `deploy.env.example` | Modèle des variables d'environnement de production à copier vers `.env` |
| `backend/scripts/migrate_sqlite_to_postgres.py` | Script Python de migration, réconciliation SHA-256 table par table, validation FK et resynchronisation des séquences `id` |
| `scripts/prod-migrate-postgres.ps1` | Script PowerShell orchestrant la bascule complète (avec mode simulation `-DryRun`) |
| `scripts/pg-backup.ps1` | Script PowerShell de sauvegarde quotidienne compressée (`pg_dump -Fc`) avec rétention glissante |

---

## 2. Prérequis et vérifications pré-bascule

Effectuer ces vérifications **avant** d'ouvrir la fenêtre de maintenance (aucun impact sur le service en cours).

### 2.1 Espace disque disponible (règle >= 3× `naica.db`)

L'hôte Windows doit disposer d'au moins **3 fois la taille cumulée** de `./data/naica.db` (et de ses fichiers journaux `-wal` / `-shm` éventuels) pour accueillir :
1. La sauvegarde horodatée intacte dans `./data/backups/` ;
2. La copie jetable temporaire créée pendant la migration ;
3. Le volume persistant PostgreSQL `postgres-data`.

```powershell
# Depuis la racine du déploiement NAICA (ex. C:\NAICA)
$dbFiles = Get-ChildItem .\data\naica.db* -ErrorAction SilentlyContinue
$dbSizeBytes = ($dbFiles | Measure-Object -Property Length -Sum).Sum
$drive = (Get-Item .\data).PSDrive
$freeBytes = $drive.Free

Write-Host ("Taille SQLite (+WAL/SHM) : {0:N2} Mo" -f ($dbSizeBytes / 1MB))
Write-Host ("Minimum requis (3x)      : {0:N2} Mo" -f (($dbSizeBytes * 3) / 1MB))
Write-Host ("Espace libre sur {0}:      : {1:N2} Go" -f $drive.Name, ($freeBytes / 1GB))
```

### 2.2 Mot de passe fort et variables `.env`

Vérifier que le fichier `.env` à la racine du déploiement est aligné avec `deploy.env.example` :

```dotenv
# Base de données PostgreSQL 16
NAICA_DB_BACKEND=postgres
NAICA_ALLOW_PROD_POSTGRES=true
NAICA_PG_DB=naica
NAICA_PG_USER=naica
NAICA_PG_PASSWORD=<MOT_DE_PASSE_FORT_ALEATOIRE>

# Ports hôte exposés sur le serveur Windows
NAICA_BACKEND_PORT=18405
NAICA_FRONTEND_PORT=18095
NAICA_PROMETHEUS_PORT=19091
NAICA_GRAFANA_PORT=13017
NAICA_FLOW_PORT=12055
```

> **Important** :
> - Ne jamais laisser `NAICA_PG_PASSWORD` vide ou à la valeur d'exemple `changez-moi` (le script `prod-migrate-postgres.ps1` refuse tout mot de passe faible ou par défaut).
> - Éviter les caractères spéciaux réservés aux URL (`@`, `:`, `/`, `?`, `#`, `%`) dans `NAICA_PG_PASSWORD`, car `docker-compose.prod.yml` construit `NAICA_PG_URL` par interpolation directe.
> - Pour générer un mot de passe alphanumérique robuste de 32 caractères sous PowerShell :

```powershell
$chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
-join (1..32 | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
```

### 2.3 Vérification de `docker-compose.prod.yml` et des images

Valider la syntaxe du fichier Compose et pré-télécharger les images avant la coupure afin de réduire la durée d'indisponibilité :

```powershell
# Validation de la configuration Compose (vérifie aussi la présence de NAICA_PG_PASSWORD dans .env)
docker compose -f docker-compose.prod.yml config --quiet

# Pré-téléchargement des images (postgres:16-alpine, backend, frontend, prometheus, grafana)
docker compose -f docker-compose.prod.yml pull
```

Vérifier la présence des répertoires persistants sur le serveur :
- `./config/settings.yaml` et `./config/.vault_key`
- `./data/naica.db`
- `./logs` et `./forti`

---

## 3. Procédure de bascule (zéro perte de données)

### 3.1 Mode recommandé : script automatisé `scripts/prod-migrate-postgres.ps1`

Toujours commencer par une **simulation sans impact (`-DryRun`)** pour valider `.env`, l'espace disque et la séquence exacte des commandes :

```powershell
# 1. Simulation à blanc (aucun arrêt de conteneur, aucune écriture)
.\scripts\prod-migrate-postgres.ps1 -DryRun

# 2. Exécution réelle de la bascule
.\scripts\prod-migrate-postgres.ps1
```

Paramètres disponibles :
- `-ComposeFile` (défaut : `docker-compose.prod.yml`)
- `-SqlitePath` (défaut : `.\data\naica.db`)
- `-BackupDir` (défaut : `.\data\backups`)
- `-TruncateTarget` *(optionnel)* : réinitialise le schéma `public` de PostgreSQL avant import (utile uniquement en cas de relance après une tentative incomplète)
- `-DryRun` : affiche toutes les étapes sans rien exécuter

---

### 3.2 Détail des 5 étapes (et commandes manuelles équivalentes)

Le script exécute dans l'ordre strict les 5 étapes ci-dessous.

#### Étape 1 — Arrêt propre de `naica-backend`

L'arrêt de `naica-backend` fige immédiatement la base SQLite et empêche toute écriture concurrente ou transaction WAL en cours :

```powershell
docker compose -f docker-compose.prod.yml stop backend
```

#### Étape 2 — Sauvegarde horodatée intacte de `./data/naica.db`

Le fichier `./data/naica.db` (ainsi que `naica.db-wal` et `naica.db-shm` s'ils sont présents) est copié dans un répertoire horodaté sous `./data/backups/pre-pg-cutover-YYYYMMDD-HHMMSS/`, accompagné d'un fichier `SHA256SUMS.txt`.  
Le fichier `./data/naica.db` d'origine n'est **jamais modifié**.

```powershell
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$dest = ".\data\backups\pre-pg-cutover-$ts"
New-Item -ItemType Directory -Path $dest -Force | Out-Null
Copy-Item .\data\naica.db* -Destination $dest
Get-FileHash "$dest\naica.db*" -Algorithm SHA256 | Format-Table -AutoSize
```

#### Étape 3 — Démarrage de `naica-postgres` et attente `healthy`

Démarre uniquement PostgreSQL 16 (`postgres:16-alpine`) avec le volume persistant `postgres-data` et attend que `pg_isready` réussisse :

```powershell
docker compose -f docker-compose.prod.yml up -d postgres

# Attendre que PostgreSQL accepte les connexions
docker exec naica-postgres pg_isready -U naica -d naica
docker inspect --format "{{.State.Health.Status}}" naica-postgres
```

#### Étape 4 — Migration et réconciliation via `migrate_sqlite_to_postgres.py`

Exécute le script de migration dans un conteneur `backend` éphémère (`--rm --no-deps`), qui hérite directement de `NAICA_PG_URL` (`postgresql+psycopg://...@postgres:5432/...`) et du montage `./data:/app/data` :

```powershell
docker compose -f docker-compose.prod.yml run --rm --no-deps backend `
  python /app/scripts/migrate_sqlite_to_postgres.py --source /app/data/naica.db
```

Ce script garantit automatiquement :
1. **Copie jetable en lecture seule** : utilise l'API SQLite `backup()` en mode `ro` pour capturer proprement les frames WAL sans jamais altérer `/app/data/naica.db`.
2. **Transfert complet et vérification `PASS`** : compare pour chaque table le nombre de lignes et les **empreintes SHA-256** indépendantes de l'ordre (`MATCH` exigé sur 100 % des tables).
3. **Validation des clés étrangères** : ajoute et vérifie les contraintes FK (`violations=0`).
4. **Resynchronisation des séquences `id`** : aligne toutes les séquences PostgreSQL (`Sequences synced`) pour éviter toute collision de clé primaire lors des insertions futures.
5. **Création des tables des migrations `0020`–`0022`** : applique `md_full.create_all(..., checkfirst=True)` depuis `schema_manifest.json` afin que les tables les plus récentes existent même si la source SQLite ne les contenait pas encore.

> **Critère d'acceptation** : le script doit afficher `Status : PASS` et retourner le code de sortie **`0`**. En cas de code différent de `0`, **ne pas démarrer la pile** et appliquer la procédure de retour arrière (section 4).

#### Étape 5 — Démarrage complet et contrôles post-bascule

Une fois la migration validée (`PASS`), démarrer l'ensemble de la pile de production :

```powershell
docker compose -f docker-compose.prod.yml up -d
```

Vérifier les journaux de démarrage puis sonder les points d'API essentiels (port par défaut `18405`, ou `${NAICA_BACKEND_PORT}`) :

```powershell
# Journaux backend (aucune erreur de connexion PostgreSQL)
docker logs --tail 80 naica-backend

# Contrôles HTTP post-bascule
$port = 18405
Invoke-RestMethod "http://localhost:$port/api/v1/health"
Invoke-RestMethod "http://localhost:$port/api/v1/devices" | Select-Object -First 5
Invoke-RestMethod "http://localhost:$port/api/v1/netops/vault/devices"
Invoke-RestMethod "http://localhost:$port/api/v1/connectors"
```

Contrôler également l'interface web sur `http://localhost:18095` (ou `${NAICA_FRONTEND_PORT}`) : affichage des équipements, coffre-fort NetOps, connecteurs et absence d'erreur dans la console navigateur.

---

## 4. Procédure de retour arrière (< 2 minutes)

Parce que `./data/naica.db` est resté intact sur le serveur (et dupliqué dans `./data/backups/`), le retour arrière vers SQLite est immédiat :

1. Éditer `.env` et remplacer :
   ```dotenv
   NAICA_DB_BACKEND=sqlite
   ```
2. Recréer et redémarrer uniquement `naica-backend` afin qu'il relise `.env` :
   ```powershell
   docker compose -f docker-compose.prod.yml up -d --force-recreate backend
   ```
3. Vérifier la reprise du service :
   ```powershell
   Invoke-RestMethod "http://localhost:18405/api/v1/health"
   Invoke-RestMethod "http://localhost:18405/api/v1/devices" | Select-Object -First 3
   ```

> **Points d'attention après un retour arrière** :
> - Ne pas supprimer immédiatement le volume `postgres-data` afin de conserver les éléments de diagnostic.
> - Les modifications enregistrées dans PostgreSQL **après** la bascule ne seront pas présentes dans `naica.db`.
> - Si `naica-backend` devait être redémarré sans PostgreSQL du tout, notez que `docker-compose.prod.yml` déclare `depends_on: postgres (service_healthy)` : laisser `naica-postgres` démarré (il n'est pas utilisé quand `NAICA_DB_BACKEND=sqlite`).

---

## 5. Sauvegardes quotidiennes et restauration

### 5.1 Exécution manuelle de la sauvegarde (`scripts/pg-backup.ps1`)

Le script `scripts/pg-backup.ps1` produit un dump binaire compressé (`pg_dump -Fc`) horodaté dans `.\data\backups\postgres\`, vérifie que sa taille est non nulle, génère son empreinte `.sha256` et purge automatiquement les sauvegardes de plus de **14 jours** :

```powershell
# Sauvegarde immédiate (rétention par défaut : 14 jours)
.\scripts\pg-backup.ps1

# Exemple avec rétention personnalisée (30 jours)
.\scripts\pg-backup.ps1 -RetentionDays 30
```

### 5.2 Planification automatique (Planificateur de tâches Windows)

Exécuter une fois dans une console PowerShell **en tant qu'administrateur** pour planifier une sauvegarde quotidienne à **02h30** (adapter `-WorkingDirectory` au répertoire d'installation réel, ex. `C:\NAICA`) :

```powershell
$naicaDir = "C:\NAICA"
$action = New-ScheduledTaskAction `
  -Execute "powershell.exe" `
  -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$naicaDir\scripts\pg-backup.ps1`"" `
  -WorkingDirectory $naicaDir

$trigger = New-ScheduledTaskTrigger -Daily -At 2:30AM
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopIfGoingOnBatteries

Register-ScheduledTask `
  -TaskName "NAICA-PostgreSQL-DailyBackup" `
  -Description "Sauvegarde quotidienne compressée de la base PostgreSQL NAICA (rétention 14 jours)" `
  -Action $action `
  -Trigger $trigger `
  -Settings $settings `
  -RunLevel Highest
```

Tester immédiatement la tâche planifiée puis vérifier le fichier généré dans `.\data\backups\postgres\` :

```powershell
Start-ScheduledTask -TaskName "NAICA-PostgreSQL-DailyBackup"
Get-ChildItem .\data\backups\postgres\*.dump | Sort-Object LastWriteTime -Descending | Select-Object -First 5
```

### 5.3 Procédure de restauration (`pg_restore` / `psql`)

#### Restauration depuis un dump compressé `.dump` (format `pg_dump -Fc`, produit par `pg-backup.ps1`)

> Sous Windows PowerShell, copier le fichier dans le conteneur via `docker cp` évite toute altération binaire liée aux redirections de flux.

```powershell
# 1. Arrêter le backend pour éviter toute connexion active pendant la restauration
docker compose -f docker-compose.prod.yml stop backend

# 2. Copier le dump dans le conteneur PostgreSQL
$dumpFile = ".\data\backups\postgres\naica-YYYYMMDD-HHMMSS.dump"
docker cp $dumpFile naica-postgres:/tmp/naica-restore.dump

# 3. Restaurer la base (--clean --if-exists recrée proprement tous les objets)
docker exec naica-postgres pg_restore `
  -U naica `
  -d naica `
  --clean --if-exists --no-owner --no-privileges `
  /tmp/naica-restore.dump

# 4. Nettoyer le fichier temporaire dans le conteneur
docker exec naica-postgres rm -f /tmp/naica-restore.dump

# 5. Redémarrer le backend et vérifier la santé
docker compose -f docker-compose.prod.yml start backend
Invoke-RestMethod "http://localhost:18405/api/v1/health"
```

#### Restauration depuis un dump SQL texte `.sql` (via `psql`)

Si une sauvegarde au format SQL brut (`.sql`) doit être réimportée :

```powershell
docker compose -f docker-compose.prod.yml stop backend
docker cp .\data\backups\postgres\naica-YYYYMMDD-HHMMSS.sql naica-postgres:/tmp/naica-restore.sql
docker exec naica-postgres psql -U naica -d naica -v ON_ERROR_STOP=1 -f /tmp/naica-restore.sql
docker exec naica-postgres rm -f /tmp/naica-restore.sql
docker compose -f docker-compose.prod.yml start backend
```

---

## 6. Dépannage rapide

| Symptôme | Cause probable | Résolution |
|---|---|---|
| `ERROR: --pg-url or NAICA_PG_URL is required` | Variable `NAICA_PG_PASSWORD` absente du `.env` | Renseigner `NAICA_PG_PASSWORD` dans `.env` et relancer |
| Erreur d'authentification ou d'URL PostgreSQL | Caractère réservé (`@`, `:`, `/`, `#`, `%`) dans `NAICA_PG_PASSWORD` | Régénérer un mot de passe alphanumérique, recréer le volume si base neuve |
| `Target database is not empty` lors d'une 2e tentative | Une tentative précédente a partiellement créé des tables | Relancer avec `.\scripts\prod-migrate-postgres.ps1 -TruncateTarget` |
| `naica-postgres` reste `unhealthy` | Volume corrompu ou mot de passe modifié après initialisation | Consulter `docker logs naica-postgres` |
| Réconciliation `FAIL` sur une table | Anomalie de données ou divergence d'empreinte | Consulter la sortie détaillée, ne pas basculer, appliquer le retour arrière (section 4) |
