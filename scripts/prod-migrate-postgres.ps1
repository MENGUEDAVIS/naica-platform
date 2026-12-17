<#
.SYNOPSIS
    Script de bascule de production NAICA v2 : SQLite -> PostgreSQL 16 (Docker Compose).

.DESCRIPTION
    Orchestre de manière sûre et réversible la migration de la base SQLite de production
    vers PostgreSQL 16 défini dans docker-compose.prod.yml :
      1. Vérifie .env, la robustesse de NAICA_PG_PASSWORD et l'espace disque (>= 3x naica.db).
      2. Arrête proprement naica-backend pour figer SQLite sans écriture concurrente.
      3. Crée une sauvegarde horodatée intacte de naica.db (+ -wal / -shm si présents).
      4. Démarre le service postgres et attend que pg_isready réussisse.
      5. Exécute /app/scripts/migrate_sqlite_to_postgres.py dans le conteneur backend
         et exige un code de sortie 0 (statut PASS).
      6. Démarre la pile complète et sonde http://localhost:<NAICA_BACKEND_PORT>/api/v1/health.
    En cas d'échec à n'importe quelle étape, affiche la procédure exacte de retour arrière.

.PARAMETER ComposeFile
    Chemin vers le fichier Docker Compose de production (défaut : docker-compose.prod.yml).

.PARAMETER SqlitePath
    Chemin vers la base SQLite de production (défaut : .\data\naica.db).

.PARAMETER BackupDir
    Répertoire racine des sauvegardes pré-bascule (défaut : .\data\backups).

.PARAMETER EnvFile
    Chemin vers le fichier .env de production (défaut : .env).

.PARAMETER TruncateTarget
    Réinitialise le schéma public PostgreSQL avant migration (--truncate).
    À n'utiliser qu'en cas de relance explicite après une tentative incomplète.

.PARAMETER DryRun
    Mode simulation : vérifie les prérequis et affiche chaque étape sans rien exécuter.

.EXAMPLE
    .\scripts\prod-migrate-postgres.ps1 -DryRun

.EXAMPLE
    .\scripts\prod-migrate-postgres.ps1
#>

[CmdletBinding()]
param(
    [string]$ComposeFile = "docker-compose.prod.yml",
    [string]$SqlitePath = ".\data\naica.db",
    [string]$BackupDir = ".\data\backups",
    [string]$EnvFile = ".env",
    [switch]$TruncateTarget,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# --- Fonctions utilitaires ---

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "=================================================================" -ForegroundColor Cyan
    Write-Host "  $Message" -ForegroundColor Cyan
    Write-Host "=================================================================" -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message" -ForegroundColor Gray
}

function Write-Ok {
    param([string]$Message)
    Write-Host "[OK]   $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Read-DotEnv {
    param([string]$Path)
    $map = @{}
    foreach ($rawLine in Get-Content -Path $Path -Encoding UTF8) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) {
            continue
        }
        $idx = $line.IndexOf("=")
        if ($idx -lt 1) {
            continue
        }
        $key = $line.Substring(0, $idx).Trim()
        $val = $line.Substring($idx + 1).Trim()
        if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
            if ($val.Length -ge 2) {
                $val = $val.Substring(1, $val.Length - 2)
            }
        }
        $map[$key] = $val
    }
    return $map
}

function Show-RollbackInstructions {
    param(
        [string]$ComposeFilePath,
        [string]$BackupFolder,
        [string]$BackendPort
    )
    Write-Host ""
    Write-Host "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!" -ForegroundColor Red
    Write-Host "  PROCÉDURE DE RETOUR ARRIÈRE (< 2 MINUTES)" -ForegroundColor Red
    Write-Host "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!" -ForegroundColor Red
    Write-Host "Votre fichier SQLite d'origine n'a PAS été modifié." -ForegroundColor Yellow
    if (-not [string]::IsNullOrWhiteSpace($BackupFolder)) {
        Write-Host "Sauvegarde pré-bascule disponible : $BackupFolder" -ForegroundColor Yellow
    }
    Write-Host ""
    Write-Host "1. Dans le fichier .env, définir :" -ForegroundColor White
    Write-Host "     NAICA_DB_BACKEND=sqlite" -ForegroundColor White
    Write-Host ""
    Write-Host "2. Redémarrer le backend NAICA :" -ForegroundColor White
    Write-Host "     docker compose -f $ComposeFilePath up -d --force-recreate backend" -ForegroundColor White
    Write-Host ""
    Write-Host "3. Vérifier la santé de l'API :" -ForegroundColor White
    Write-Host "     Invoke-RestMethod http://localhost:$BackendPort/api/v1/health" -ForegroundColor White
    Write-Host "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!" -ForegroundColor Red
}

$createdBackupFolder = ""
$backendPort = "18405"

try {
    if ($DryRun) {
        Write-Warn "MODE SIMULATION (-DryRun) ACTIVÉ : aucune commande destructive ne sera exécutée."
    }

    # -------------------------------------------------------------------------
    # ÉTAPE 0 : Prérequis, .env, mot de passe fort et espace disque
    # -------------------------------------------------------------------------
    Write-Step "Étape 0/6 — Vérification des prérequis (.env, sécurité, espace disque)"

    if (-not (Test-Path -Path $ComposeFile -PathType Leaf)) {
        throw "Fichier Docker Compose introuvable : $ComposeFile"
    }
    Write-Ok "Fichier Compose présent : $ComposeFile"

    if (-not (Test-Path -Path $EnvFile -PathType Leaf)) {
        throw "Fichier $EnvFile introuvable. Copier deploy.env.example vers .env et renseigner NAICA_PG_PASSWORD."
    }
    $envVars = Read-DotEnv -Path $EnvFile
    Write-Ok "Fichier d'environnement chargé : $EnvFile"

    $pgPassword = if ($envVars.ContainsKey("NAICA_PG_PASSWORD")) { $envVars["NAICA_PG_PASSWORD"] } else { "" }
    $pgUser     = if ($envVars.ContainsKey("NAICA_PG_USER") -and -not [string]::IsNullOrWhiteSpace($envVars["NAICA_PG_USER"])) { $envVars["NAICA_PG_USER"] } else { "naica" }
    $pgDb       = if ($envVars.ContainsKey("NAICA_PG_DB") -and -not [string]::IsNullOrWhiteSpace($envVars["NAICA_PG_DB"])) { $envVars["NAICA_PG_DB"] } else { "naica" }
    if ($envVars.ContainsKey("NAICA_BACKEND_PORT") -and -not [string]::IsNullOrWhiteSpace($envVars["NAICA_BACKEND_PORT"])) {
        $backendPort = $envVars["NAICA_BACKEND_PORT"]
    }
    $dbBackend = if ($envVars.ContainsKey("NAICA_DB_BACKEND")) { $envVars["NAICA_DB_BACKEND"] } else { "postgres" }

    # Contrôle de robustesse du mot de passe PostgreSQL
    $weakPasswords = @("", "changez-moi", "changeme", "naica", "postgres", "password", "admin", "root", "123456", "12345678")
    if ($weakPasswords -contains $pgPassword.ToLowerInvariant()) {
        throw "NAICA_PG_PASSWORD est absent ou utilise une valeur par défaut/faible interdite en production."
    }
    if ($pgPassword.Length -lt 12) {
        throw "NAICA_PG_PASSWORD est trop court ($($pgPassword.Length) caractères). Minimum exigé en production : 12 caractères."
    }
    if ($pgPassword -match '[@:/?#%\s]') {
        throw "NAICA_PG_PASSWORD contient un caractère réservé aux URL (@ : / ? # % ou espace). Utiliser un mot de passe alphanumérique."
    }
    Write-Ok "NAICA_PG_PASSWORD défini et conforme aux règles de sécurité (utilisateur=$pgUser, base=$pgDb)."

    if ($dbBackend -ne "postgres") {
        Write-Warn "NAICA_DB_BACKEND vaut '$dbBackend' dans $EnvFile. Définir NAICA_DB_BACKEND=postgres avant la mise en service définitive."
    }

    if (-not (Test-Path -Path $SqlitePath -PathType Leaf)) {
        throw "Base SQLite source introuvable : $SqlitePath"
    }
    $resolvedSqlite = (Resolve-Path -Path $SqlitePath).Path
    Write-Ok "Base SQLite source trouvée : $resolvedSqlite"

    # Calcul de la taille SQLite (+ WAL/SHM) et vérification d'espace libre >= 3x
    $sqliteTotalBytes = (Get-Item -Path $resolvedSqlite).Length
    foreach ($suffix in @("-wal", "-shm")) {
        $sidecar = "$resolvedSqlite$suffix"
        if (Test-Path -Path $sidecar -PathType Leaf) {
            $sqliteTotalBytes += (Get-Item -Path $sidecar).Length
        }
    }
    $requiredBytes = $sqliteTotalBytes * 3
    $driveRoot = [System.IO.Path]::GetPathRoot($resolvedSqlite)
    $driveLetter = $driveRoot.TrimEnd(":\")
    $psDrive = Get-PSDrive -Name $driveLetter -ErrorAction SilentlyContinue
    if ($null -ne $psDrive -and $null -ne $psDrive.Free) {
        Write-Info ("Taille SQLite (+WAL/SHM) : {0:N2} Mo | Minimum requis (3x) : {1:N2} Mo | Libre sur {2}: : {3:N2} Go" -f ($sqliteTotalBytes / 1MB), ($requiredBytes / 1MB), $driveLetter, ($psDrive.Free / 1GB))
        if ($psDrive.Free -lt $requiredBytes) {
            throw ("Espace disque insuffisant sur {0}: ({1:N2} Mo libres, {2:N2} Mo requis)." -f $driveLetter, ($psDrive.Free / 1MB), ($requiredBytes / 1MB))
        }
        Write-Ok "Espace disque suffisant vérifié."
    }

    # Calcul du chemin de la base SQLite à l'intérieur du conteneur (/app/data/...)
    $dataHostRoot = (Resolve-Path -Path ".\data" -ErrorAction SilentlyContinue)
    $containerSqlitePath = "/app/data/naica.db"
    if ($null -ne $dataHostRoot -and $resolvedSqlite.StartsWith($dataHostRoot.Path, [System.StringComparison]::OrdinalIgnoreCase)) {
        $rel = $resolvedSqlite.Substring($dataHostRoot.Path.Length).TrimStart("\", "/").Replace("\", "/")
        $containerSqlitePath = "/app/data/$rel"
    }
    Write-Info "Chemin SQLite dans le conteneur backend : $containerSqlitePath"

    # Vérification rapide de la présence de docker
    $null = Get-Command docker -ErrorAction Stop

    # -------------------------------------------------------------------------
    # ÉTAPE 1 : Arrêt propre de naica-backend
    # -------------------------------------------------------------------------
    Write-Step "Étape 1/6 — Arrêt propre de naica-backend (gel de SQLite)"
    if ($DryRun) {
        Write-Host "[DRY-RUN] docker compose -f $ComposeFile stop backend" -ForegroundColor Magenta
    } else {
        & docker compose -f $ComposeFile stop backend
        if ($LASTEXITCODE -ne 0) {
            throw "Échec de l'arrêt du service backend (code $LASTEXITCODE)."
        }
        Write-Ok "Service naica-backend arrêté proprement."
    }

    # -------------------------------------------------------------------------
    # ÉTAPE 2 : Sauvegarde horodatée intacte de naica.db (+ -wal / -shm)
    # -------------------------------------------------------------------------
    Write-Step "Étape 2/6 — Sauvegarde horodatée intacte de SQLite"
    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $createdBackupFolder = Join-Path -Path $BackupDir -ChildPath "pre-pg-cutover-$timestamp"

    if ($DryRun) {
        Write-Host "[DRY-RUN] Création du dossier : $createdBackupFolder" -ForegroundColor Magenta
        Write-Host "[DRY-RUN] Copie de $resolvedSqlite (+ -wal / -shm si présents) vers $createdBackupFolder" -ForegroundColor Magenta
        Write-Host "[DRY-RUN] Calcul et enregistrement des empreintes SHA-256 dans SHA256SUMS.txt" -ForegroundColor Magenta
    } else {
        New-Item -ItemType Directory -Path $createdBackupFolder -Force | Out-Null
        $copiedFiles = @()

        $destMain = Join-Path -Path $createdBackupFolder -ChildPath (Split-Path -Path $resolvedSqlite -Leaf)
        Copy-Item -Path $resolvedSqlite -Destination $destMain -Force
        $copiedFiles += $destMain

        foreach ($suffix in @("-wal", "-shm")) {
            $sidecar = "$resolvedSqlite$suffix"
            if (Test-Path -Path $sidecar -PathType Leaf) {
                $destSidecar = Join-Path -Path $createdBackupFolder -ChildPath (Split-Path -Path $sidecar -Leaf)
                Copy-Item -Path $sidecar -Destination $destSidecar -Force
                $copiedFiles += $destSidecar
            }
        }

        $hashLines = foreach ($f in $copiedFiles) {
            $h = Get-FileHash -Path $f -Algorithm SHA256
            "$($h.Hash)  $(Split-Path -Path $f -Leaf)"
        }
        $hashFile = Join-Path -Path $createdBackupFolder -ChildPath "SHA256SUMS.txt"
        $hashLines | Set-Content -Path $hashFile -Encoding UTF8

        Write-Ok "Sauvegarde horodatée créée ($($copiedFiles.Count) fichier(s)) : $createdBackupFolder"
    }

    # -------------------------------------------------------------------------
    # ÉTAPE 3 : Démarrage de postgres et attente pg_isready
    # -------------------------------------------------------------------------
    Write-Step "Étape 3/6 — Démarrage de naica-postgres et attente pg_isready"
    if ($DryRun) {
        Write-Host "[DRY-RUN] docker compose -f $ComposeFile up -d postgres" -ForegroundColor Magenta
        Write-Host "[DRY-RUN] Attente : docker exec naica-postgres pg_isready -U $pgUser -d $pgDb" -ForegroundColor Magenta
    } else {
        & docker compose -f $ComposeFile up -d postgres
        if ($LASTEXITCODE -ne 0) {
            throw "Échec du démarrage du conteneur postgres (code $LASTEXITCODE)."
        }

        $maxAttempts = 60
        $ready = $false
        for ($i = 1; $i -le $maxAttempts; $i++) {
            & docker exec naica-postgres pg_isready -U $pgUser -d $pgDb 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $ready = $true
                break
            }
            Write-Info "Attente de naica-postgres ($i/$maxAttempts)..."
            Start-Sleep -Seconds 2
        }
        if (-not $ready) {
            throw "naica-postgres n'est pas devenu prêt (pg_isready) après $($maxAttempts * 2) secondes."
        }
        Write-Ok "naica-postgres est prêt et accepte les connexions."
    }

    # -------------------------------------------------------------------------
    # ÉTAPE 4 : Exécution de migrate_sqlite_to_postgres.py
    # -------------------------------------------------------------------------
    Write-Step "Étape 4/6 — Migration SQLite -> PostgreSQL et réconciliation SHA-256"
    $migrateArgs = @(
        "compose", "-f", $ComposeFile,
        "run", "--rm", "--no-deps", "backend",
        "python", "/app/scripts/migrate_sqlite_to_postgres.py",
        "--source", $containerSqlitePath
    )
    if ($TruncateTarget) {
        $migrateArgs += "--truncate"
    }

    if ($DryRun) {
        Write-Host ("[DRY-RUN] docker " + ($migrateArgs -join " ")) -ForegroundColor Magenta
    } else {
        Write-Info ("Exécution : docker " + ($migrateArgs -join " "))
        & docker @migrateArgs
        if ($LASTEXITCODE -ne 0) {
            throw "La migration/réconciliation a échoué (code de sortie $LASTEXITCODE). La pile n'a PAS été redémarrée."
        }
        Write-Ok "Migration et réconciliation SHA-256 terminées avec succès (code 0 / PASS)."
    }

    # -------------------------------------------------------------------------
    # ÉTAPE 5 : Démarrage complet de la pile de production
    # -------------------------------------------------------------------------
    Write-Step "Étape 5/6 — Démarrage complet de la pile de production"
    if ($DryRun) {
        Write-Host "[DRY-RUN] docker compose -f $ComposeFile up -d" -ForegroundColor Magenta
    } else {
        & docker compose -f $ComposeFile up -d
        if ($LASTEXITCODE -ne 0) {
            throw "Échec du démarrage complet de la pile (code $LASTEXITCODE)."
        }
        Write-Ok "Pile NAICA démarrée (postgres, backend, frontend, prometheus, grafana)."
    }

    # -------------------------------------------------------------------------
    # ÉTAPE 6 : Sonde post-bascule sur /api/v1/health
    # -------------------------------------------------------------------------
    $healthUrl = "http://localhost:$backendPort/api/v1/health"
    Write-Step "Étape 6/6 — Contrôle de santé post-bascule ($healthUrl)"
    if ($DryRun) {
        Write-Host "[DRY-RUN] Sonde HTTP GET $healthUrl (jusqu'à 30 tentatives / 60s)" -ForegroundColor Magenta
        Write-Ok "Simulation terminée avec succès. Aucune modification n'a été appliquée."
    } else {
        $healthOk = $false
        $lastHealthError = ""
        for ($i = 1; $i -le 30; $i++) {
            try {
                $resp = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 5
                if ($resp.StatusCode -eq 200) {
                    $healthOk = $true
                    Write-Ok "API NAICA opérationnelle (HTTP 200) : $($resp.Content)"
                    break
                }
            } catch {
                $lastHealthError = $_.Exception.Message
            }
            Write-Info "Attente de l'API NAICA ($i/30)..."
            Start-Sleep -Seconds 2
        }

        if (-not $healthOk) {
            throw "L'API n'a pas répondu HTTP 200 sur $healthUrl après 60s ($lastHealthError)."
        }

        Write-Host ""
        Write-Ok "BASCULE POSTGRESQL TERMINÉE AVEC SUCCÈS."
        Write-Host "Contrôles complémentaires recommandés :" -ForegroundColor White
        Write-Host "  - GET http://localhost:$backendPort/api/v1/devices" -ForegroundColor Gray
        Write-Host "  - GET http://localhost:$backendPort/api/v1/netops/vault/devices" -ForegroundColor Gray
        Write-Host "  - GET http://localhost:$backendPort/api/v1/connectors" -ForegroundColor Gray
        Write-Host "Sauvegarde SQLite conservée intacte : $createdBackupFolder" -ForegroundColor Gray
    }
} catch {
    Write-Host ""
    Write-Host "[ERREUR] $($_.Exception.Message)" -ForegroundColor Red
    if (-not $DryRun) {
        Show-RollbackInstructions -ComposeFilePath $ComposeFile -BackupFolder $createdBackupFolder -BackendPort $backendPort
    }
    exit 1
}
