<#
.SYNOPSIS
    Sauvegarde quotidienne compressée de la base PostgreSQL NAICA (pg_dump -Fc).

.DESCRIPTION
    Exécute `docker exec naica-postgres pg_dump -U <user> -d <db> -Fc` en flux binaire natif
    (sans altération d'encodage PowerShell) vers un fichier horodaté `.dump` dans
    `.\data\backups\postgres\`, vérifie que la taille est strictement supérieure à zéro,
    enregistre son empreinte SHA-256 et purge les sauvegardes antérieures à `-RetentionDays`.

.PARAMETER BackupDir
    Répertoire de destination des dumps PostgreSQL (défaut : .\data\backups\postgres).

.PARAMETER RetentionDays
    Nombre de jours de rétention des sauvegardes (défaut : 14).

.PARAMETER ContainerName
    Nom du conteneur Docker PostgreSQL (défaut : naica-postgres).

.PARAMETER EnvFile
    Fichier .env permettant de lire NAICA_PG_USER et NAICA_PG_DB (défaut : .env).

.PARAMETER PgUser
    Utilisateur PostgreSQL (optionnel ; par défaut lu depuis .env ou "naica").

.PARAMETER PgDb
    Base de données PostgreSQL (optionnel ; par défaut lu depuis .env ou "naica").

.EXAMPLE
    .\scripts\pg-backup.ps1

.EXAMPLE
    .\scripts\pg-backup.ps1 -RetentionDays 30 -BackupDir "D:\Backups\naica-pg"
#>

[CmdletBinding()]
param(
    [string]$BackupDir = ".\data\backups\postgres",
    [int]$RetentionDays = 14,
    [string]$ContainerName = "naica-postgres",
    [string]$EnvFile = ".env",
    [string]$PgUser = "",
    [string]$PgDb = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Read-DotEnv {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path -Path $Path -PathType Leaf)) {
        return $map
    }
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

try {
    if ($RetentionDays -lt 1) {
        throw "Le paramètre -RetentionDays doit être supérieur ou égal à 1."
    }

    $envVars = Read-DotEnv -Path $EnvFile
    if ([string]::IsNullOrWhiteSpace($PgUser)) {
        $PgUser = if ($envVars.ContainsKey("NAICA_PG_USER") -and -not [string]::IsNullOrWhiteSpace($envVars["NAICA_PG_USER"])) { $envVars["NAICA_PG_USER"] } else { "naica" }
    }
    if ([string]::IsNullOrWhiteSpace($PgDb)) {
        $PgDb = if ($envVars.ContainsKey("NAICA_PG_DB") -and -not [string]::IsNullOrWhiteSpace($envVars["NAICA_PG_DB"])) { $envVars["NAICA_PG_DB"] } else { "naica" }
    }

    $dockerCmd = (Get-Command docker -ErrorAction Stop).Source

    # Vérifier que le conteneur PostgreSQL est bien démarré
    $runningState = (& $dockerCmd inspect -f "{{.State.Running}}" $ContainerName 2>$null)
    if ($LASTEXITCODE -ne 0 -or $runningState.Trim() -ne "true") {
        throw "Le conteneur PostgreSQL '$ContainerName' n'est pas en cours d'exécution."
    }

    # Créer le répertoire de sauvegarde si nécessaire
    if (-not (Test-Path -Path $BackupDir -PathType Container)) {
        New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    }
    $resolvedBackupDir = (Resolve-Path -Path $BackupDir).Path

    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $dumpFileName = "${PgDb}-${timestamp}.dump"
    $dumpFilePath = Join-Path -Path $resolvedBackupDir -ChildPath $dumpFileName

    Write-Host "[INFO] Sauvegarde PostgreSQL en cours ($ContainerName / base=$PgDb / utilisateur=$PgUser)..." -ForegroundColor Cyan

    # Exécution binaire directe de `docker exec naica-postgres pg_dump -U $user -d $db -Fc`
    # afin d'éviter toute corruption d'encodage sous Windows PowerShell 5.1.
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $dockerCmd
    $psi.Arguments = "exec $ContainerName pg_dump -U $PgUser -d $PgDb -Fc"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    $stderrText = ""
    $exitCode = -1
    $fileStream = [System.IO.File]::Create($dumpFilePath)
    try {
        $null = $proc.Start()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $proc.StandardOutput.BaseStream.CopyTo($fileStream)
        $proc.WaitForExit()
        $stderrText = $stderrTask.GetAwaiter().GetResult()
        $exitCode = $proc.ExitCode
    } finally {
        $fileStream.Dispose()
        $proc.Dispose()
    }

    if ($exitCode -ne 0) {
        if (Test-Path -Path $dumpFilePath -PathType Leaf) {
            Remove-Item -Path $dumpFilePath -Force -ErrorAction SilentlyContinue
        }
        throw "Échec de pg_dump (code $exitCode) : $($stderrText.Trim())"
    }

    # Vérification de la taille non nulle
    $dumpInfo = Get-Item -Path $dumpFilePath -ErrorAction Stop
    if ($dumpInfo.Length -le 0) {
        Remove-Item -Path $dumpFilePath -Force -ErrorAction SilentlyContinue
        throw "Le fichier de sauvegarde généré est vide (0 octet) : $dumpFilePath"
    }

    # Empreinte SHA-256 du dump
    $hash = (Get-FileHash -Path $dumpFilePath -Algorithm SHA256).Hash
    $hashFilePath = "$dumpFilePath.sha256"
    "$hash  $dumpFileName" | Set-Content -Path $hashFilePath -Encoding UTF8

    Write-Host ("[OK]   Sauvegarde créée : {0} ({1:N2} Mo)" -f $dumpFilePath, ($dumpInfo.Length / 1MB)) -ForegroundColor Green
    Write-Host "[OK]   Empreinte SHA-256 : $hash" -ForegroundColor Green

    # Purge des sauvegardes plus anciennes que RetentionDays
    $cutoffDate = (Get-Date).AddDays(-$RetentionDays)
    $expiredDumps = @(Get-ChildItem -Path $resolvedBackupDir -Filter "*.dump" -File | Where-Object { $_.LastWriteTime -lt $cutoffDate })
    $purgedCount = 0
    foreach ($oldDump in $expiredDumps) {
        Remove-Item -Path $oldDump.FullName -Force
        $oldHash = "$($oldDump.FullName).sha256"
        if (Test-Path -Path $oldHash -PathType Leaf) {
            Remove-Item -Path $oldHash -Force
        }
        $purgedCount++
    }

    Write-Host "[INFO] Rétention ($RetentionDays jours) : $purgedCount sauvegarde(s) expirée(s) purgée(s)." -ForegroundColor Gray
    exit 0
} catch {
    Write-Host "[ERREUR] $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
