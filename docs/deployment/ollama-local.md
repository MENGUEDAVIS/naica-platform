# Déployer Ollama en local sur le serveur NAICA (Windows + Docker Desktop)

> Décision du 2026-11-11 : plus de modèle cloud. L'IA tourne sur le serveur CFAO, rien ne quitte le réseau.
> NAICA (conteneur `backend`) joint Ollama sur l'hôte via `host.docker.internal:11434`
> (déjà déclaré dans `docker-compose.prod.yml`, `extra_hosts`).

## 1. Prérequis matériels

| Modèle | RAM minimum (CPU seul) | Qualité attendue en français |
|---|---|---|
| `qwen2.5:7b` | 8 Go libres | bon, rapide, recommandé pour démarrer |
| `gemma2:9b` ou `gemma3:12b` | 12 Go libres | meilleur, plus lent |
| `qwen2.5:14b` | 16 Go libres | très bon, lent sans GPU |

Sans GPU, compter 5 à 20 secondes par réponse selon le modèle. Le disque doit avoir 10 Go libres pour les modèles.

## 2. Installation (PowerShell 5.1, en administrateur)

```powershell
# Installer Ollama (winget) — sinon télécharger OllamaSetup.exe sur https://ollama.com/download
winget install --id Ollama.Ollama -e --accept-source-agreements --accept-package-agreements

# Vérifier
ollama --version
```

Si le serveur ne peut pas atteindre Internet directement (proxy d'entreprise), définir le proxy avant `ollama pull` :

```powershell
$env:HTTPS_PROXY = "http://proxy.example.local:8080"
$env:HTTP_PROXY  = "http://proxy.example.local:8080"
```

## 3. Exposer Ollama aux conteneurs Docker

Par défaut Ollama n'écoute que sur `127.0.0.1`, que le conteneur `backend` ne peut pas joindre. Il faut l'écoute sur toutes les interfaces, limitée ensuite par le pare-feu Windows au sous-réseau Docker.

```powershell
# Variables machine (persistantes, lues par le service Ollama)
[Environment]::SetEnvironmentVariable("OLLAMA_HOST", "0.0.0.0:11434", "Machine")
[Environment]::SetEnvironmentVariable("OLLAMA_KEEP_ALIVE", "30m", "Machine")   # garde le modèle chargé entre deux appels
[Environment]::SetEnvironmentVariable("OLLAMA_MODELS", "D:\ollama\models", "Machine")  # optionnel : disque dédié

# Redémarrer Ollama pour prendre en compte les variables
Stop-Process -Name "ollama app","ollama" -Force -ErrorAction SilentlyContinue
Start-Process "$env:LOCALAPPDATA\Programs\Ollama\ollama app.exe"
```

Pare-feu : n'autoriser que Docker, pas tout le LAN.

```powershell
# Sous-réseau du bridge Docker (par défaut 172.17.0.0/16 ; vérifier avec : docker network inspect bridge)
New-NetFirewallRule -DisplayName "Ollama - Docker only" -Direction Inbound -Protocol TCP -LocalPort 11434 `
  -RemoteAddress 172.16.0.0/12 -Action Allow -Profile Any
```

## 4. Télécharger et tester le modèle

```powershell
ollama pull qwen2.5:7b
ollama list

# Test local
ollama run qwen2.5:7b "Réponds en une phrase : à quoi sert un VLAN ?"

# Test de l'API telle que NAICA l'appelle
Invoke-RestMethod -Uri "http://localhost:11434/api/tags" | Select-Object -ExpandProperty models | Format-Table name,size

# Test depuis le conteneur backend (prouve que host.docker.internal fonctionne)
docker exec naica-backend python -c "import urllib.request;print(urllib.request.urlopen('http://host.docker.internal:11434/api/tags',timeout=5).read()[:200])"
```

## 5. Configurer NAICA

Dans `config/settings.yaml` du serveur (volume `/app/etc/naica`), remplacer la section `ollama` et vérifier `deployment` :

```yaml
ollama:
  base_url: http://host.docker.internal:11434
  api_key: ''                 # plus de clé : fournisseur local
  model: qwen2.5:7b
  fallback_model: qwen2.5:7b
  temperature: 0.1
  max_tokens: 1024
  enabled: true
  analyze_roles:
    - all

deployment:
  ai_profile: B               # B = IA activée. Fournisseur local : remote_ai peut rester false.
  external_effects:
    remote_ai: false          # reste faux : aucun appel hors réseau n'est autorisé
```

Le secret `ollama_api_key` du vault n'est plus nécessaire. Il peut être laissé en place ; `api_key: ''` suffit pour que NAICA ne l'utilise pas.

Puis redémarrer le backend :

```powershell
docker compose -f docker-compose.prod.yml restart backend
```

## 6. Vérifier dans NAICA

```powershell
# Statut IA : attendu provider_mode = local, data_leaves_network = false, deployment_profile = B
Invoke-RestMethod -Uri "http://localhost:18405/api/v1/ready" | Select-Object -ExpandProperty checks | Select-Object -ExpandProperty ai
```

Dans l'interface : Paramètres affiche « IA locale », et la page Assistant répond. En cas d'échec, le repli déterministe reste actif : aucune page ne casse.

## 7. Exploitation

| Besoin | Commande |
|---|---|
| Voir les modèles chargés en mémoire | `ollama ps` |
| Mettre à jour un modèle | `ollama pull qwen2.5:7b` |
| Supprimer un modèle | `ollama rm gemma3:12b` |
| Journaux | `Get-Content "$env:LOCALAPPDATA\Ollama\server.log" -Tail 50` |
| Démarrage automatique | l'installeur ajoute « Ollama » au démarrage de la session ; pour un vrai service, utiliser NSSM : `nssm install Ollama "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe" serve` |

## 8. Alternative : Ollama dans Docker Compose

Si l'on préfère tout dans Docker (pas de GPU requis), ajouter au `docker-compose.prod.yml` :

```yaml
  ollama:
    image: ollama/ollama:0.6.2
    container_name: naica-ollama
    restart: unless-stopped
    volumes:
      - ollama-models:/root/.ollama
    environment:
      - OLLAMA_KEEP_ALIVE=30m
volumes:
  ollama-models:
```

et dans `settings.yaml` : `base_url: http://ollama:11434`. Puis `docker compose exec ollama ollama pull qwen2.5:7b`.
Le pare-feu Windows et `OLLAMA_HOST` ne sont alors plus nécessaires. Le conteneur NAICA et Ollama partagent le réseau interne `naica-network`.
