<#
.SYNOPSIS
  Démarre AgentShield AI avec Docker Compose sous Windows PowerShell (5.1 ou 7+), de façon reproductible.

.DESCRIPTION
  - choisit les fichiers Compose selon le mode (lab, ollama, connected) ;
  - vérifie .env : toutes les variables obligatoires « ${VAR:?...} » des fichiers retenus doivent avoir une valeur
    (c'est l'origine de l'erreur « AGENT_CONNECTED_ALLOWED_USER is missing a value ») ;
  - vérifie le jeton OAuth Google en mode connected (sans jamais afficher son contenu) ;
  - valide la configuration (docker compose config), construit et démarre, puis attend que les services soient sains ;
  - n'exécute JAMAIS « down -v » : les volumes PostgreSQL et les caches sont conservés.

.EXAMPLE
  .\scripts\start-agentshield.ps1 -Mode connected -LocalDev -DevFrontend
  .\scripts\start-agentshield.ps1 -Mode lab
  .\scripts\start-agentshield.ps1 -Stop
#>
[CmdletBinding()]
param(
  [ValidateSet("lab", "ollama", "connected")] [string] $Mode = "connected",
  [switch] $LocalDev,      # monte le code Python de l'hôte (docker-compose.local-dev.yml)
  [switch] $DevFrontend,   # ajoute le frontend Vite de développement (profil dev, http://localhost:5173)
  [switch] $NoBuild,       # n'appelle pas --build
  [switch] $Stop,          # arrête les conteneurs (sans supprimer les volumes)
  [string[]] $ExtraFile = @(),  # fichiers Compose supplémentaires (ex. un overlay local non versionné)
  [int] $TimeoutSeconds = 600
)

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Fail([string] $Message) { Write-Host "ERREUR : $Message" -ForegroundColor Red; exit 1 }
function Info([string] $Message) { Write-Host $Message -ForegroundColor Cyan }
function Warn([string] $Message) { Write-Host "Attention : $Message" -ForegroundColor Yellow }

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail "Docker n'est pas installé ou pas dans le PATH (Docker Desktop requis)." }
& docker info *> $null
if ($LASTEXITCODE -ne 0) { Fail "Docker Desktop n'est pas démarré." }

# --- Fichiers Compose ---------------------------------------------------------------------------------------
$files = @("docker-compose.yml")
switch ($Mode) {
  "ollama"    { $files += "docker-compose.ollama.yml" }
  "connected" { $files += @("docker-compose.ollama.yml", "docker-compose.real-tools.yml", "docker-compose.connected.yml") }
}
if ($LocalDev) { $files += "docker-compose.local-dev.yml" }
$files += $ExtraFile
foreach ($f in $files) { if (-not (Test-Path $f)) { Fail "Fichier Compose introuvable : $f" } }
$composeArgs = @(); foreach ($f in $files) { $composeArgs += @("-f", $f) }
if ($DevFrontend) { $composeArgs += @("--profile", "dev") }

if ($Stop) {
  Info "Arrêt des conteneurs (volumes conservés)…"
  & docker compose @composeArgs down
  exit $LASTEXITCODE
}

# --- .env ---------------------------------------------------------------------------------------------------
if (-not (Test-Path ".env")) {
  Copy-Item ".env.example" ".env"
  Fail ".env n'existait pas : il vient d'être copié depuis .env.example. Renseignez AI_SERVICE_KEY, POSTGRES_PASSWORD et DEV_SEED_PASSWORD, puis relancez."
}
# Lecture de .env comme le fait Docker Compose : CLE=valeur, commentaire en fin de ligne après une espace.
$envValues = @{}
foreach ($line in Get-Content ".env" -Encoding UTF8) {
  if ($line -match '^\s*(#|$)') { continue }
  if ($line -match '^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
    $value = $Matches[2]
    if ($value -match '^"(.*)"\s*(#.*)?$' -or $value -match "^'(.*)'\s*(#.*)?$") { $value = $Matches[1] }
    else { $value = ($value -replace '\s+#.*$', '').Trim() }
    $envValues[$Matches[1]] = $value
  }
}
function Get-Setting([string] $Name) {
  $fromProcess = [Environment]::GetEnvironmentVariable($Name)
  if ($fromProcess) { return $fromProcess }
  return $envValues[$Name]
}

# Variables obligatoires : toute référence ${VAR:?...} ou ${VAR?...} dans les fichiers Compose retenus.
$required = New-Object System.Collections.Generic.SortedSet[string]
foreach ($f in $files) {
  foreach ($m in [regex]::Matches((Get-Content $f -Raw -Encoding UTF8), '\$\{([A-Za-z_][A-Za-z0-9_]*):?\?')) { [void]$required.Add($m.Groups[1].Value) }
}
$missing = @($required | Where-Object { -not (Get-Setting $_) })
if ($missing.Count -gt 0) {
  Fail ("variables obligatoires sans valeur dans .env : " + ($missing -join ", ") + ". Ajoutez une ligne NOM=valeur pour chacune.")
}
foreach ($name in @("AI_SERVICE_KEY", "POSTGRES_PASSWORD")) {
  if ((Get-Setting $name) -eq "change-me") { Warn "$name vaut encore « change-me » : changez-le (valeur locale, jamais committée)." }
}

# --- Mode connecté : jeton OAuth et confinement Drive ------------------------------------------------------
if ($Mode -eq "connected") {
  # Deux façons de connecter le compte : depuis l'interface (client OAuth « Application Web » + clé de chiffrement),
  # ou par token.json en mode laboratoire (GOOGLE_LAB_TOKEN_FALLBACK=true).
  $tokenDir = Join-Path $Root "local-credentials\google"
  if (-not (Test-Path $tokenDir)) { New-Item -ItemType Directory -Force -Path $tokenDir | Out-Null }
  $token = Join-Path $tokenDir "token.json"
  $webClient = (Get-Setting "GOOGLE_OAUTH_CLIENT_ID") -and (Get-Setting "GOOGLE_OAUTH_CLIENT_SECRET") -and (Get-Setting "GOOGLE_TOKEN_ENCRYPTION_KEY")
  if (Test-Path $token) {
    try { $json = Get-Content $token -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Fail "token.json illisible (JSON invalide) : relancez scripts\google_oauth_setup.py." }
    if (-not $json.refresh_token) { Fail "token.json ne contient pas de refresh_token : relancez scripts\google_oauth_setup.py." }
    if (-not $webClient -and (Get-Setting "GOOGLE_LAB_TOKEN_FALLBACK") -ne "true") { Warn "token.json est présent mais ne sera pas utilisé : ajoutez GOOGLE_LAB_TOKEN_FALLBACK=true dans .env." }
  } elseif ($webClient) {
    Info "Aucun token.json : connectez le compte de TEST dans Paramètres > Intégrations (compte admin)."
  } else {
    Fail "compte Google non configuré. Renseignez GOOGLE_OAUTH_CLIENT_ID, GOOGLE_OAUTH_CLIENT_SECRET et GOOGLE_TOKEN_ENCRYPTION_KEY dans .env, ou créez token.json avec scripts\google_oauth_setup.py (voir docs/installation/google-oauth.md)."
  }
  if (-not (Get-Setting "AGENT_DRIVE_FOLDER_ID")) { Warn "AGENT_DRIVE_FOLDER_ID est vide : l'agent n'est pas confiné à un dossier Drive (recommandé : l'identifiant d'un dossier de test)." }
  if (-not (Get-Setting "AGENT_SEND_ALLOWLIST")) { Warn "AGENT_SEND_ALLOWLIST est vide : après approbation, l'envoi réel vers n'importe quel destinataire est possible. Limitez-le à vos adresses de test." }
}

# --- Validation, construction, démarrage --------------------------------------------------------------------
Info ("Fichiers Compose : " + ($files -join ", "))
& docker compose @composeArgs config --quiet
if ($LASTEXITCODE -ne 0) { Fail "configuration Compose invalide (voir le message ci-dessus)." }

$up = @("up", "-d")
if (-not $NoBuild) { $up += "--build" }
& docker compose @composeArgs @up
if ($LASTEXITCODE -ne 0) { Fail "docker compose up a échoué. Diagnostic : docker compose $($composeArgs -join ' ') logs ai-service --tail 80" }

# --- Attente des healthchecks -------------------------------------------------------------------------------
Info "Attente des healthchecks (jusqu'à $TimeoutSeconds s ; la première construction entraîne les modèles des Guards)…"
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$watched = @("postgres", "ai-service", "backend", "frontend")
do {
  Start-Sleep -Seconds 5
  $states = @{}
  foreach ($svc in $watched) {
    $id = (& docker compose @composeArgs ps -q $svc 2>$null | Select-Object -First 1)
    if ($id) { $states[$svc] = (& docker inspect -f "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}" $id 2>$null) } else { $states[$svc] = "absent" }
  }
  $line = ($watched | ForEach-Object { "$_=$($states[$_])" }) -join "  "
  Write-Host "  $line"
  $unhealthy = @($watched | Where-Object { $states[$_] -eq "unhealthy" })
  if ($unhealthy.Count -gt 0) {
    Fail ("service(s) en échec : " + ($unhealthy -join ", ") + ". Diagnostic : docker compose $($composeArgs -join ' ') logs " + $unhealthy[0] + " --tail 80")
  }
  $ready = @($watched | Where-Object { $states[$_] -in @("healthy", "running") }).Count -eq $watched.Count
} until ($ready -or (Get-Date) -gt $deadline)

if (-not $ready) { Fail "délai dépassé. Diagnostic : docker compose $($composeArgs -join ' ') ps" }
Write-Host ""
$url = if ($DevFrontend) { "http://localhost:5173" } else { "http://localhost:3000" }
Write-Host "AgentShield AI est prêt : $url (Workspace : /workspace)." -ForegroundColor Green
Write-Host "Arrêt sans perte de données : .\scripts\start-agentshield.ps1 -Mode $Mode -Stop"
