$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$environmentFile = Join-Path $root ".env"
$allowedEnvironmentNames = @(
    "OIDC_ISSUER",
    "OIDC_CLIENT_ID",
    "OIDC_CLIENT_SECRET",
    "OIDC_REDIRECT_URI",
    "OIDC_TOKEN_AUTH_METHOD",
    "CSPM_DASHBOARD_URL",
    "SPIDY_AIML_API_URL",
    "SPIDY_AIML_PROXY_TIMEOUT_SECONDS",
    "SPIDY_BRIDGE_SECRET",
    "SPIDY_DATABASE_URL",
    "SPIDY_DB_HOST",
    "SPIDY_DB_PORT",
    "SPIDY_DB_NAME",
    "SPIDY_DB_USER",
    "SPIDY_DB_PASSWORD",
    "SPIDY_OIDC_ISSUER",
    "SPIDY_GEMINI_API_KEY",
    "SPIDY_GEMINI_MODEL",
    "SPIDY_LLM_MODEL",
    "GEMINI_API_KEY"
)

if (Test-Path $environmentFile) {
    foreach ($line in Get-Content $environmentFile) {
        $entry = $line.Trim().TrimStart([char]0xFEFF)
        if (-not $entry -or $entry.StartsWith("#")) { continue }
        if ($entry -notmatch '^(?<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?<value>.*)$') {
            throw "Invalid .env entry. Use KEY=value format."
        }

        $name = $matches["name"]
        if ($name -notin $allowedEnvironmentNames) {
            throw "Unsupported setting '$name' in .env."
        }
        if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name, "Process"))) {
            $value = $matches["value"].Trim()
            if (($value.StartsWith('"') -and $value.EndsWith('"')) -or
                ($value.StartsWith("'") -and $value.EndsWith("'"))) {
                $value = $value.Substring(1, $value.Length - 2)
            }
            Set-Item -Path "Env:$name" -Value $value
        }
    }
}

$dataDirectory = Join-Path $root ".dashboard-data"
New-Item -ItemType Directory -Path $dataDirectory -Force | Out-Null
if ([string]::IsNullOrWhiteSpace($env:SPIDY_BRIDGE_SECRET)) {
    $bridgeSecretFile = Join-Path $dataDirectory "bridge-secret"
    if (Test-Path $bridgeSecretFile) {
        $env:SPIDY_BRIDGE_SECRET = (Get-Content -Raw -LiteralPath $bridgeSecretFile).Trim()
    } else {
        $randomBytes = New-Object byte[] 32
        $randomGenerator = [Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $randomGenerator.GetBytes($randomBytes)
        } finally {
            $randomGenerator.Dispose()
        }
        $env:SPIDY_BRIDGE_SECRET = [Convert]::ToBase64String($randomBytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
        [IO.File]::WriteAllText($bridgeSecretFile, $env:SPIDY_BRIDGE_SECRET, [Text.Encoding]::ASCII)
    }
}
if ($env:SPIDY_BRIDGE_SECRET.Length -lt 32) {
    throw "SPIDY_BRIDGE_SECRET must contain at least 32 characters."
}
if ([string]::IsNullOrWhiteSpace($env:SPIDY_OIDC_ISSUER)) {
    $env:SPIDY_OIDC_ISSUER = $env:OIDC_ISSUER
}
if ([string]::IsNullOrWhiteSpace($env:SPIDY_AIML_API_URL)) {
    $env:SPIDY_AIML_API_URL = "http://127.0.0.1:8080/api/v1"
}

$python = Join-Path $root ".venv\Scripts\python.exe"
$spidyPython = Join-Path $root "spidy_backend\.venv\Scripts\python.exe"
$dashboardBase = if ($env:CSPM_DASHBOARD_URL) {
    $env:CSPM_DASHBOARD_URL.TrimEnd("/")
} else {
    "http://127.0.0.1:8000"
}
$dashboardUri = [Uri]$dashboardBase
if ($dashboardUri.Scheme -ne "http" -or
    $dashboardUri.Port -ne 8000 -or
    $dashboardUri.Host -notin @("localhost", "127.0.0.1") -or
    $dashboardUri.AbsolutePath -ne "/") {
    throw "CSPM_DASHBOARD_URL must use http://localhost:8000 or http://127.0.0.1:8000."
}
$dashboardUrl = "$dashboardBase/code/login.html"
$dashboardHealthUrl = "$dashboardBase/__dashboard_health"
$apiUrl = "http://$($dashboardUri.Host):8765/api/health"
$logDirectory = Join-Path $root ".dashboard-logs"

if (-not (Test-Path $python)) {
    throw "Python virtual environment not found at $python"
}

New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null

$aimlUri = [Uri]$env:SPIDY_AIML_API_URL
$aimlBase = $env:SPIDY_AIML_API_URL.TrimEnd("/")
$aimlHealthUrl = "$aimlBase/health/live"
$usesLocalAiml = $aimlUri.Scheme -eq "http" -and
    $aimlUri.Host -in @("localhost", "127.0.0.1") -and
    $aimlUri.Port -eq 8080 -and
    $aimlUri.AbsolutePath.TrimEnd("/") -eq "/api/v1"

$apiHealth = $null
try {
    $healthResponse = Invoke-WebRequest -UseBasicParsing -Uri $apiUrl -TimeoutSec 2
    $apiHealth = $healthResponse.Content | ConvertFrom-Json
} catch {
    $apiHealth = $null
}

if ($apiHealth -and $apiHealth.status -eq "ok" -and -not $apiHealth.auth_enabled) {
    throw "A legacy unauthenticated API is already running on port 8765. Stop that process and rerun this script."
}
if ($apiHealth -and $apiHealth.status -eq "ok" -and -not $apiHealth.cloud_discovery) {
    throw "An older dashboard API is already running. Double-click stop-dashboard.bat, then start-dashboard.bat again."
}
if ($apiHealth -and $apiHealth.status -eq "ok" -and -not $apiHealth.ai_bridge_configured) {
    throw "The dashboard API is running without the SPIDY bridge settings. Double-click stop-dashboard.bat, then start-dashboard.bat again."
}

if ($usesLocalAiml -and -not (Test-Path $spidyPython)) {
    throw "SPIDY AI dependencies are not installed. Run: .\spidy_backend\.venv\Scripts\python.exe -m pip install -r spidy_backend\requirements.txt"
}

if ($usesLocalAiml) {
    $databaseConfigured = -not [string]::IsNullOrWhiteSpace($env:SPIDY_DATABASE_URL) -or
        -not [string]::IsNullOrWhiteSpace($env:SPIDY_DB_HOST) -or
        -not [string]::IsNullOrWhiteSpace($env:SPIDY_DB_NAME) -or
        -not [string]::IsNullOrWhiteSpace($env:SPIDY_DB_USER) -or
        -not [string]::IsNullOrWhiteSpace($env:SPIDY_DB_PASSWORD)
    if (-not $databaseConfigured) {
        $databasePath = (Join-Path $dataDirectory "spidy-assistant.sqlite3").Replace("\", "/")
        $env:SPIDY_DATABASE_URL = "sqlite:///$databasePath"
        & $spidyPython -m alembic -c spidy_backend\alembic.ini upgrade head
        if ($LASTEXITCODE -ne 0) {
            throw "Could not initialize the local SPIDY assistant database."
        }
    }
}

$aimlHealth = $null
try {
    $aimlResponse = Invoke-WebRequest -UseBasicParsing -Uri $aimlHealthUrl -TimeoutSec 2
    $aimlHealth = $aimlResponse.Content | ConvertFrom-Json
} catch {
    $aimlHealth = $null
}
if (-not $aimlHealth) {
    if (-not $usesLocalAiml) {
        throw "The configured SPIDY AI service is unavailable at $aimlHealthUrl."
    }
    $aimlPortListener = Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue
    if ($aimlPortListener) {
        throw "Port 8080 is occupied by a service that is not the SPIDY AI backend."
    }
    Start-Process `
        -FilePath $spidyPython `
        -ArgumentList "-m spidy_backend.run" `
        -WorkingDirectory $root `
        -WindowStyle Minimized `
        -RedirectStandardOutput (Join-Path $logDirectory "spidy-backend.log") `
        -RedirectStandardError (Join-Path $logDirectory "spidy-backend-error.log")

    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        try {
            $aimlResponse = Invoke-WebRequest -UseBasicParsing -Uri $aimlHealthUrl -TimeoutSec 2
            $aimlHealth = $aimlResponse.Content | ConvertFrom-Json
            if ($aimlHealth.status -eq "ok") { break }
            $aimlHealth = $null
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $aimlHealth) {
        throw "The SPIDY AI backend did not start correctly. Check .dashboard-logs\spidy-backend-error.log."
    }
}

if (-not $apiHealth) {
    Start-Process `
        -FilePath $python `
        -ArgumentList "-m backend.server" `
        -WorkingDirectory $root `
        -WindowStyle Minimized `
        -RedirectStandardOutput (Join-Path $logDirectory "backend.log") `
        -RedirectStandardError (Join-Path $logDirectory "backend-error.log")
}

$ready = $false
for ($attempt = 0; $attempt -lt 20; $attempt++) {
    try {
        $apiResponse = Invoke-WebRequest -UseBasicParsing -Uri $apiUrl -TimeoutSec 2
        $apiHealth = $apiResponse.Content | ConvertFrom-Json
        $dashboardResponse = Invoke-WebRequest -UseBasicParsing -Uri $dashboardHealthUrl -TimeoutSec 2
        $dashboardHealth = $dashboardResponse.Content | ConvertFrom-Json
        if (-not $apiHealth.auth_enabled -or
            -not $apiHealth.cloud_discovery -or
            -not $dashboardHealth.auth_enabled) {
            throw "The dashboard server does not have authentication and cloud discovery enabled."
        }
        Invoke-WebRequest -UseBasicParsing -Uri $dashboardUrl -TimeoutSec 2 | Out-Null
        $ready = $true
        break
    } catch {
        Start-Sleep -Milliseconds 500
    }
}
if (-not $ready) { throw "The authenticated dashboard did not start correctly. Check .dashboard-logs." }

Start-Process $dashboardUrl
