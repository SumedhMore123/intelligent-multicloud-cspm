$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$environmentFile = Join-Path $root ".env"
$allowedEnvironmentNames = @(
    "OIDC_ISSUER",
    "OIDC_CLIENT_ID",
    "OIDC_CLIENT_SECRET",
    "OIDC_REDIRECT_URI",
    "OIDC_TOKEN_AUTH_METHOD",
    "CSPM_DASHBOARD_URL"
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

$python = Join-Path $root ".venv\Scripts\python.exe"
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
