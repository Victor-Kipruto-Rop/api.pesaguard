[CmdletBinding()]
param(
    [string]$EnvPath = ".env"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$example = Join-Path $root ".env.example"
$target = Join-Path $root $EnvPath
if (Test-Path $target) {
    throw "Refusing to overwrite existing $target. Back it up or edit it manually."
}
if (-not (Test-Path $example)) { throw ".env.example is missing." }
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw "Python is required to generate local secrets." }

function New-Token {
    $value = & python -c "import secrets; print(secrets.token_urlsafe(36))"
    if ($LASTEXITCODE -ne 0 -or -not $value) { throw "Could not generate a local secret." }
    return $value.Trim()
}
$postgresPassword = New-Token
$jwtSecret = New-Token
$alertSecret = New-Token
$fernetKey = & python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
if ($LASTEXITCODE -ne 0 -or -not $fernetKey) { throw "Could not generate the Fernet encryption key. Install project requirements first." }
$contents = Get-Content $example -Raw
$contents = [regex]::Replace($contents, '(?m)^POSTGRES_PASSWORD=.*$', "POSTGRES_PASSWORD=$postgresPassword")
$contents = [regex]::Replace($contents, '(?m)^DATABASE_URL_DOCKER=.*$', "DATABASE_URL_DOCKER=postgresql://pesaguard:$postgresPassword@postgres:5432/pesaguard")
$contents = [regex]::Replace($contents, '(?m)^JWT_SECRET_KEY=.*$', "JWT_SECRET_KEY=$jwtSecret")
$contents = [regex]::Replace($contents, '(?m)^PESAGUARD_PAYLOAD_ENCRYPTION_KEY=.*$', "PESAGUARD_PAYLOAD_ENCRYPTION_KEY=$($fernetKey.Trim())")
$contents = [regex]::Replace($contents, '(?m)^PESAGUARD_ALERTMANAGER_WEBHOOK_SECRET=.*
Set-Content -Path $target -Value $contents -Encoding utf8
Write-Host "Created $target with generated local-only secrets. Secret values were not displayed."
Write-Host "Next: add your Safaricom Daraja SANDBOX consumer key and secret to .env."
Write-Host "No production credentials or data should be used."
, "PESAGUARD_ALERTMANAGER_WEBHOOK_SECRET=$alertSecret")
$secretDirectory = Join-Path $root ".local-secrets"
New-Item -ItemType Directory -Path $secretDirectory -Force | Out-Null
Set-Content -Path (Join-Path $secretDirectory "alertmanager_webhook_secret") -Value $alertSecret -NoNewline -Encoding ascii
Set-Content -Path $target -Value $contents -Encoding utf8
Write-Host "Created $target with generated local-only secrets. Secret values were not displayed."
Write-Host "Next: add your Safaricom Daraja SANDBOX consumer key and secret to .env."
Write-Host "No production credentials or data should be used."
