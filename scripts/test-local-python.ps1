[CmdletBinding()]
param([switch]$SkipInstall)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path ".env")) { throw ".env is missing. Run .\scripts\setup-local-docker.ps1 first." }
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw "Python 3.12+ is required." }

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "Could not create .venv." }
}
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not $SkipInstall) {
    & $python -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed." }
    & $python -m pip install -r pesaguard_backend_pipeline/requirements-dev.txt
    if ($LASTEXITCODE -ne 0) { throw "Development dependency installation failed." }
}
$json = & $python -c "import json; from dotenv import dotenv_values; print(json.dumps(dotenv_values('.env')))"
if ($LASTEXITCODE -ne 0) { throw "Could not load local .env." }
$values = $json | ConvertFrom-Json
foreach ($entry in $values.PSObject.Properties) {
    if ($null -ne $entry.Value) { Set-Item -Path "Env:$($entry.Name)" -Value ([string]$entry.Value) }
}
$env:DATABASE_URL = ([string]$values.DATABASE_URL_DOCKER) -replace "@postgres:5432/", "@127.0.0.1:5433/"
$env:REDIS_URL = [string]$values.REDIS_URL
$env:KAFKA_BOOTSTRAP_SERVERS = "127.0.0.1:19092"
$env:PESAGUARD_API_URL = "http://127.0.0.1:5001"
$env:PESAGUARD_ENVIRONMENT = "test"
$env:PYTHONPATH = $root

Write-Host "Compiling Python modules..."
& $python -m compileall -q pesaguard_backend_pipeline
if ($LASTEXITCODE -ne 0) { throw "Python compilation failed." }
Write-Host "Running fatal Ruff checks..."
& $python -m ruff check --select E9,F821 .
if ($LASTEXITCODE -ne 0) { throw "Ruff checks failed." }
Write-Host "Applying idempotent local Alembic migrations..."
& $python -m alembic upgrade head
if ($LASTEXITCODE -ne 0) { throw "Database migration failed." }
Write-Host "Running the full Python test suite against local Docker dependencies..."
& $python -m pytest -v --tb=short --durations=10
if ($LASTEXITCODE -ne 0) { throw "Python test suite failed." }
Write-Host "Python compilation, lint, migrations and test suite passed."
