[CmdletBinding()]
param(
    [switch]$Integration,
    [switch]$KeepServices,
    [switch]$SkipInstall
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$composeFile = Join-Path $repoRoot "infra/docker/docker-compose.test.yml"
$projectName = "pesaguard-test"

function Invoke-Checked {
    param([string]$Description, [scriptblock]$Command)
    Write-Host "`n== $Description ==" -ForegroundColor Cyan
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Description failed with exit code $LASTEXITCODE"
    }
}

Push-Location $repoRoot
$previous = @{}
$keys = @(
    "DATABASE_URL", "REDIS_URL", "JWT_SECRET_KEY", "DARAJA_SHARED_SECRET",
    "PYTHONPATH", "PYTHON_DOTENV_DISABLED", "PESAGUARD_RUN_POSTGRES_INTEGRATION",
    "PESAGUARD_POSTGRES_TEST_URL", "PESAGUARD_RUN_REDIS_INTEGRATION",
    "PESAGUARD_RUN_KAFKA_INTEGRATION", "PESAGUARD_LIVE_KAFKA_BOOTSTRAP"
)
foreach ($key in $keys) { $previous[$key] = [Environment]::GetEnvironmentVariable($key) }

try {
    $env:DATABASE_URL = "postgresql://pesaguard:pesaguard@127.0.0.1:55432/pesaguard_test"
    $env:REDIS_URL = "redis://127.0.0.1:56379/0"
    $env:JWT_SECRET_KEY = "local-only-jwt-secret-with-at-least-32-bytes"
    $env:DARAJA_SHARED_SECRET = "local-only-daraja-shared-secret"
    $env:PYTHONPATH = $repoRoot
    $env:PYTHON_DOTENV_DISABLED = "1"

    if (-not $SkipInstall) {
        Invoke-Checked "Install development dependencies" { python -m pip install -r pesaguard_backend_pipeline/requirements-dev.txt }
    }

    Invoke-Checked "Start isolated test services" {
        docker compose --project-name $projectName -f $composeFile up -d --wait
    }
    Invoke-Checked "Compile Python modules" { python -m compileall -q pesaguard_backend_pipeline }
    Invoke-Checked "Check fatal lint and undefined names" { ruff check --select E9,F821 . }
    Invoke-Checked "Apply migrations to disposable local test database" { alembic upgrade head }
    Invoke-Checked "Run complete test suite" { pytest -v --tb=short --durations=10 }

    if ($Integration) {
        $env:PESAGUARD_RUN_POSTGRES_INTEGRATION = "1"
        $env:PESAGUARD_POSTGRES_TEST_URL = $env:DATABASE_URL
        Invoke-Checked "PostgreSQL concurrency integration" { pytest -q pesaguard_backend_pipeline/tests/test_postgres_concurrency.py }

        $env:PESAGUARD_RUN_REDIS_INTEGRATION = "1"
        $env:REDIS_URL = "redis://127.0.0.1:56379/15"
        Invoke-Checked "Redis shared rate-limit integration" {
            pytest -q pesaguard_backend_pipeline/tests/test_security_event_instrumentation.py -k redis_rate_limit_state_is_shared_across_instances
        }

        $env:PESAGUARD_RUN_KAFKA_INTEGRATION = "1"
        $env:PESAGUARD_LIVE_KAFKA_BOOTSTRAP = "localhost:59092"
        Invoke-Checked "Redpanda/Kafka lag integration" { pytest -q pesaguard_backend_pipeline/tests/test_kafka_lag_live.py }
    }

    Write-Host "`nPesaGuard local verification completed successfully." -ForegroundColor Green
}
finally {
    foreach ($key in $keys) {
        [Environment]::SetEnvironmentVariable($key, $previous[$key], "Process")
    }
    if (-not $KeepServices) {
        docker compose --project-name $projectName -f $composeFile down --volumes
    }
    Pop-Location
}
