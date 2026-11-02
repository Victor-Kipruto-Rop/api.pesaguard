[CmdletBinding()]
param(
    [switch]$RequireDaraja,
    [int]$TimeoutSeconds = 240
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$envFile = Join-Path $root ".env"
if (-not (Test-Path $envFile)) { throw ".env is missing. Run .\scripts\setup-local-docker.ps1 first." }
$compose = @("--env-file", $envFile, "-f", "infra/docker/docker-compose.yml")
Write-Host "Validating Docker Compose configuration..."
& docker compose @compose config --quiet
if ($LASTEXITCODE -ne 0) { throw "Docker Compose configuration validation failed." }
Write-Host "Building and starting the complete local stack..."
& docker compose @compose up -d --build
if ($LASTEXITCODE -ne 0) { throw "Docker Compose failed to build/start the stack." }

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$required = @("postgres","redis","redpanda","webhook_receiver","dashboard_api","reconciliation_job","workflow_scheduler","rq_worker","communications_worker","prometheus","grafana","alertmanager","jaeger","otel_collector")
do {
    $raw = & docker compose @compose ps --all --format json
    if ($LASTEXITCODE -ne 0) { throw "Could not read Compose service state." }
    $containers = @()
    foreach ($line in ($raw -split "?
")) {
        if ($line.Trim()) { $containers += ($line | ConvertFrom-Json) }
    }
    $byService = @{}
    foreach ($item in $containers) { $byService[$item.Service] = $item }
    $missing = @($required | Where-Object { -not $byService.ContainsKey($_) })
    $unhealthy = @($required | Where-Object {
        $byService.ContainsKey($_) -and ($byService[$_].State -ne "running" -or ($byService[$_].Health -and $byService[$_].Health -ne "healthy"))
    })
    $migration = $byService["migrate"]
    $migrationOk = $migration -and $migration.State -eq "exited" -and $migration.ExitCode -eq 0
    if ($missing.Count -eq 0 -and $unhealthy.Count -eq 0 -and $migrationOk) { break }
    if ((Get-Date) -ge $deadline) {
        & docker compose @compose ps --all
        & docker compose @compose logs --tail 100
        throw "Timed out waiting for required services and successful migrations. Missing: $($missing -join ', '); unhealthy/not running: $($unhealthy -join ', '); migration successful: $migrationOk"
    }
    Start-Sleep -Seconds 5
} while ($true)

function Test-Http($url) {
    try { return Invoke-RestMethod -Uri $url -TimeoutSec 10 } catch {
        throw "HTTP probe failed for $url : $($_.Exception.Message)"
    }
}
$apiLive = Test-Http "http://127.0.0.1:5001/livez"
$webhookLive = Test-Http "http://127.0.0.1:5000/livez"
if ($apiLive.status -ne "alive" -or $webhookLive.status -ne "alive") { throw "API or webhook liveness probe returned an unexpected response." }

foreach ($url in @(
    "http://127.0.0.1:9090/-/healthy",
    "http://127.0.0.1:3000/api/health",
    "http://127.0.0.1:9093/-/healthy",
    "http://127.0.0.1:16686/",
    "http://127.0.0.1:8888/metrics"
)) {
    try { Invoke-WebRequest -Uri $url -TimeoutSec 10 | Out-Null } catch { throw "Observability endpoint failed: $url" }
}
$health = $null
try {
    $health = Invoke-RestMethod -Uri "http://127.0.0.1:5001/health" -TimeoutSec 15
} catch {
    $response = $_.Exception.Response
    if ($response -and $response.StatusCode.value__ -eq 503) {
        $stream = $response.GetResponseStream()
        $reader = [System.IO.StreamReader]::new($stream)
        $health = $reader.ReadToEnd() | ConvertFrom-Json
        $reader.Dispose()
    } else { throw }
}
$failed = @()
foreach ($dependency in @("database","redis","kafka")) {
    if ($health.checks.$dependency.status -ne "ok") { $failed += "$dependency=$($health.checks.$dependency.status)" }
}
if ($RequireDaraja -and $health.checks.daraja.status -ne "ok") { $failed += "daraja=$($health.checks.daraja.status)" }
if (-not $RequireDaraja -and $health.checks.daraja.status -ne "ok") {
    Write-Warning "Daraja is not ready ($($health.checks.daraja.status)). Add valid Safaricom sandbox credentials and rerun with -RequireDaraja."
}
if ($failed.Count) {
    & docker compose @compose ps --all
    & docker compose @compose logs --tail 100 dashboard_api webhook_receiver
    throw "Dependency readiness failed: $($failed -join ', ')"
}
Write-Host "Local Docker stack passed: migrations, core containers, API/webhook liveness, PostgreSQL, Redis and Kafka."
Write-Host "Daraja status: $($health.checks.daraja.status)"
Write-Host "Dashboard API: http://localhost:5001/docs"
Write-Host "Webhook gateway: http://localhost:5000"
Write-Host "Grafana: http://localhost:3000 | Prometheus: http://localhost:9090 | Jaeger: http://localhost:16686"
