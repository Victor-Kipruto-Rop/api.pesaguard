[CmdletBinding()]
param(
    [string]$Revision = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$image = "ghcr.io/victor-kipruto-rop/api.pesaguard"

function Read-SecretValue {
    param([Parameter(Mandatory)][string]$Prompt)
    $secureValue = Read-Host -Prompt $Prompt -AsSecureString
    if ($secureValue.Length -eq 0) {
        throw "$Prompt is required."
    }
    $pointer = [IntPtr]::Zero
    try {
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureValue)
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally {
        if ($pointer -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
        }
        $secureValue.Dispose()
    }
}

function Read-RequiredText {
    param([Parameter(Mandatory)][string]$Prompt)
    $value = (Read-Host -Prompt $Prompt).Trim()
    if ([string]::IsNullOrWhiteSpace($value)) {
        throw "$Prompt is required."
    }
    return $value
}

function Get-RequiredSecret {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Prompt)
    $value = [Environment]::GetEnvironmentVariable($Name, "Process")
    if ([string]::IsNullOrWhiteSpace($value)) {
        $value = Read-SecretValue -Prompt $Prompt
    }
    return $value
}

function Get-RequiredTextValue {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Prompt)
    $value = [Environment]::GetEnvironmentVariable($Name, "Process")
    if ([string]::IsNullOrWhiteSpace($value)) {
        $value = Read-RequiredText -Prompt $Prompt
    }
    return $value
}

Push-Location $repoRoot
try {
    $currentBranch = (git branch --show-current).Trim()
    if ($LASTEXITCODE -ne 0 -or $currentBranch -ne "staging") {
        throw "Switch to the staging branch before running this deployment."
    }

    $currentRevision = (git rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "Could not determine the current Git commit."
    }
    $workingTree = git status --porcelain
    if ($LASTEXITCODE -ne 0) {
        throw "Could not inspect the Git working tree."
    }
    if ($workingTree) {
        throw "The working tree is not clean. Commit or stash changes before deploying."
    }
    if ([string]::IsNullOrWhiteSpace($Revision)) {
        $Revision = $currentRevision
    }
    elseif ($Revision -ne $currentRevision) {
        throw "Revision must match the checked-out HEAD commit."
    }
    if ($Revision -notmatch '^[0-9a-fA-F]{40}$') {
        throw "A full 40-character Git commit SHA is required."
    }

    $databaseUrl = Get-RequiredSecret -Name "STAGING_DATABASE_URL" -Prompt "Render staging PostgreSQL external URL (must include sslmode=require)"
    if ($databaseUrl -notmatch '(?i)[?&]sslmode=require(?:&|$)') {
        throw "STAGING_DATABASE_URL must include sslmode=require."
    }
    if ($databaseUrl -notmatch '/pesaguard_staging(?:\?|$)') {
        throw "The database URL must target the pesaguard_staging database, not production."
    }

    $jwtSecret = Get-RequiredSecret -Name "STAGING_JWT_SECRET_KEY" -Prompt "Render staging JWT_SECRET_KEY"
    $providerKey = Get-RequiredSecret -Name "PROVIDER_ENCRYPTION_KEY" -Prompt "Staging PROVIDER_ENCRYPTION_KEY"
    $payloadKey = Get-RequiredSecret -Name "PESAGUARD_PAYLOAD_ENCRYPTION_KEY" -Prompt "Render staging PESAGUARD_PAYLOAD_ENCRYPTION_KEY"
    if ($providerKey -cne $payloadKey) {
        throw "PROVIDER_ENCRYPTION_KEY and PESAGUARD_PAYLOAD_ENCRYPTION_KEY must match for this staging migration."
    }

    $renderApiKey = Get-RequiredSecret -Name "RENDER_API_KEY" -Prompt "Render API key with permission to read staging deployments"
    $healthUrl = Get-RequiredTextValue -Name "STAGING_HEALTH_URL" -Prompt "Staging API health URL (https://...staging.../health)"
    $healthUri = [uri]$healthUrl
    if ($healthUri.Scheme -ne "https" -or $healthUri.Host -notmatch '(?i)staging|test') {
        throw "The health URL must be HTTPS and clearly identify the staging service."
    }

    $services = @(
        @{
            Name = "API"
            Hook = (Get-RequiredSecret -Name "RENDER_STAGING_API_DEPLOY_HOOK" -Prompt "Render staging API deploy hook URL")
            Id = (Get-RequiredTextValue -Name "RENDER_STAGING_API_SERVICE_ID" -Prompt "Render staging API service ID")
        },
        @{
            Name = "Reconciliation worker"
            Hook = (Get-RequiredSecret -Name "RENDER_STAGING_RECONCILIATION_DEPLOY_HOOK" -Prompt "Render staging reconciliation deploy hook URL")
            Id = (Get-RequiredTextValue -Name "RENDER_STAGING_RECONCILIATION_SERVICE_ID" -Prompt "Render staging reconciliation service ID")
        },
        @{
            Name = "RQ worker"
            Hook = (Get-RequiredSecret -Name "RENDER_STAGING_RQ_DEPLOY_HOOK" -Prompt "Render staging RQ worker deploy hook URL")
            Id = (Get-RequiredTextValue -Name "RENDER_STAGING_RQ_SERVICE_ID" -Prompt "Render staging RQ worker service ID")
        },
        @{
            Name = "Communications worker"
            Hook = (Get-RequiredSecret -Name "RENDER_STAGING_COMMUNICATIONS_DEPLOY_HOOK" -Prompt "Render staging communications deploy hook URL")
            Id = (Get-RequiredTextValue -Name "RENDER_STAGING_COMMUNICATIONS_SERVICE_ID" -Prompt "Render staging communications service ID")
        },
        @{
            Name = "Notification event consumer"
            Hook = (Get-RequiredSecret -Name "RENDER_STAGING_NOTIFICATION_CONSUMER_DEPLOY_HOOK" -Prompt "Render staging notification consumer deploy hook URL")
            Id = (Get-RequiredTextValue -Name "RENDER_STAGING_NOTIFICATION_CONSUMER_SERVICE_ID" -Prompt "Render staging notification consumer service ID")
        },
        @{
            Name = "Workflow scheduler"
            Hook = (Get-RequiredSecret -Name "RENDER_STAGING_SCHEDULER_DEPLOY_HOOK" -Prompt "Render staging scheduler deploy hook URL")
            Id = (Get-RequiredTextValue -Name "RENDER_STAGING_SCHEDULER_SERVICE_ID" -Prompt "Render staging scheduler service ID")
        }
    )

    $ids = @($services | ForEach-Object { $_.Id })
    if (($ids | Select-Object -Unique).Count -ne $services.Count) {
        throw "Each staging Render service must have a distinct service ID."
    }
    foreach ($service in $services) {
        if ($service.Id -notmatch '^srv-[A-Za-z0-9]+$') {
            throw "The service ID for $($service.Name) does not look like a Render service ID."
        }
    }

    Write-Host ""
    Write-Host "This operation will migrate the staging database and deploy revision $Revision to six staging services."
    $confirmation = Read-RequiredText -Prompt "Type DEPLOY-STAGING to continue"
    if ($confirmation -cne "DEPLOY-STAGING") {
        throw "Staging deployment cancelled."
    }

    & (Join-Path $PSScriptRoot "publish-render-image.ps1") -Tag staging -Revision $Revision
    if ($LASTEXITCODE -ne 0) {
        throw "The staging Docker image could not be published."
    }

    $revisionTag = "{0}:{1}" -f $image, $Revision
    $inspect = docker buildx imagetools inspect $revisionTag
    if ($LASTEXITCODE -ne 0) {
        throw "Could not inspect the published staging image."
    }
    $digestLine = $inspect | Select-String '^Digest:'
    if (-not $digestLine) {
        throw "The published staging image did not return a registry digest."
    }
    $digest = ($digestLine.Line -replace '^Digest:\s*', '').Trim()
    if ($digest -notmatch '^sha256:[0-9a-f]{64}$') {
        throw "The registry returned an invalid image digest."
    }
    $imageRef = "{0}@{1}" -f $image, $digest
    Write-Host "Using immutable image $imageRef"

    # Send migration credentials to the disposable container over stdin. They
    # are not placed in Docker arguments, a checked-in file, or terminal output.
    $migrationPayload = @{
        DATABASE_URL = $databaseUrl
        JWT_SECRET_KEY = $jwtSecret
        PROVIDER_ENCRYPTION_KEY = $providerKey
        PESAGUARD_PAYLOAD_ENCRYPTION_KEY = $payloadKey
        PESAGUARD_ENVIRONMENT = "staging"
        PYTHON_DOTENV_DISABLED = "1"
    } | ConvertTo-Json -Compress

    Write-Host "Applying Alembic migrations to the staging database..."
    $migrationRunner = "import json,os,sys; os.environ.update(json.load(sys.stdin)); os.execvp('python',['python','-m','alembic','upgrade','head'])"
    $migrationPayload | & docker run --rm -i $imageRef python -c $migrationRunner
    if ($LASTEXITCODE -ne 0) {
        throw "Staging database migration failed. No Render application deployment was triggered."
    }

    $headers = @{
        Authorization = "Bearer $renderApiKey"
        Accept = "application/json"
    }

    foreach ($service in $services) {
        $separator = if ($service.Hook.Contains("?")) { "&" } else { "?" }
        $deployUri = $service.Hook + $separator + "imgURL=" + [uri]::EscapeDataString($imageRef)
        try {
            $result = Invoke-RestMethod -Method Get -Uri $deployUri -TimeoutSec 30
        }
        catch {
            throw "Could not trigger the $($service.Name) deployment. Check its staging deploy hook in Render. The hook URL is intentionally not printed."
        }
        $service.DeployId = [string]$result.deploy.id
        if ([string]::IsNullOrWhiteSpace($service.DeployId)) {
            throw "Render returned no deployment ID for $($service.Name)."
        }
        Write-Host ("Started {0}: {1}" -f $service.Name, $service.DeployId)
    }

    $completed = @()
    for ($attempt = 1; $attempt -le 90 -and $completed.Count -lt $services.Count; $attempt++) {
        foreach ($service in $services) {
            if ($completed -contains $service.Name) {
                continue
            }
            $deployUri = "https://api.render.com/v1/services/$($service.Id)/deploys/$($service.DeployId)"
            try {
                $deploy = Invoke-RestMethod -Method Get -Uri $deployUri -Headers $headers -TimeoutSec 30
            }
            catch {
                throw "Could not read Render deployment status for $($service.Name). Check the Render API key and service ID."
            }
            $status = [string]$deploy.status
            if ($status -eq "live") {
                $completed += $service.Name
                Write-Host ("{0} is live." -f $service.Name)
            }
            elseif ($status -in @("build_failed", "update_failed", "pre_deploy_failed", "canceled", "deactivated")) {
                throw ("Render deployment failed for {0}: {1}" -f $service.Name, $status)
            }
            else {
                Write-Host ("{0}: {1} ({2}/90)" -f $service.Name, $status, $attempt)
            }
        }
        if ($completed.Count -lt $services.Count) {
            Start-Sleep -Seconds 10
        }
    }

    if ($completed.Count -ne $services.Count) {
        throw "One or more Render staging services did not become live within 15 minutes."
    }

    Write-Host "Checking staging API dependency readiness..."
    for ($attempt = 1; $attempt -le 30; $attempt++) {
        try {
            $health = Invoke-RestMethod -Method Get -Uri $healthUrl -TimeoutSec 15
            if ($health.status -eq "ok" -and $health.release -eq $Revision) {
                Write-Host ""
                Write-Host "PesaGuard staging deployment succeeded."
                Write-Host ("Revision: {0}" -f $Revision)
                Write-Host ("Image: {0}" -f $imageRef)
                Write-Host "All five application services are live and /health is ready."
                return
            }
            Write-Host "API is responding but dependencies or the expected revision are not ready yet."
        }
        catch {
            Write-Host "Staging API readiness check is still failing; retrying."
        }
        Start-Sleep -Seconds 10
    }
    throw "The staging API did not report status=ok at the expected revision."
}
finally {
    $databaseUrl = $null
    $jwtSecret = $null
    $providerKey = $null
    $payloadKey = $null
    $renderApiKey = $null
    $migrationPayload = $null
    $services = $null
    Pop-Location
}
