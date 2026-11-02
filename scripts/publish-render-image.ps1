[CmdletBinding()]
param(
    [ValidateSet("staging")]
    [string]$Tag = "staging",
    [string]$Revision = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$image = "ghcr.io/victor-kipruto-rop/api.pesaguard"

Push-Location $repoRoot
try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker CLI was not found. Install/start Docker Desktop first."
    }

    docker info --format '{{.ServerVersion}}' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Desktop is not running or the Docker daemon is unavailable."
    }

    docker buildx version | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Buildx is required. Update Docker Desktop and enable Buildx."
    }

    $currentBranch = (git branch --show-current).Trim()
    if ($LASTEXITCODE -ne 0 -or $currentBranch -ne "staging") {
        throw "Switch to the staging branch before publishing the staging image."
    }

    $currentRevision = (git rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "Could not determine the current Git commit. Run this script inside the repository."
    }
    if ((git status --porcelain).Trim()) {
        throw "The working tree is not clean. Commit or stash changes before publishing a revision-tagged image."
    }
    if ([string]::IsNullOrWhiteSpace($Revision)) {
        $Revision = $currentRevision
    }
    elseif ($Revision -ne $currentRevision) {
        throw "The requested revision does not match HEAD. Checkout the exact commit before publishing."
    }

    if ($Revision -notmatch '^[0-9a-fA-F]{40}        throw "Revision must be a Git commit SHA (7 to 40 hexadecimal characters)."
    }

    $revisionTag = "{0}:{1}" -f $image, $Revision
    $branchTag = "{0}:{1}" -f $image, $Tag

    $username = Read-Host "GitHub Container Registry username"
    if ([string]::IsNullOrWhiteSpace($username)) {
        throw "A GitHub username is required."
    }

    $secureToken = Read-Host "GitHub PAT with write:packages permission" -AsSecureString
    if ($secureToken.Length -eq 0) {
        throw "A GitHub Container Registry token is required."
    }

    $tokenPointer = [IntPtr]::Zero
    try {
        $tokenPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
        $plainToken = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPointer)
        $plainToken | docker login ghcr.io --username $username --password-stdin
        if ($LASTEXITCODE -ne 0) {
            throw "GHCR login failed. Check the username and PAT scopes."
        }
    }
    finally {
        if ($tokenPointer -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPointer)
        }
        if ($null -ne $secureToken) {
            $secureToken.Dispose()
        }
        $plainToken = $null
    }

    Write-Host "Building and pushing the linux/amd64 image..."
    $buildArgs = @(
        "buildx", "build",
        "--platform", "linux/amd64",
        "--file", "infra/docker/Dockerfile",
        "--build-arg", "PESAGUARD_BUILD_REVISION=$Revision",
        "--tag", $branchTag,
        "--tag", $revisionTag,
        "--push", "."
    )
    & docker @buildArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Docker build/push failed."
    }

    $inspect = docker buildx imagetools inspect $revisionTag
    if ($LASTEXITCODE -ne 0) {
        throw "Image was pushed, but its registry manifest could not be inspected."
    }
    $digestLine = $inspect | Select-String '^Digest:'
    if ($digestLine) {
        $digest = ($digestLine.Line -replace '^Digest:\s*', '').Trim()
        Write-Host ""
        Write-Host ("Published immutable image: {0}@{1}" -f $image, $digest)
    }

    Write-Host "Published tags:"
    Write-Host "  $branchTag"
    Write-Host "  $revisionTag"
    Write-Host "The Render staging Blueprint uses the staging tag for initial creation."
}
finally {
    Pop-Location
}
) {
        throw "Revision must be a Git commit SHA (7 to 40 hexadecimal characters)."
    }

    $revisionTag = "{0}:{1}" -f $image, $Revision
    $branchTag = "{0}:{1}" -f $image, $Tag

    $username = Read-Host "GitHub Container Registry username"
    if ([string]::IsNullOrWhiteSpace($username)) {
        throw "A GitHub username is required."
    }

    $secureToken = Read-Host "GitHub PAT with write:packages permission" -AsSecureString
    if ($secureToken.Length -eq 0) {
        throw "A GitHub Container Registry token is required."
    }

    $tokenPointer = [IntPtr]::Zero
    try {
        $tokenPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
        $plainToken = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPointer)
        $plainToken | docker login ghcr.io --username $username --password-stdin
        if ($LASTEXITCODE -ne 0) {
            throw "GHCR login failed. Check the username and PAT scopes."
        }
    }
    finally {
        if ($tokenPointer -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPointer)
        }
        if ($null -ne $secureToken) {
            $secureToken.Dispose()
        }
        $plainToken = $null
    }

    Write-Host "Building and pushing the linux/amd64 image..."
    $buildArgs = @(
        "buildx", "build",
        "--platform", "linux/amd64",
        "--file", "infra/docker/Dockerfile",
        "--build-arg", "PESAGUARD_BUILD_REVISION=$Revision",
        "--tag", $branchTag,
        "--tag", $revisionTag,
        "--push", "."
    )
    & docker @buildArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Docker build/push failed."
    }

    $inspect = docker buildx imagetools inspect $revisionTag
    if ($LASTEXITCODE -ne 0) {
        throw "Image was pushed, but its registry manifest could not be inspected."
    }
    $digestLine = $inspect | Select-String '^Digest:'
    if ($digestLine) {
        $digest = ($digestLine.Line -replace '^Digest:\s*', '').Trim()
        Write-Host ""
        Write-Host ("Published immutable image: {0}@{1}" -f $image, $digest)
    }

    Write-Host "Published tags:"
    Write-Host "  $branchTag"
    Write-Host "  $revisionTag"
    Write-Host "The Render staging Blueprint uses the staging tag for initial creation."
}
finally {
    Pop-Location
}
