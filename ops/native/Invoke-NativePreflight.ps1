param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$Commit,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$Manifest,
    [Parameter(Mandatory=$true)][ValidatePattern('^(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9][A-Za-z0-9_.:-]*$')][string]$Target,
    [Parameter(Mandatory=$true)][string]$Output,
    [Parameter(Mandatory=$true)][switch]$ConfirmReadOnly
)
$ErrorActionPreference='Stop'
if (-not $ConfirmReadOnly) { throw 'Explicit read-only operator confirmation required' }
$Kit=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$dest=[System.IO.Path]::GetFullPath($Output)
if ($dest.StartsWith($Kit+[System.IO.Path]::DirectorySeparatorChar,[System.StringComparison]::OrdinalIgnoreCase)) { throw 'Output must be outside verified kit' }
if (Test-Path -LiteralPath $dest) { throw 'Output must be a new local file' }
& python -I -B (Join-Path $PSScriptRoot 'native_kit.py') verify --kit $Kit --commit $Commit --manifest-sha256 $Manifest
if ($LASTEXITCODE -ne 0) { throw 'Kit verification failed' }
# Existing host key and operator SSH access only. No key enrollment or remote writes.
$source=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'native_preflight.py')
$raw=$source | & ssh -T -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -- $Target '/usr/bin/python3 -I -B -'
if ($LASTEXITCODE -ne 0) { throw 'Read-only preflight failed' }
$report=($raw -join [Environment]::NewLine) | ConvertFrom-Json
if ($report.schema -ne 'pve-deepaudit-native-preflight-v1' -or $report.mode -ne 'READ_ONLY_NO_INSTALL' -or $report.installation_authorized -ne $false -or $report.automatic_deployment_enabled -ne $false -or $report.trust_verified -ne $false) { throw 'Unexpected preflight result' }
$dest=[System.IO.Path]::GetFullPath($Output)
$bytes=[System.Text.UTF8Encoding]::new($false).GetBytes(($report | ConvertTo-Json -Depth 12 -Compress)+"\n")
$stream=[System.IO.File]::Open($dest,[System.IO.FileMode]::CreateNew,[System.IO.FileAccess]::Write)
try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
Write-Output "READ_ONLY_PREFLIGHT_SAVED"
