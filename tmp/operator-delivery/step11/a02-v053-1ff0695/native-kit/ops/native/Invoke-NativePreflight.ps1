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
$raw=$source | & ssh -T -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o ClearAllForwardings=yes -o PermitLocalCommand=no -- $Target '/usr/bin/python3 -I -B -'
if ($LASTEXITCODE -ne 0) { throw 'Read-only preflight failed' }
$report=($raw -join [Environment]::NewLine) | ConvertFrom-Json
if ($report.schema -ne 'pve-deepaudit-native-preflight-v1' -or $report.mode -ne 'READ_ONLY_NO_INSTALL' -or $report.installation_authorized -ne $false -or $report.automatic_deployment_enabled -ne $false -or $report.trust_verified -ne $false) { throw 'Unexpected preflight result' }
function Assert-Keys($Object, [string[]]$Keys) {
    if ($null -eq $Object -or (Compare-Object -ReferenceObject ($Keys | Sort-Object) -DifferenceObject @($Object.PSObject.Properties.Name | Sort-Object))) { throw 'Unexpected preflight fields' }
}
Assert-Keys $report @('schema','mode','checks','trust_verified','live_pve_acceptance_complete','installation_authorized','automatic_deployment_enabled','status')
if ($report.live_pve_acceptance_complete -ne $false -or $report.status -ne 'OPERATOR_REVIEW_REQUIRED') { throw 'Unexpected preflight status' }
$boolKeys=@('pve_marker_present','fixed_binaries_present','python_supported','root_observation','protected_install_parents')
$nullableBool=@('project_services_inactive','audit_space_at_least_1gib')
$metaKeys=@('directory_0','directory_1','directory_2','directory_3','directory_4','directory_5','trust_metadata_0','trust_metadata_1','trust_metadata_2')
$checkKeys=$boolKeys+$nullableBool+$metaKeys+@('optional_tools','pve_major','guest_inventory_counts')
# Accept exact legacy fixture or exact extended schema; no other fields.
if ($report.checks.PSObject.Properties.Name -ccontains 'pbs_storage_count') {
    $checkKeys+=@('pbs_storage_count')
    $pbsCount=$report.checks.pbs_storage_count
    if ($null -ne $pbsCount -and (($pbsCount -isnot [int] -and $pbsCount -isnot [long]) -or $pbsCount -lt 0 -or $pbsCount -gt 4096)) { throw 'Invalid PBS storage count metadata' }
}
Assert-Keys $report.checks $checkKeys
foreach ($k in $boolKeys) { if ($report.checks.$k -isnot [bool]) { throw 'Invalid Boolean preflight check' } }
foreach ($k in $nullableBool) { if ($null -ne $report.checks.$k -and $report.checks.$k -isnot [bool]) { throw 'Invalid nullable preflight check' } }
foreach ($k in $metaKeys) { if ($report.checks.$k -cnotin @('PASS','MISSING','BLOCKED','UNKNOWN')) { throw 'Invalid metadata preflight check' } }
Assert-Keys $report.checks.optional_tools @('smartctl','nvme','qm','pct','mdadm')
foreach ($prop in $report.checks.optional_tools.PSObject.Properties) { if ($prop.Value -isnot [bool]) { throw 'Invalid tool check' } }
$major=$report.checks.pve_major
if ($null -ne $major -and (($major -isnot [int] -and $major -isnot [long]) -or $major -lt 1 -or $major -gt 999)) { throw 'Invalid PVE version metadata' }
$counts=$report.checks.guest_inventory_counts
if ($null -ne $counts) {
    Assert-Keys $counts @('qemu','lxc')
    foreach ($n in @($counts.qemu,$counts.lxc)) {
        if (($n -isnot [int] -and $n -isnot [long]) -or $n -lt 0 -or $n -gt 4096) { throw 'Invalid guest inventory metadata' }
    }
    if (($counts.qemu+$counts.lxc) -gt 4096) { throw 'Invalid guest inventory total' }
}
$bytes=[System.Text.UTF8Encoding]::new($false).GetBytes(($report | ConvertTo-Json -Depth 12 -Compress)+[Environment]::NewLine)
$stream=[System.IO.File]::Open($dest,[System.IO.FileMode]::CreateNew,[System.IO.FileAccess]::Write)
try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
Write-Output "READ_ONLY_PREFLIGHT_SAVED"
