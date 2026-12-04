param(
    [Parameter(Mandatory=$true)][ValidateSet('review','pull')][string]$Command,
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_. -]{0,63}$')][string]$Distribution,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-z_][a-z0-9_-]{0,30}$')][string]$User,
    [Parameter(Mandatory=$true)][string]$ReviewedBootstrap,
    [Parameter(Mandatory=$true)][string]$Target,
    [Parameter(Mandatory=$true)][ValidateRange(1,65535)][int]$Port,
    [Parameter(Mandatory=$true)][string]$Remote,
    [Parameter(Mandatory=$true)][string]$Output,
    [Parameter(Mandatory=$true)][string]$Identity,
    [Parameter(Mandatory=$true)][string]$HostKey,
    [Parameter(Mandatory=$true)][ValidatePattern('^SHA256:[A-Za-z0-9+/]{43}$')][string]$HostFingerprint,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}$')][string]$Commit,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}$')][string]$Tree,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ManifestSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ArchiveSha256,
    [string]$Confirm
)
$ErrorActionPreference='Stop'
if ($User -ceq 'root' -or $Target -cnotmatch '^[a-z_][a-z0-9_-]{0,30}@[A-Za-z0-9][A-Za-z0-9.-]{0,187}$' -or $Target -cmatch '^root@') {
    throw 'Explicit nonroot identities required'
}
foreach ($p in @($ReviewedBootstrap,$Output,$Identity,$HostKey)) {
    if ($p -cnotmatch '^/[A-Za-z0-9_./-]+$' -or ($p -split '/') -contains '..' -or ($p -split '/') -contains '.' -or $p -cmatch '^/mnt(?:/|$)') {
        throw 'Explicit private Linux path required'
    }
}
if ($ReviewedBootstrap -cnotmatch '/native_remote_transfer\.py$' -or $Remote -cnotmatch '^(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,100})+$') {
    throw 'Fixed reviewed bootstrap and remote path required'
}
if ($Command -ceq 'review') {
    if ($Confirm) { throw 'Review must not carry an execution confirmation' }
} elseif ($Command -ceq 'pull') {
    if ($Confirm -cnotmatch '^PULL:[0-9a-f]{64}$') { throw 'Exact independent transfer confirmation required' }
} else { throw 'Invalid command' }
$argv=@('--distribution',$Distribution,'--user',$User,'--exec','/usr/bin/python3','-I','-B',
    $ReviewedBootstrap,$Command,'--target',$Target,'--port',[string]$Port,'--remote',$Remote,
    '--output',$Output,'--identity',$Identity,'--host-key',$HostKey,'--host-fingerprint',$HostFingerprint,
    '--commit',$Commit,'--tree',$Tree,'--manifest-sha256',$ManifestSha256,'--archive-sha256',$ArchiveSha256)
if ($Confirm) { $argv+=@('--confirm',$Confirm) }
& wsl.exe @argv
if ($LASTEXITCODE -ne 0) { throw 'Pinned SFTP transfer blocked' }
