param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_. -]{0,63}$')][string]$Distribution,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-z_][a-z0-9_-]{0,30}$')][string]$User,
    [Parameter(Mandatory=$true)][string]$ReviewedBootstrap,
    [Parameter(Mandatory=$true)][string]$Source,
    [Parameter(Mandatory=$true)][string]$Output,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}$')][string]$Commit,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ManifestSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}$')][string]$Tree
)
$ErrorActionPreference='Stop'
if ($User -ceq 'root') { throw 'Nonroot WSL operator required' }
foreach ($p in @($ReviewedBootstrap,$Source,$Output)) {
    if ($p -cnotmatch '^/[^\\\x00-\x1f\x7f]+$' -or ($p -split '/') -contains '..' -or ($p -split '/') -contains '.') {
        throw 'Explicit canonical absolute WSL path required'
    }
}
if ($ReviewedBootstrap -cnotmatch '/native_transfer\.py$' -or $ReviewedBootstrap -cmatch '^/mnt/' -or $Output -cmatch '^/mnt/') {
    throw 'Independent local bootstrap and private Linux output required'
}
$argv=@('--distribution',$Distribution,'--user',$User,'--exec','/usr/bin/python3','-I','-B',
    $ReviewedBootstrap,'--source',$Source,'--output',$Output,'--commit',$Commit,'--manifest-sha256',$ManifestSha256,'--tree',$Tree)
& wsl.exe @argv
if ($LASTEXITCODE -ne 0) { throw 'Exact Native Kit transfer blocked' }
