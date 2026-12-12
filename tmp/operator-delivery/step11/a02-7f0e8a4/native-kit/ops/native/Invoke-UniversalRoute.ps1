param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_. -]{0,63}$')][string]$Distribution,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-z_][a-z0-9_-]{0,30}$')][string]$User,
    [Parameter(Mandatory=$true)][string]$ReviewedBootstrap,
    [Parameter(Mandatory=$true)][string]$Profile,
    [Parameter(Mandatory=$true)][string]$Preflight,
    [string]$Observation
)
$ErrorActionPreference='Stop'
if ($User -ceq 'root') { throw 'Nonroot WSL operator required' }
foreach ($p in @($ReviewedBootstrap,$Profile,$Preflight)+@($Observation | Where-Object { $_ })) {
    if ($p -cnotmatch '^/[^\x00-\x1f\x7f]+$' -or ($p -split '/') -contains '..') {
        throw 'Explicit absolute WSL path required'
    }
}
if ($ReviewedBootstrap -cnotmatch '/native_deployment\.py$') { throw 'Independently reviewed bootstrap required' }
# Fixed local route only. No SSH, shell string, sign, install or apply.
$argv=@('--distribution',$Distribution,'--user',$User,'--exec','/usr/bin/python3','-I','-B',
    $ReviewedBootstrap,'host-route','--profile',$Profile,'--preflight',$Preflight)
if ($Observation) { $argv+=@('--observation',$Observation) }
& wsl.exe @argv
if ($LASTEXITCODE -ne 0) { throw 'Universal host route blocked' }
