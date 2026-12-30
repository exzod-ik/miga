$ErrorActionPreference='Stop'
. "$PSScriptRoot\udp_guest.ps1"
. "$PSScriptRoot\scenarios.ps1"
$script:MigaProbeRoot=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($script:MigaProbeRoot)
$pathRef="$script:MigaProbeRoot\reference.txt"
$ackRef="$script:MigaProbeRoot\reference.ack"
function Assert-MigaGuest {}
function Get-MigaRuleSnapshot {}
function Get-MigaMs { $script:Clock+=1000; $script:Clock }
function Start-Sleep($Milliseconds) {
    $command=[IO.File]::ReadAllText($pathRef)
    if (!$command.EndsWith($script:Lost)) { [IO.File]::WriteAllText($ackRef,$command) }
}
function Prepare-MigaWindow($Name) { Set-MigaReference 1; throw 'prepare error' }
function Expect-Failure($Operation,$Message) {
    try { & $Operation } catch { if ($_.Exception.Message -like $Message) { return }; throw }
    throw "Expected $Message"
}
try {
    $script:Lost='ON'
    [IO.File]::WriteAllText($ackRef,"$([guid]::NewGuid().ToString('N')) 1 ON")
    Expect-Failure { Invoke-MigaSingle 'tcp-protected-udp-free' '' } 'Reference timeout * ON,*'
    if ((Test-Path $pathRef) -or [IO.File]::ReadAllText($ackRef) -notmatch ' 1 OFF$') { throw 'Missing OFF after lost ON' }
    $script:Lost='none'
    Expect-Failure { Invoke-MigaSingle 'tcp-protected-udp-free' '' } 'prepare error'
    if (Test-Path $pathRef) { throw 'Missing cleanup after prepare' }
    Set-MigaReference 7
    $key=$script:Reference
    $script:Reference="$([guid]::NewGuid().ToString('N')) 7"
    Expect-Failure { Set-MigaReference 0 } 'Reference owner mismatch'
    if ([IO.File]::ReadAllText($pathRef) -cne "$key ON") { throw 'Foreign request changed' }
    $script:Reference=$key
    Set-MigaReference 0
    $script:Lost='OFF'
    Expect-Failure { Invoke-MigaSingle 'tcp-protected-udp-free' '' } 'Reference timeout * OFF,*'
    if ([IO.File]::ReadAllText($pathRef) -cne "$script:Reference OFF") { throw 'Missing failed request' }
    [IO.File]::WriteAllText($ackRef,"$script:Reference ERROR")
    Expect-Failure { Wait-MigaReference $script:Reference OFF } 'Reference ERROR *'
    'PASS offline reference cleanup'
} finally {
    [IO.File]::Delete($pathRef)
    [IO.File]::Delete($ackRef)
    [IO.Directory]::Delete($script:MigaProbeRoot)
}
