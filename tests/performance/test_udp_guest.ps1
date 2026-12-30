$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'udp_guest.ps1')
$script:MigaProbeRoot = Join-Path ([IO.Path]::GetTempPath()) ('miga253-' + [guid]::NewGuid().ToString('N'))
New-Item -Type Directory -Path $script:MigaProbeRoot | Out-Null
function Get-MigaRuleSnapshot { [pscustomobject]@{rx=1} }
function Send-MigaId([string]$Name,[string]$Part) {
    [pscustomobject]@{id=$Name; sentNs=[long]([Diagnostics.Stopwatch]::GetTimestamp() * (1e9 / [Diagnostics.Stopwatch]::Frequency))}
}
try {
    $events = Join-Path $script:MigaProbeRoot 'events.tsv'
    [IO.File]::WriteAllText($events, "1`tarrived`t2`t3`n2`tpartial")
    if (@(Get-MigaProbeLines 'events.tsv').Count -ne 1) { throw 'Partial event' }
    [IO.File]::WriteAllText($events, "1`tevents-incomplete`t2`t3`n")
    try { Get-MigaProbeLines 'events.tsv'; throw 'Accepted incomplete trace' }
    catch { if ($_.Exception.Message -ne 'Incomplete event trace') { throw } }
    $kinds = 'set-failure','read-failure','limit','partial-install','initial-read-failure','initial-mismatch','mode-failure'
    $send = {param($name) Send-MigaId $name '0'}
    $mockEntry = {
        param($kind)
        if ([IO.File]::ReadAllText("$script:MigaProbeRoot\fault.txt") -cne $kind) { throw 'wrong type' }
        [IO.File]::AppendAllText("$script:MigaProbeRoot\hits.tsv",('1'+[char]9+$kind+[char]10))
    }
    foreach ($kind in $kinds) {
        $ids = @(0..63 | ForEach-Object { '{0}-{1:d2}' -f $kind,$_ })
        $trace = Invoke-MigaProbeSeries $kind $ids $send $mockEntry {} -Inject
        if ($trace.rows.Count -ne 64 -or !$trace.fault.cleared -or $trace.fault.hits.Count -ne 1) { throw 'receipt' }
        if ($trace.rows[15].sentNs -gt $trace.beginNs -or $trace.rows[48].sentNs -lt $trace.endNs) { throw 'order' }
    }
    $ok = $false
    try {
        Invoke-MigaProbeSeries $kind $ids $send {} {} -Inject | Out-Null
    } catch { $ok = $_.Exception.Message -eq 'Fault not reached' }
    if (!$ok -or (Test-Path "$script:MigaProbeRoot\fault.txt")) { throw 'unconfirmed fault' }
    $ok = $false
    try {
        Invoke-MigaProbeSeries $kind $ids $send { & $mockEntry $kind; throw 'interrupted' } {} -Inject | Out-Null
    } catch { $ok = $_.Exception.Message -eq 'interrupted' }
    if (!$ok -or (Test-Path "$script:MigaProbeRoot\fault.txt")) { throw 'cleanup' }
    $single = Invoke-MigaSingle 'translation-231' '231'
    if ($single.windows.Count -ne 3) { throw 'bad fragment count' }
    'PASS offline guest control'
} finally {
    foreach ($file in 'hits.tsv','fault.txt','events.tsv') { [IO.File]::Delete((Join-Path $script:MigaProbeRoot $file)) }
    [IO.Directory]::Delete($script:MigaProbeRoot)
}
