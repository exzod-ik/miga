$ErrorActionPreference = 'Stop'
$script:MigaProbeRoot = 'C:\Program Files\MIGA-253'

function Get-MigaRuleSnapshot {
    $json = & "$script:MigaProbeRoot\udp_rules.exe"
    if ($LASTEXITCODE -ne 0) { throw "Rule snapshot failed $LASTEXITCODE" }
    foreach ($rule in ($json | ConvertFrom-Json)) { $rule }
}

function Get-MigaProbeLines([string]$Name) {
    $path = Join-Path $script:MigaProbeRoot $Name
    if ([IO.File]::Exists($path)) {
        for ($retry = 0; $retry -lt 10; ++$retry) {
            try {
                $share=[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
                $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,$share)
                try {
                    $reader=[IO.StreamReader]::new($stream)
                    try {
                        $text=$reader.ReadToEnd()
                        $end=$text.LastIndexOf("`n")
                        if ($end -lt 0) { return }
                        if ($Name -eq 'events.tsv' -and $text.Contains("`tevents-incomplete`t")) {
                            throw 'Incomplete event trace'
                        }
                        return $text.Substring(0,$end).Replace("`r",'').Split("`n")
                    } finally { $reader.Dispose() }
                } finally { $stream.Dispose() }
            }
            catch [IO.IOException] { if ($retry -eq 9) { throw }; Start-Sleep -Milliseconds 5 }
        }
    }
}

function Open-MigaProbe([string]$Id) {
    if ($Id -notmatch '^[a-zA-Z0-9-]{1,96}$') { throw 'Invalid probe ID' }
    $cursor = @(Get-MigaProbeLines 'capture.tsv').Count
    $before = @(Get-MigaRuleSnapshot)
    [pscustomobject]@{id=$Id; cursor=$cursor; before=$before}
}

function Close-MigaProbe($Window) {
    $after = @(Get-MigaRuleSnapshot)
    $lines = @(Get-MigaProbeLines 'capture.tsv')
    if ($lines.Count -lt $Window.cursor) { throw 'Capture reset' }
    [pscustomobject]@{
        id=$Window.id
        before=$Window.before
        after=$after
        captured=@($lines | Select-Object -Skip $Window.cursor)
    }
}

function Start-MigaFault([ValidateSet('set-failure','read-failure','mode-failure','partial-install','initial-read-failure','initial-mismatch','limit','capture-lost')][string]$Kind) {
    $hits = @(Get-MigaProbeLines 'hits.tsv').Count
    $path = Join-Path $script:MigaProbeRoot 'fault.txt'
    $tmp = Join-Path $script:MigaProbeRoot ([guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($tmp,$Kind,[Text.Encoding]::ASCII)
        [IO.File]::Move($tmp,$path)
    } finally { [IO.File]::Delete($tmp) }
    [pscustomobject]@{kind=$Kind;cursor=$hits}
}

function Stop-MigaFault($Fault) {
    $path = Join-Path $script:MigaProbeRoot 'fault.txt'
    if ([IO.File]::ReadAllText($path) -cne $Fault.kind) { throw 'Unexpected fault owner' }
    [IO.File]::Delete($path)
    $hits = @(Get-MigaProbeLines 'hits.tsv' | Select-Object -Skip $Fault.cursor)
    if (!$hits.Count) { throw 'Fault not reached' }
    foreach ($hit in $hits) {
        $parts = $hit.Split([char]9)
        if ($parts.Length -ne 2 -or $parts[1] -cne $Fault.kind) { throw 'Mixed fault window' }
    }
    [pscustomobject]@{kind=$Fault.kind;hits=$hits;cleared=(!$([IO.File]::Exists($path)))}
}

function Invoke-MigaSingle([string]$Id, [string]$Order, [switch]$Inject, [long]$DueMs=0) {
    $fault = $null
    $receipt = $null
    $windows = @()
    try {
        if ($Inject) {
            if ($Id -cne 'capture-lost') { throw 'Invalid single fault' }
            $fault = Start-MigaFault $Id
        }
        $scenario = Get-Command Prepare-MigaWindow -ErrorAction SilentlyContinue
        if ($scenario) { Prepare-MigaWindow $Id }
        $parts = if ($Order) { $Order.ToCharArray() } else { @('0') }
        foreach ($part in $parts) {
            if ($DueMs) {
                $left = $DueMs - [math]::Floor([Diagnostics.Stopwatch]::GetTimestamp() * 1000.0 / [Diagnostics.Stopwatch]::Frequency)
                if ($left -gt 18000) { throw 'Guest clock mismatch' }
                if ($left -gt 100) { Start-Sleep -Milliseconds ([int]$left - 100) }
            }
            if ($scenario) { Set-MigaPart $part }
            if (!$Inject) { $window = Open-MigaProbe $Id }
            if ($DueMs) {
                $left = $DueMs - [math]::Floor([Diagnostics.Stopwatch]::GetTimestamp() * 1000.0 / [Diagnostics.Stopwatch]::Frequency)
                while ($left -gt 0) {
                    Start-Sleep -Milliseconds ([int]$left)
                    $left = $DueMs - [math]::Floor([Diagnostics.Stopwatch]::GetTimestamp() * 1000.0 / [Diagnostics.Stopwatch]::Frequency)
                }
            }
            $sent = Send-MigaId $Id ([string]$part)
            if (!$Inject) { $windows += Close-MigaProbe $window }
        }
        if ($scenario) { Complete-MigaObservation $sent $windows }
    } finally {
        try { if ($fault) { $receipt = Stop-MigaFault $fault } }
        finally { if ($script:Reference) { Set-MigaReference 0 } }
    }
    [pscustomobject]@{id=$Id; windows=$windows; fault=$receipt; observation=$sent}
}

function Invoke-MigaProbeSeries([string]$Kind, [string[]]$Ids, [scriptblock]$Send, [scriptblock]$Enter, [scriptblock]$Leave, [switch]$Inject) {
    if ($Ids.Count -ne 64) { throw 'Expected 64 IDs' }
    $rows = [Collections.Generic.List[object]]::new()
    $fault = $null
    $receipt = $null
    $active = $false
    $scenario = Get-Command Prepare-MigaWindow -ErrorAction SilentlyContinue
    try {
        for ($i=0; $i -lt 64; ++$i) {
            if ($Ids[$i] -cne ('{0}-{1:d2}' -f $Kind,$i)) { throw 'Bad probe order' }
            if ($i -eq 16) {
                if ($Inject) { $fault = Start-MigaFault $Kind }
                $active = $true
                & $Enter $Kind | Out-Null
                $begin = [long]([Diagnostics.Stopwatch]::GetTimestamp() * (1e9 / [Diagnostics.Stopwatch]::Frequency))
            }
            if ($i -eq 48) {
                if ($fault) { $receipt = Stop-MigaFault $fault; $fault = $null }
                & $Leave $Kind | Out-Null
                $active = $false
                $end = [long]([Diagnostics.Stopwatch]::GetTimestamp() * (1e9 / [Diagnostics.Stopwatch]::Frequency))
            }
            if ($scenario) { Prepare-MigaWindow $Ids[$i] }
            $window = Open-MigaProbe $Ids[$i]
            $sent = & $Send $Ids[$i]
            $row = Close-MigaProbe $window
            if ($scenario) { Complete-MigaObservation $sent @($row) }
            $rows.Add(@{windows=@($row);sentNs=$sent.sentNs;id=$Ids[$i];observation=$sent})
        }
    } finally {
        try {
            if ($fault -and [IO.File]::Exists("$script:MigaProbeRoot\fault.txt")) { Stop-MigaFault $fault | Out-Null }
        } finally { if ($active) { & $Leave $Kind | Out-Null } }
    }
    [pscustomobject]@{rows=$rows;beginNs=$begin;endNs=$end;fault=$receipt}
}
