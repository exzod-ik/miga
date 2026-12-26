param([Parameter(Mandatory)][string]$ProfileA, [Parameter(Mandatory)][string]$ProfileB)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if ((Get-CimInstance Win32_ComputerSystem).Model -notlike '*VirtualBox*') { throw 'isolated VM required' }
$up = @(Get-NetAdapter | Where-Object Status -eq Up)
if ($up.Count -ne 1 -or !(Get-NetIPAddress -InterfaceIndex $up[0].ifIndex -IPAddress '192.0.2.130' -ErrorAction SilentlyContinue)) {
    throw 'expected one isolated lab interface'
}
$public = '192.88.99.9'
$local = '10.201.0.1'
$a = @{protocol='2.1';profile_id=$ProfileA;transport='3.0';redirect_processes=@('powershell.exe','cmd.exe');child_processes=@('cmd.exe')}
$b = @{protocol='2.1';profile_id=$ProfileB;transport='3.0';redirect_processes=@('curl.exe')}
$settings = @{protocol=2;routing_mode='split';dns_resolver_enabled=$false;log_level='none';servers=@($a,$b)}
$file = Join-Path $PSScriptRoot 'routes.json'

function Write-Settings {
    [IO.File]::WriteAllText($file, ($settings | ConvertTo-Json -Depth 6 -Compress))
}

$output = Join-Path $PSScriptRoot 'runtime.log'
$script:reloads = 0
function Wait-Runtime([string]$Expected) {
    $end = [DateTime]::UtcNow.AddSeconds(25)
    do {
        if (Test-Path -LiteralPath $output) {
            $seen = @(Select-String -LiteralPath $output -Pattern "^$Expected$").Count
            if ($Expected -eq 'RELOADED') {
                if ($seen -eq $script:reloads) { return }
            } elseif ($seen) { return }
        }
        if ($client.HasExited) { throw "runtime missing $Expected code=$($client.ExitCode)" }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $end)
    throw "timeout $Expected"
}

function Update-Rules {
    Write-Settings
    ++$script:reloads
    $client.StandardInput.WriteLine('reload')
    Wait-Runtime 'RELOADED'
}

function Test-Tcp([string]$Expected, [string]$Target=$public) {
    $reply = & cmd.exe /d /c curl.exe -q -s --noproxy '*' --max-time 4 "http://$($Target):39011/"
    if ($Expected -eq 'blocked') {
        if ($LASTEXITCODE -ne 28) { throw "expected TCP timeout, got $LASTEXITCODE $reply" }
    } elseif ($LASTEXITCODE -or $reply -ne $Expected) { throw "TCP expected $Expected got $reply code=$LASTEXITCODE" }
    "PASS curl TCP $Target $Expected"
}

function Test-Udp([string]$Expected, [string]$Target=$public, [string]$Message='route') {
    $socket = [Net.Sockets.UdpClient]::new()
    try {
        $socket.Connect($Target, 39011)
        $bytes = [Text.Encoding]::ASCII.GetBytes($Message)
        [void]$socket.Send($bytes,$bytes.Length)
        $received = $socket.Client.Poll(3000000,'SelectRead')
        if ($Expected -eq 'blocked') {
            if ($received) { throw 'UDP bypass' }
        } else {
            if (!$received) { throw "UDP timeout expected $Expected" }
            $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            $reply = [Text.Encoding]::ASCII.GetString($socket.Receive([ref]$peer))
            if ($reply -ne $Expected) { throw "UDP expected $Expected got $reply" }
        }
        "PASS PowerShell UDP $Target $Expected"
    } finally { $socket.Dispose() }
}

Write-Settings
[IO.File]::WriteAllText($output, '')
$client = [Diagnostics.Process]::new()
$client.StartInfo.FileName = $env:ComSpec
$client.StartInfo.WorkingDirectory = $PSScriptRoot
$client.StartInfo.Arguments = '/d /c WinpkFilterVm.exe --routes-vm routes.json > runtime.log'
$client.StartInfo.UseShellExecute = $false
$client.StartInfo.RedirectStandardInput = $true
$client.StartInfo.CreateNoWindow = $true
[void]$client.Start()
try {
    Wait-Runtime 'READY'
    'STAGE ready'
    Start-Sleep -Seconds 10
    Test-Udp A
    Test-Tcp B
    Test-Udp local $local
    $b.redirect_processes = @()
    Update-Rules
    Test-Tcp A
    $a.redirect_processes = @()
    $a.child_processes = @()
    $b.redirect_ips = @('192.88.99.0-192.88.99.255')
    Update-Rules
    Test-Tcp B
    Test-Udp B
    $b.enabled = $false
    Update-Rules
    Test-Tcp direct
    Test-Udp direct
    $settings.routing_mode = 'full'
    $settings.full_routing_profile_id = $ProfileA
    Update-Rules
    Test-Tcp A
    Test-Udp A
    Test-Tcp local $local
    Test-Udp local $local
    $rule = New-NetFirewallRule -DisplayName 'MIGA VM outbound deny' -Action Block -Direction Outbound -Profile Any -Program (Get-Process -Id $PID).Path -RemoteAddress $public -Protocol UDP -RemotePort 39011
    try {
        try { Test-Udp blocked; 'PASS Windows Firewall silent block' } catch {
            if ($_.Exception.GetBaseException().NativeErrorCode -ne 10013) { throw }
            'PASS Windows Firewall access denied'
        }
    } finally { $rule | Remove-NetFirewallRule }
    Test-Udp A
    Test-Udp offline $local offline
    Test-Tcp blocked
    Test-Udp blocked
    Test-Udp local $local
    Test-Udp verified $local verify
    $a.enabled = $false
    $settings.routing_mode = 'split'
    $settings.Remove('full_routing_profile_id')
    Update-Rules
    Test-Tcp direct
    Test-Udp direct
    $client.StandardInput.Close()
    Wait-Runtime 'PASS'
    if (!$client.WaitForExit(5000) -or $client.ExitCode) { throw 'client cleanup' }
} finally {
    if (!$client.HasExited) {
        $client.StandardInput.Close()
        if (!$client.WaitForExit(15000)) { throw 'stop timeout' }
    }
    $client.Dispose()
}
