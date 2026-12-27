param(
    [Parameter(Mandatory)][int]$Index,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Hash,
    [ValidateSet('init','idle','direct','many','split','mixed','full')][string]$Case = 'init',
    [ValidateSet('3.0','2.1')][string]$Transport = '3.0',
    [int]$Warm = 30,
    [int]$Seconds = 120,
    [double]$BackgroundLimit = 5,
    [int]$Rate = 2000
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$registry = 'HKLM:\SOFTWARE\MIGA\Tunnel'
$install = Join-Path $env:ProgramFiles 'M.I.G.A'
$client = Join-Path $install 'miga_client.exe'
$config = Join-Path $install 'config.json'
$receipt = Join-Path $install 'config.applied.sha256'
$staged = Join-Path $install 'performance.next'
$profile = Join-Path $PSScriptRoot 'profile'
$ticket = Join-Path $PSScriptRoot 'invite'
Set-Location -LiteralPath $install

function Wait-Condition([scriptblock]$Condition, [string]$Message) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt 35) {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 200
    }
    throw $Message
}

function Send-Control([int]$Code) {
    $null = & sc.exe control MigaClient $Code
    if ($LASTEXITCODE) { throw "Service control $Code failed" }
}

function Wait-Tunnel([int]$State) {
    Wait-Condition {
        $status = (Get-ItemPropertyValue $registry Status).Split(':')
        if ($status[3] -ne '0') { throw "Tunnel error $($status[3])" }
        $status[2] -eq $State
    } "Missing tunnel state $State"
}

function Set-TestMode([string]$Mode) {
    $server = @{protocol=2; profile_id=$profileId; redirect_domains=@('*.issue18.test')}
    if ($Transport -eq '3.0') { $server.transport = '3.0' }
    $settings = @{protocol=2; routing_mode=$Mode; log_level='info'; dns_resolver_enabled=$false; servers=@($server)}
    if ($Mode -eq 'split') { $server.redirect_ips = @('192.88.99.9') }
    else { $settings.full_routing_profile_id = $profileId }
    [IO.File]::WriteAllText($staged, ($settings | ConvertTo-Json -Depth 6 -Compress))
    if (Test-Path -LiteralPath $config) { [IO.File]::Replace($staged, $config, "$staged.old") }
    else { [IO.File]::Move($staged, $config) }
}

function Wait-Config([string]$Mode) {
    $hash = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
    $serviceId = (Get-CimInstance Win32_Service -Filter "Name='MigaClient'").ProcessId
    Wait-Condition {
        if (!(Test-Path -LiteralPath $receipt)) { return $false }
        $rows = [IO.File]::ReadAllLines($receipt)
        $rows.Length -eq 3 -and $rows[0] -eq $hash -and $rows[1].StartsWith("$serviceId" + ':') -and
            $rows[2] -eq "routing_mode=$Mode"
    } "Missing configuration receipt for $Mode"
    Wait-Tunnel 4
}

function Get-ProcessTimes {
    $times = @{}
    foreach ($p in [Diagnostics.Process]::GetProcesses()) {
        try {
            if ($p.Id -ne 0) { $times[$p.Id] = @($p.ProcessName, $p.TotalProcessorTime.TotalSeconds) }
        } catch [ComponentModel.Win32Exception] {
        } catch [InvalidOperationException] {
        } finally { $p.Dispose() }
    }
    $times
}

if ((Get-CimInstance Win32_ComputerSystem).Model -notlike '*VirtualBox*') { throw 'Requires VirtualBox guest' }
$up = @(Get-NetAdapter | Where-Object Status -eq Up)
if ($up.Count -ne 1 -or $up[0].ifIndex -ne $Index -or
    (Get-NetIPInterface -InterfaceIndex $Index -AddressFamily IPv4).Dhcp -ne 'Disabled') {
    throw 'Only the static internal adapter should be up'
}
$service = Get-Process miga_client
if ($service.Path -ne $client -or (Get-FileHash -LiteralPath $client).Hash -ne $Hash) { throw 'Wrong client build' }
if ($Case -eq 'init') {
    if ((Get-ItemPropertyValue $registry Status) -notmatch ':1:0$') { throw 'Tunnel must be stopped' }
    Get-NetIPAddress -InterfaceIndex $Index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object IPAddress -ne '192.0.2.130' | Set-NetIPAddress -SkipAsSource $true -PolicyStore ActiveStore
    if (!(Get-NetIPAddress -InterfaceIndex $Index -IPAddress '192.0.2.130' -ErrorAction SilentlyContinue)) {
        New-NetIPAddress -InterfaceIndex $Index -IPAddress '192.0.2.130' -PrefixLength 30 -PolicyStore ActiveStore | Out-Null
    }
    Wait-Condition {
        $ipInfo = Get-NetIPAddress -InterfaceIndex $Index -IPAddress '192.0.2.130' -AddressFamily IPv4
        $ipInfo.AddressState -eq 'Preferred' -and !$ipInfo.SkipAsSource
    } 'Internal source address unavailable'
    foreach ($destination in @('192.88.99.9/32','192.88.99.10/32')) {
        New-NetRoute -InterfaceIndex $Index -DestinationPrefix $destination -NextHop '192.0.2.129' -PolicyStore ActiveStore | Out-Null
    }
    $profileId = [IO.File]::ReadAllText($ticket).Trim() | & $client --import-profile
    if ($LASTEXITCODE -or $profileId -notmatch '^[0-9a-f]{32}$') { throw 'Profile import failed' }
    [IO.File]::Delete($ticket)
    [IO.File]::WriteAllText($profile,$profileId)
    Set-TestMode split
    Send-Control 129
    Wait-Config split
    foreach ($ip in '192.88.99.10','192.88.99.9') {
        Write-Output "STAGE probe $ip"
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $probe = [Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([ipaddress]'192.0.2.130',0))
            try {
                if (!$probe.ConnectAsync($ip,42519).Wait(10000)) { throw 'Route timeout' }
                $probe.ReceiveTimeout = 5000
                $stream = $probe.GetStream()
                $stream.WriteByte(42)
                if ($stream.ReadByte() -ne 42) { throw 'Wrong echo route' }
                break
            } catch {
                if ($attempt -eq 3) { throw $_.Exception.GetBaseException().Message }
                Write-Output "STAGE waiting for route $ip"
                Start-Sleep 2
            } finally { $probe.Dispose() }
        }
    }
    $options = Get-NetAdapterAdvancedProperty -Name $up[0].Name |
        Where-Object RegistryKeyword -Match 'ChecksumOffload|LsoV2|RscIPv' |
        Sort-Object RegistryKeyword | ForEach-Object { "$($_.RegistryKeyword)=$($_.RegistryValue)" }
    Write-Output "BUILD $($service.MainModule.FileVersionInfo.FileVersion) $Hash"
    Write-Output "ENV $([Environment]::OSVersion.Version) $((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory) $([Environment]::ProcessorCount) $($up[0].InterfaceDescription) $($options -join ',')"
    return
}

$profileId = [IO.File]::ReadAllText($profile)
$mode = if ($Case -eq 'full') { 'full' } else { 'split' }
if ((Get-Content $receipt)[2] -ne "routing_mode=$mode") {
    Set-TestMode $mode
    Send-Control 128
    Wait-Config $mode
    Start-Sleep 4
}
Wait-Config $mode
Add-Type -Path (Join-Path $PSScriptRoot 'Meter.cs')
$quiet = $false
for ($attempt = 0; $attempt -lt 10; $attempt++) {
    $baseline = Get-ProcessTimes
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds 2
    $current = Get-ProcessTimes
    $elapsed = $clock.Elapsed.TotalSeconds
    $busy = 0
    foreach ($id in $current.Keys) {
        if ($baseline.ContainsKey($id) -and $id -notin $PID,$service.Id -and $current[$id][0] -ne 'System') {
            $busy += [Math]::Max(0.0, $current[$id][1] - $baseline[$id][1])
        }
    }
    if (100 * $busy / ($elapsed * [Environment]::ProcessorCount) -le $BackgroundLimit) {
        $quiet = $true
        break
    }
}
if (!$quiet) { throw 'Guest background load did not settle' }
$before = Get-ProcessTimes
$timer = [Diagnostics.Stopwatch]::StartNew()
$result = [MigaMeter]::Run($Case, $Warm, $Seconds, $Rate, $Index)
$timer.Stop()
$after = Get-ProcessTimes
if ($service.HasExited) { throw 'Service restarted' }
Wait-Config $mode
$other = 0
foreach ($id in $after.Keys) {
    if ($before.ContainsKey($id) -and $id -notin $PID,$service.Id -and $after[$id][0] -ne 'System') {
        $other += [Math]::Max(0.0, $after[$id][1] - $before[$id][1])
    }
}
$background = 100 * $other / ($timer.Elapsed.TotalSeconds * [Environment]::ProcessorCount)
Write-Output ('SAMPLE ' + $result + ',' + $background.ToString('F5',[CultureInfo]::InvariantCulture))
