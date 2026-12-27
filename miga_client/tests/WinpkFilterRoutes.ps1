param([Parameter(Mandatory)][string]$ProfileA, [Parameter(Mandatory)][string]$ProfileB, [switch]$Probes, [switch]$Installed, [switch]$SkipSleep, [ValidateSet('restart','recovery','dual')][string]$Recovery)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if ((Get-CimInstance Win32_ComputerSystem).Model -notlike '*VirtualBox*') { throw 'isolated VM required' }
if ($Recovery) {
    $other = @(Get-NetAdapter | Where-Object ifIndex -ne 6)
    if ($other.Count -ne 1) { throw 'expected two isolated VM interfaces' }
    $other = $other[0]
    Disable-NetAdapter -Name $other.Name -Confirm:$false
}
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

function Set-ServiceRules([int]$Code) {
    [IO.File]::Copy($file, $staged, $true)
    if (Test-Path $serviceConfig) { [IO.File]::Replace($staged, $serviceConfig, "$staged.old") }
    else { [IO.File]::Move($staged, $serviceConfig) }
    $serviceId = (Get-CimInstance Win32_Service -Filter "Name='MigaClient'").ProcessId
    $hash = (Get-FileHash -LiteralPath $file).Hash
    $null = & sc.exe control MigaClient $Code
    if ($LASTEXITCODE) { throw "Service control $Code failed" }
    $end = [DateTime]::UtcNow.AddSeconds(30)
    do {
        if (Test-Path $receipt) {
            $rows = [IO.File]::ReadAllLines($receipt)
            if ($rows.Length -eq 3 -and $rows[0] -eq $hash -and $rows[1].StartsWith("$serviceId" + ':') -and
                $rows[2] -eq "routing_mode=$($settings.routing_mode)") { return }
        }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $end)
    throw "Service config timeout $Code"
}

function Update-Rules {
    Write-Settings
    if ($Installed) { Set-ServiceRules 128; return }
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
        $wait = if ($Message -eq 'timeout') {7000000} else {3000000}
        $received = $socket.Client.Poll($wait,'SelectRead')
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

function Test-Recovery {
    Test-Udp A
    Test-Tcp B
}

function Invoke-Diagnostic($Request) {
    $writer.WriteLine(($Request | ConvertTo-Json -Compress))
    $result = $reader.ReadLine() | ConvertFrom-Json
    if (!$result.ok -and $Request.command -ne 'stats') { throw "diagnostic $($Request.command)" }
    return $result
}

function Test-ProbeCleanup([string]$Action) {
    $socket = [Net.Sockets.UdpClient]::new(0)
    try {
        $null = Invoke-Diagnostic @{command='register';protocol=17;local_port=$socket.Client.LocalEndPoint.Port}
        $socket.Client.ReceiveTimeout = 4000
        $socket.Connect($public,39011)
        $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
        foreach ($expected in 'B','A') {
            [void]$socket.Send([byte[]](65),1)
            $reply = [Text.Encoding]::ASCII.GetString($socket.Receive([ref]$peer))
            if ($reply -ne $expected) {throw "$Action expected $expected got $reply"}
            if ($expected -eq 'B') {
                if ($Action -eq 'disconnect') { $pipe.Dispose(); Start-Sleep -Milliseconds 500 }
                else { $null = Invoke-Diagnostic @{command=$Action} }
            }
        }
        "PASS $Action B to A on same socket"
    } finally { $socket.Dispose() }
}

function Test-Probes {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'MigaDiagnostics-v1', 'InOut')
    try {
        $pipe.Connect(5000)
        $reader = [IO.StreamReader]::new($pipe)
        $writer = [IO.StreamWriter]::new($pipe, [Text.UTF8Encoding]::new($false))
        $writer.NewLine = [string][char]10
        $writer.AutoFlush = $true
        $begin = Invoke-Diagnostic @{command='begin';profile_id=$ProfileB;mode='tunnel'}
        if ($begin.mode -ne 'tunnel') { throw 'B unavailable' }
        Test-Udp A
        $udp = [Net.Sockets.UdpClient]::new(0)
        try {
            $port = $udp.Client.LocalEndPoint.Port
            $null = Invoke-Diagnostic @{command='register';protocol=17;local_port=$port}
            $null = Invoke-Diagnostic @{command='options';mss=$true;probe_port=$port}
            $udp.Client.ReceiveTimeout = 4000
            $udp.Client.DontFragment = $true
            $udp.Connect($public,3478)
            foreach ($size in 20,1420,1424) {
                $data = [byte[]]::new($size)
                $data[1] = 1
                $data[2] = ($size-20) -shr 8
                $data[3] = ($size-20) -band 255
                [byte[]](33,18,164,66) | ForEach-Object -Begin {$i=4} -Process {$data[$i++]=$_}
                [Guid]::NewGuid().ToByteArray()[0..11].CopyTo($data,8)
                if ($size -gt 20) {
                    $data[21] = 38
                    $data[22] = ($size-24) -shr 8
                    $data[23] = ($size-24) -band 255
                }
                [void]$udp.Send($data,$size)
                if ($size -gt 1420) {
                    if ($udp.Client.Poll(500000,'SelectRead')) { throw 'oversize delivered' }
                    if ((Invoke-Diagnostic @{command='stats'}).pre_send_rejected -ne 1) { throw 'DF rejection' }
                    break
                }
                $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
                $reply = $udp.Receive([ref]$peer)
                if ($reply.Length -ne 32 -or $reply[0] -ne 1 -or $reply[1] -ne 1 -or
                    ($reply[4..19] -join ',') -ne ($data[4..19] -join ',')) { throw 'STUN mismatch' }
                "PASS STUN B $size"
            }
            'PASS MTU DF'
        } finally { $udp.Dispose() }
        $tcp = [Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Any,0))
        try {
            $null = Invoke-Diagnostic @{command='register';protocol=6;local_port=$tcp.Client.LocalEndPoint.Port}
            $tcp.ReceiveTimeout = 8000
            $tcp.SendTimeout = 8000
            $tcp.Connect($public,443)
            $tls = [Net.Security.SslStream]::new($tcp.GetStream(),$false, {param($s,$cert) $cert.Subject -eq 'CN=probe-b.test'})
            $tls.AuthenticateAsClient('probe-b.test')
            [byte[]]$data = (0..255)*1024
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $tls.Write($data)
            $bytes = [byte[]]::new(262145)
            $count = 0
            while ($count -lt $bytes.Length) {
                $n = $tls.Read($bytes,$count,$bytes.Length-$count)
                if (!$n) {throw 'early EOF'}
                $count += $n
            }
            $clock.Stop()
            if ($bytes[0] -ne 66 -or [Convert]::ToBase64String($bytes,1,$data.Length) -ne [Convert]::ToBase64String($data)) {throw 'download mismatch'}
            "PASS TCP TLS MSS B 262144 bytes each way $([math]::Round(4.194304/$clock.Elapsed.TotalSeconds,2)) Mbps"
        } finally { $tcp.Dispose() }
        Test-ProbeCleanup finish_step
        Test-ProbeCleanup end
        $begin = Invoke-Diagnostic @{command='begin';profile_id=$ProfileB;mode='tunnel'}
        if ($begin.mode -ne 'tunnel') { throw 'B unavailable after end' }
        Test-ProbeCleanup disconnect
        Test-Udp A
    } finally { $pipe.Dispose() }
}

function Resolve-Lab([string]$Name, [byte]$Type=1) {
    $socket = [Net.Sockets.UdpClient]::new()
    try {
        $socket.Connect($local,53)
        $socket.Client.ReceiveTimeout = 7000
        [byte[]]$query = @(42,23,1,0,0,1,0,0,0,0,0,0)
        foreach ($label in $Name.Split('.')) {
            $query += $label.Length
            $query += [Text.Encoding]::ASCII.GetBytes($label)
        }
        $query += @(0,0,$Type,0,1)
        [void]$socket.Send($query,$query.Length)
        $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
        $reply = $socket.Receive([ref]$peer)
        if ($peer.Address.ToString() -ne $local -or $peer.Port -ne 53 -or $reply[0] -ne 42 -or $reply[1] -ne 23 -or
            !($reply[2] -band 128) -or ($reply[3] -band 15) -or $reply[7] -ne 1) {
            throw "DNS $Name unexpected source or header $peer rcode=$($reply[3] -band 15)"
        }
        $size = if ($Type -eq 1) {4} else {16}
        return [Net.IPAddress]::new([byte[]]$reply[(-$size)..-1]).ToString()
    } finally { $socket.Dispose() }
}

Write-Settings
if ($Installed) {
    $install = Join-Path $env:ProgramFiles 'M.I.G.A'
    $serviceConfig = Join-Path $install 'config.json'
    $receipt = Join-Path $install 'config.applied.sha256'
    $registry = 'HKLM:\SOFTWARE\MIGA\Tunnel'
    if ((Get-ItemPropertyValue $registry Status) -notmatch ':1:0$') { throw 'Expected stopped tunnel' }
    $backup = Join-Path $install ([guid]::NewGuid().ToString('N') + '.backup')
    $staged = "$backup.next"
    if (Test-Path $serviceConfig) { [IO.File]::Move($serviceConfig, $backup) }
} else {
    [IO.File]::WriteAllText($output, '')
    $client = [Diagnostics.Process]::new()
    $client.StartInfo.FileName = $env:ComSpec
    $client.StartInfo.WorkingDirectory = $PSScriptRoot
    $client.StartInfo.Arguments = '/d /c WinpkFilterVm.exe --routes-vm routes.json > runtime.log'
    $client.StartInfo.UseShellExecute = $false
    $client.StartInfo.RedirectStandardInput = $true
    $client.StartInfo.CreateNoWindow = $true
    [void]$client.Start()
}
try {
    if (!$Recovery) {
        $syntheticRoute = New-NetRoute -InterfaceIndex $up[0].ifIndex -DestinationPrefix '198.18.0.0/15' -NextHop '192.0.2.132' -PolicyStore ActiveStore
    }
    if ($Installed) { Set-ServiceRules 129 } else { Wait-Runtime 'READY' }
    'STAGE ready'
    Start-Sleep -Seconds 10
    if ($Recovery) {
        Test-Recovery
        if ($Recovery -eq 'restart') { return }
        $primary = $up[0]
        $counts = if ($Recovery -eq 'dual') { 2 } else { 1,2 }
        foreach ($cards in $counts) {
            if ($cards -eq 2) {
                Enable-NetAdapter -Name $other.Name -Confirm:$false
                Start-Sleep -Seconds 3
                Set-NetIPInterface -InterfaceIndex $other.ifIndex -AddressFamily IPv4 -InterfaceMetric 90 -PolicyStore ActiveStore
                if (!(Get-NetIPAddress -InterfaceIndex $other.ifIndex -IPAddress '192.0.2.134' -ErrorAction SilentlyContinue)) {
                    New-NetIPAddress -InterfaceIndex $other.ifIndex -IPAddress '192.0.2.134' -PrefixLength 29 -PolicyStore ActiveStore | Out-Null
                }
                Start-Sleep -Seconds 3
                New-NetRoute -InterfaceIndex $other.ifIndex -DestinationPrefix "$public/32" -NextHop '192.0.2.132' -RouteMetric 500 -PolicyStore ActiveStore | Out-Null
                New-NetRoute -DestinationPrefix '192.0.2.131/32' -NextHop '0.0.0.0' -InterfaceIndex $other.ifIndex -PolicyStore ActiveStore | Out-Null
                Test-Tcp B
            }
            "STAGE $cards route and gateway"
            foreach ($gateway in '192.0.2.132','192.0.2.131') {
                $route = New-NetRoute -DestinationPrefix '192.0.2.129/32' -InterfaceIndex $primary.ifIndex -NextHop $gateway -PolicyStore ActiveStore
                try {
                    Start-Sleep -Seconds 2
                    Test-Udp A
                    Test-Tcp B
                } finally { $route | Remove-NetRoute -Confirm:$false }
            }
            "STAGE $cards source change"
            $ip = New-NetIPAddress -InterfaceIndex $primary.ifIndex -IPAddress '192.0.2.133' -PrefixLength 29 -PolicyStore ActiveStore
            try {
                Set-NetIPAddress -InterfaceIndex $primary.ifIndex -IPAddress '192.0.2.130' -SkipAsSource $true -PolicyStore ActiveStore
                Start-Sleep -Seconds 4
                Test-Udp A
                Test-Tcp B
            } finally {
                Set-NetIPAddress -InterfaceIndex $primary.ifIndex -IPAddress '192.0.2.130' -SkipAsSource $false -PolicyStore ActiveStore
                $ip | Remove-NetIPAddress -Confirm:$false
            }
            "STAGE $cards original address"
            Start-Sleep -Seconds 3
            Test-Recovery
            if ($SkipSleep) {
                "SKIP $cards sleep"
            } else {
                "STAGE $cards sleep"
                Add-Type -AssemblyName System.Windows.Forms
                $beforeSleep = Get-Date
                if (![Windows.Forms.Application]::SetSuspendState([Windows.Forms.PowerState]::Suspend,$false,$false)) {
                    throw 'S1 unavailable'
                }
                Start-Sleep -Seconds 3
                $events = Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-Power';StartTime=$beforeSleep;Id=42,107}
                if (42 -notin $events.Id -or 107 -notin $events.Id) { throw 'sleep/resume missing' }
                Test-Recovery
                "PASS $cards sleep"
            }
            "STAGE $cards disconnect"
            Disable-NetAdapter -Name $primary.Name -Confirm:$false
            Start-Sleep -Seconds 3
            if ($cards -eq 2) { Test-Tcp B }
            Enable-NetAdapter -Name $primary.Name -Confirm:$false
            Start-Sleep -Seconds 4
            if (!(Get-NetIPAddress -InterfaceIndex $primary.ifIndex -IPAddress '192.0.2.130' -ErrorAction SilentlyContinue)) {
                New-NetIPAddress -InterfaceIndex $primary.ifIndex -IPAddress '192.0.2.130' -PrefixLength 29 -PolicyStore ActiveStore | Out-Null
            }
            foreach ($target in $public,$local) {
                if (!(Get-NetRoute -InterfaceIndex $primary.ifIndex -DestinationPrefix "$target/32" -ErrorAction SilentlyContinue)) {
                    New-NetRoute -InterfaceIndex $primary.ifIndex -DestinationPrefix "$target/32" -NextHop '192.0.2.132' -PolicyStore ActiveStore | Out-Null
                }
            }
            Start-Sleep -Seconds 4
            Test-Udp A
            Test-Tcp B
            Test-Udp local $local
            "STAGE $cards unavailable gateway"
            $missing = New-NetNeighbor -InterfaceIndex $primary.ifIndex -IPAddress '192.0.2.133' -LinkLayerAddress '02-00-00-00-00-7F' -State Permanent -PolicyStore ActiveStore
            try {
                $route = New-NetRoute -DestinationPrefix '192.0.2.129/32' -InterfaceIndex $primary.ifIndex -NextHop '192.0.2.133' -PolicyStore ActiveStore
                try {
                    Start-Sleep -Seconds 1
                    Test-Udp blocked
                    Test-Udp local $local
                    Test-Tcp B
                } finally { $route | Remove-NetRoute -Confirm:$false }
            } finally { $missing | Remove-NetNeighbor -Confirm:$false }
            Start-Sleep -Seconds 2
            Test-Recovery
            "PASS $cards adapters"
        }
        return
    }
    if ($Probes) {
        Test-Probes
        return
    }
    $settings.dns_resolver_enabled = $true
    $b.redirect_domains = @('*.route.test')
    Update-Rules
    $target = Resolve-Lab 'first.route.test'
    if ($target -notmatch '^198\.(18|19)\.') { throw "synthetic A expected, got $target" }
    Test-Udp A-dns $target
    if ((Resolve-Lab 'v6.route.test' 28) -ne '2001:db8:18:2::9') { throw 'real AAAA expected' }
    'PASS Split synthetic A and real AAAA'
    $settings.dns_resolver_enabled = $false
    Update-Rules
    if ((Resolve-Lab 'disabled.route.test') -ne '192.88.99.10') { throw 'resolver disabled expected A exit' }
    'PASS resolver disabled'
    Test-Udp A
    Test-Tcp B
    Test-Udp local $local
    $b.redirect_processes = @()
    Update-Rules
    Test-Tcp A
    $a.redirect_processes = @()
    $a.child_processes = @()
    $settings.dns_resolver_enabled = $true
    Update-Rules
    Test-Tcp B-dns (Resolve-Lab 'domain.route.test')
    Test-Udp blocked (Resolve-Lab 'timeout.route.test') timeout
    Test-Udp no-bypass $local dns-check
    $a.redirect_ips = @($public)
    Update-Rules
    Test-Udp A-dns (Resolve-Lab 'static.route.test')
    $a.redirect_ips = @()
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
    if ((Resolve-Lab 'full.route.test') -ne '192.88.99.10') { throw 'Full expected A exit' }
    'PASS Full real A'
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
    if ((Resolve-Lab 'inactive.route.test') -ne $public) { throw 'inactive profiles expected direct DNS' }
    'PASS no profiles real direct A'
    Test-Tcp direct
    Test-Udp direct
    if (!$Installed) {
        $client.StandardInput.Close()
        Wait-Runtime 'PASS'
        if (!$client.WaitForExit(5000) -or $client.ExitCode) { throw 'client cleanup' }
    }
} finally {
    try {
        if ($Installed) {
            try {
                $null = & sc.exe control MigaClient 130
                $end = [DateTime]::UtcNow.AddSeconds(30)
                while ((Get-ItemPropertyValue $registry Status) -notmatch ':1:0$') {
                    if ([DateTime]::UtcNow -ge $end) { throw 'Service stop timeout' }
                    Start-Sleep -Milliseconds 200
                }
            } finally {
                [IO.File]::Delete($serviceConfig)
                if (Test-Path $backup) { [IO.File]::Move($backup, $serviceConfig) }
                [IO.File]::Delete("$staged.old")
                [IO.File]::Delete($staged)
            }
        } else {
            if (!$client.HasExited) {
                $client.StandardInput.Close()
                if (!$client.WaitForExit(15000)) { throw 'stop timeout' }
                if ($client.ExitCode) { throw "runtime exit $($client.ExitCode)" }
            }
            $client.Dispose()
        }
    } finally {
        if ($syntheticRoute) { $syntheticRoute | Remove-NetRoute -Confirm:$false }
    }
}
