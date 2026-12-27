param([Parameter(Mandatory)][int]$InterfaceIndex,
      [ValidateSet('auto','v2','3.0')][string]$Transport = 'auto',
      [switch]$ExpectUnavailable, [switch]$MeasureStream)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$install = Join-Path $env:ProgramFiles 'M.I.G.A'
$client = Join-Path $install 'miga_client.exe'
$config = Join-Path $install 'config.json'
$receipt = Join-Path $install 'config.applied.sha256'
$ticket = [IO.Path]::ChangeExtension($PSCommandPath, '.ticket')
$registry = 'HKLM:\SOFTWARE\MIGA\Tunnel'
$v4 = [Net.IPAddress]::Parse('192.88.99.9')
$v6 = [Net.IPAddress]::Parse('2001:db8:18:2::9')
$dns = [Net.IPAddress]::Parse('1.1.1.1')
$local4 = [Net.IPAddress]::Parse('192.0.2.130')
$local6 = [Net.IPAddress]::Parse('2001:db8:18:3::2')
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
$sha = [Security.Cryptography.SHA256]::Create()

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
    if ($Transport -ne 'auto') { $server.transport = $Transport }
    $settings = @{protocol=2; routing_mode=$Mode; log_level='info'; dns_resolver_enabled=$false; servers=@($server)}
    if ($Mode -eq 'split') { $server.redirect_ips = @("$v4", "$v6/128") }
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

function Invoke-Exchange([Net.IPAddress]$Address, [int]$Port, [byte[]]$Data, [bool]$Tcp, [bool]$Offline) {
    $local = if ($Address.Equals($v6)) { $local6 } else { $local4 }
    $endpoint = [Net.IPEndPoint]::new($local, 0)
    $timeout = if ($Offline) { 800 } else { 7000 }
    if ($Tcp) {
        $socket = [Net.Sockets.TcpClient]::new($endpoint)
        try {
            $task = $socket.ConnectAsync($Address, $Port)
            if (!$task.Wait($timeout)) {
                if ($Offline) { return }
                throw 'TCP connect timeout'
            }
            if ($Offline) { throw 'TCP connected without a tunnel' }
            $stream = $socket.GetStream()
            $stream.ReadTimeout = $timeout
            $stream.Write($Data, 0, $Data.Length)
            $answer = [byte[]]::new($Data.Length)
            $offset = 0
            while ($offset -lt $answer.Length) {
                $count = $stream.Read($answer, $offset, $answer.Length - $offset)
                if (!$count) { throw 'Premature TCP close' }
                $offset += $count
            }
            if ($stream.ReadByte() -ne -1) { throw 'Unexpected TCP bytes' }
            return ,$answer
        } finally { $socket.Dispose() }
    }
    $socket = [Net.Sockets.UdpClient]::new($endpoint)
    try {
        $socket.Client.ReceiveTimeout = $timeout
        $socket.Connect($Address, $Port)
        if ($socket.Send($Data, $Data.Length) -ne $Data.Length) { throw 'Short UDP send' }
        $sender = [Net.IPEndPoint]::new($Address, $Port)
        try { $reply = $socket.Receive([ref]$sender) }
        catch [Net.Sockets.SocketException] {
            if ($Offline -and $_.Exception.SocketErrorCode -eq 'TimedOut') { return }
            throw
        }
        if ($Offline) { throw 'UDP replied without a tunnel' }
        if ($socket.Client.Poll(100000,'SelectRead')) { throw 'Unexpected second UDP response' }
        return ,$reply
    } finally { $socket.Dispose() }
}

function Test-Isolation {
    foreach ($address in @($v4, $v6)) {
        foreach ($tcp in @($false, $true)) {
            Invoke-Exchange $address 42018 ([byte[]]::new(48)) $tcp $true
        }
    }
    Write-Output 'PASS no direct IPv4/IPv6 TCP or UDP'
}

function Confirm-Probe($Phase, $Name, [byte[]]$Request, [byte[]]$Answer, [byte[]]$Expected) {
    if ([Convert]::ToBase64String($Expected) -cne [Convert]::ToBase64String($Answer)) {
        throw "Wrong reply for $Phase $Name"
    }
    $digest = [BitConverter]::ToString($sha.ComputeHash($Request)).Replace('-', '').ToLowerInvariant()
    Write-Output "PROBE $Phase $Name $digest"
}

function Test-Stream {
    $clientSocket = [Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new($local4, 0))
    try {
        $clientSocket.NoDelay = $true
        $clientSocket.Connect($v4, 42019)
        $stream = $clientSocket.GetStream()
        $stream.ReadTimeout = 10000
        $stream.WriteTimeout = 10000
        $sample = [byte[]]::new(32)
        $random.GetBytes($sample)
        $received = [byte[]]::new(32)
        $timer = [Diagnostics.Stopwatch]::StartNew()
        for ($i=0; $i -lt 33; $i++) {
            if ($i -eq 1) { $timer.Restart() }
            $stream.Write($sample, 0, 32)
            $offset = 0
            while ($offset -lt 32) {
                $read = $stream.Read($received, $offset, 32 - $offset)
                if (!$read) { throw 'EOF in latency probe' }
                $offset += $read
            }
            if ([Convert]::ToBase64String($sample) -cne [Convert]::ToBase64String($received)) { throw 'Bad latency echo' }
        }
        $rtt = [math]::Round($timer.Elapsed.TotalMilliseconds / 32, 2)
        $bytes = [byte[]]::new(1048576)
        $random.GetBytes($bytes)
        $timer.Restart()
        $stream.Write($bytes, 0, $bytes.Length)
        $answer = [byte[]]::new(32)
        $offset = 0
        while ($offset -lt 32) {
            $read = $stream.Read($answer, $offset, 32 - $offset)
            if (!$read) { throw 'EOF in stream probe' }
            $offset += $read
        }
        $timer.Stop()
        if ([Convert]::ToBase64String($sha.ComputeHash($bytes)) -cne [Convert]::ToBase64String($answer)) { throw 'Bad TCP digest' }
        $rate = [math]::Round(8.388608 / $timer.Elapsed.TotalSeconds, 2)
        Write-Output "PASS TCP IPv4 RTT_ms=$rtt upload_Mbps=$rate"
    } finally { $clientSocket.Dispose() }
}

function Test-Traffic([string]$Phase) {
    foreach ($address in @($v4, $v6)) {
        $family = if ($address.Equals($v4)) { 'v4' } else { 'v6' }
        foreach ($probe in 'udp-48', 'tcp-48', 'tcp-4096', 'udp-1200') {
            $protocol, $size = $probe.Split('-')
            $port = if ($probe -eq 'tcp-48') { 42021 } else { 42018 }
            $name = "$family-$protocol-$size"
            Write-Output "STAGE $Phase $name"
            $bytes = [byte[]]::new($size)
            $random.GetBytes($bytes)
            $reply = Invoke-Exchange $address $port $bytes ($protocol -eq 'tcp') $false
            Confirm-Probe $Phase $name $bytes $reply $bytes
        }
    }
    foreach ($type in @(1, 28)) {
        $address = if ($type -eq 1) { $v4 } else { $v6 }
        $name = if ($type -eq 1) { 'dns-A' } else { 'dns-AAAA' }
        Write-Output "STAGE $Phase $name"
        $id = [byte[]]::new(2)
        $random.GetBytes($id)
        $nonce = [guid]::NewGuid().ToString('N').Substring(0, 16)
        $question = @(16) + [Text.Encoding]::ASCII.GetBytes($nonce) + @(7) +
            [Text.Encoding]::ASCII.GetBytes('issue18') + @(4,116,101,115,116,0,0,$type,0,1)
        $body = @(1,0,0,1,0,0,0,0,0,0) + $question
        $ip = $address.GetAddressBytes()
        $expected = $id + @(129,128,0,1,0,1,0,0,0,0) + $question + @(192,12,0,$type,0,1,0,0,0,10,0,$ip.Length) + $ip
        $reply = Invoke-Exchange $dns 53 ($id + $body) $false $false
        Confirm-Probe $Phase $name $body $reply $expected
    }
}

if ((Get-CimInstance Win32_ComputerSystem).Model -notlike '*VirtualBox*') { throw 'Requires a test VM' }
$up = @(Get-NetAdapter | Where-Object Status -eq Up)
if ($up.Count -ne 1 -or $up[0].ifIndex -ne $InterfaceIndex -or
    (Get-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily IPv4).Dhcp -ne 'Disabled') {
    throw 'Only the static internal adapter should be up'
}
if ((Get-Service MigaClient).Status -ne 'Running' -or (Get-ItemPropertyValue $registry Status) -notmatch ':1:0$') {
    throw 'Start the service with the tunnel stopped before testing'
}
$backup = Join-Path $install ([guid]::NewGuid().ToString('N') + '.backup')
$staged = "$backup.next"
$profileId = $null
$addresses = @()
$routes = @()
$changed = $false
Push-Location -LiteralPath $install
try {
    Write-Output 'STAGE internal network'
    $addresses += New-NetIPAddress -InterfaceIndex $InterfaceIndex -IPAddress "$local4" -PrefixLength 30 -PolicyStore ActiveStore
    $addresses += New-NetIPAddress -InterfaceIndex $InterfaceIndex -IPAddress "$local6" -PrefixLength 64 -PolicyStore ActiveStore
    Wait-Condition {
        @(Get-NetIPAddress -InterfaceIndex $InterfaceIndex -AddressState Preferred |
            Where-Object { $_.IPAddress -in @("$local4","$local6") }).Count -eq 2
    } 'Missing local addresses'
    foreach ($destination in @("$v4/32","$dns/32","$v6/128")) {
        $gateway = if ($destination.Contains(':')) { '2001:db8:18:3::1' } else { '192.0.2.129' }
        $routes += New-NetRoute -InterfaceIndex $InterfaceIndex -DestinationPrefix $destination -NextHop $gateway -PolicyStore ActiveStore
    }
    Test-Isolation
    Write-Output 'STAGE profile'
    $profileId = [IO.File]::ReadAllText($ticket).Trim() | & $client --import-profile
    if ($LASTEXITCODE -or $profileId -notmatch '^[0-9a-f]{32}$') { throw 'Profile import failed' }
    if (Test-Path -LiteralPath $config) { [IO.File]::Move($config, $backup) }
    $changed = $true
    Set-TestMode split
    Send-Control 129
    if ($ExpectUnavailable) {
        Start-Sleep -Seconds 32
        Test-Isolation
        Write-Output 'PASS no transport fallback'
    } else {
        Wait-Config split
        Test-Traffic split
        Set-TestMode full
        Send-Control 128
        Wait-Config full
        Test-Traffic full
        if ($MeasureStream) { Test-Stream }
        Write-Output 'STAGE restart'
        Restart-Service MigaClient
        Wait-Config full
        Test-Traffic restart
    }
    Send-Control 130
    Wait-Tunnel 1
    Test-Isolation
} finally {
    try {
        if ($changed) {
            try {
                if ((Get-ItemPropertyValue $registry Status) -notmatch ':1:0$') {
                    Send-Control 130
                    Wait-Tunnel 1
                }
            } finally {
                [IO.File]::Delete($config)
                if (Test-Path -LiteralPath $backup) { [IO.File]::Move($backup, $config) }
                [IO.File]::Delete($staged)
                [IO.File]::Delete("$staged.old")
            }
        }
        if ($profileId -match '^[0-9a-f]{32}$') {
            $null = & $client --remove-unreferenced-profile $profileId
            if ($LASTEXITCODE) { throw 'Profile cleanup failed' }
        }
    } finally {
        Pop-Location
        $sha.Dispose()
        $random.Dispose()
        foreach ($route in $routes) { $route | Remove-NetRoute -Confirm:$false }
        foreach ($address in $addresses) { $address | Remove-NetIPAddress -Confirm:$false }
    }
}
Write-Output 'CLEAN'
