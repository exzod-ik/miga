function Assert-MigaGuest {
    if ($PSScriptRoot -ne 'C:\Program Files\MIGA-253') { throw 'Guest scripts only' }
    if (!$script:LabReady) {
        if ((Get-CimInstance Win32_ComputerSystem).Model -notlike '*VirtualBox*' -or
            @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -or
            !(Get-NetIPAddress -InterfaceIndex 6 -IPAddress '192.0.2.130' -ErrorAction SilentlyContinue)) {
            throw 'Expected isolated guest'
        }
        $script:Cases = [IO.File]::ReadAllText("$PSScriptRoot\cases.json") | ConvertFrom-Json
        $script:LabReady = $true
    }
}

function Get-MigaCase($Name) {
    Assert-MigaGuest
    $r = $script:Cases.$Name
    if (!$r -or $r.id -cne $Name -or $r.port -notin (31001..32099)) { throw 'Unknown case' }
    $r
}

function Get-MigaMs {
    [long][math]::Floor([Diagnostics.Stopwatch]::GetTimestamp() * 1000.0 / [Diagnostics.Stopwatch]::Frequency)
}

function Set-MigaScenarioMode([ValidateSet('split','full')][string]$Mode, [bool]$Enabled=$true, [switch]$Change,[switch]$Backup,[switch]$ReplaceServer,[switch]$Rotate,[switch]$Resolver) {
    Assert-MigaGuest
    $homeDir = "$env:ProgramFiles\M.I.G.A"
    $profileId = [IO.File]::ReadAllText("$PSScriptRoot\profile").Trim()
    $server = @{protocol=2; transport='3.0'; profile_id=$profileId; redirect_domains=@('*.issue18.test')}
    $settings = @{protocol=2; routing_mode=$Mode; log_level='info'; experimental_kernel_rules=$Enabled
        dns_resolver_enabled=[bool]$Resolver; servers=@($server)}
    if ($Rotate) { $server.profile_id=[IO.File]::ReadAllText("$PSScriptRoot\rotated").Trim() }
    if ($Backup -or $ReplaceServer) {
        $other=[IO.File]::ReadAllText("$PSScriptRoot\standby").Trim()
        if ($ReplaceServer) { $server.profile_id=$other }
        else { $settings.servers+=@{protocol=2;transport='3.0';profile_id=$other;redirect_ips=@('198.51.100.221')} }
    }
    if ($Mode -eq 'full') { $settings.full_routing_profile_id=$profileId }
    else {
        $server.redirect_ips=@('192.88.99.9')
        if ($Change) { $server.redirect_ips+='192.88.99.10' }
    }
    $tmp = "$homeDir\253-$([guid]::NewGuid()).next"
    $path = "$homeDir\config.json"
    $receipt = "$homeDir\config.applied.sha256"
    try {
        [IO.File]::WriteAllText($tmp,($settings | ConvertTo-Json -Compress -Depth 6))
        $hash = (Get-FileHash $tmp).Hash
        [IO.File]::Replace($tmp,$path,"$tmp.old")
    } finally { [IO.File]::Delete($tmp); [IO.File]::Delete("$tmp.old") }
    $previous=if ([IO.File]::Exists($receipt)) { [IO.File]::ReadAllLines($receipt)[1] } else { '' }
    $null = & sc.exe control MigaClient 128
    if ($LASTEXITCODE) { throw 'Reload failed' }
    $serviceId = (Get-CimInstance Win32_Service -Filter "Name='MigaClient'").ProcessId
    $limit = (Get-MigaMs) + 30000
    do {
        Start-Sleep -Milliseconds 100
        if (![IO.File]::Exists($receipt)) { continue }
        $lines = [IO.File]::ReadAllLines($receipt)
        $status = Get-ItemPropertyValue 'HKLM:\SOFTWARE\MIGA\Tunnel' Status
        if ($lines.Count -eq 3 -and $lines[0] -eq $hash -and $lines[1] -ne $previous -and $lines[1].StartsWith("$serviceId"+':') -and
            $lines[2] -eq "routing_mode=$Mode" -and $status -match ':4:0$') { return }
    } while ((Get-MigaMs) -lt $limit)
    throw 'Missing reload receipt'
}

function New-MigaSocket([int]$Port=0) {
    Assert-MigaGuest
    $s = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]'192.0.2.130',$Port))
    $s.Client.ReceiveTimeout=700
    $s
}

function Send-MigaBytes($Socket,[byte[]]$Data,$Remote,[int]$Port) {
    if ($Socket.Send($Data,$Data.Length,$Remote,$Port) -ne $Data.Length) { throw 'Short UDP write' }
}

function New-MigaQuestion($R) {
    $data = [Collections.Generic.List[byte]]::new()
    $data.AddRange([byte[]]@(($R.ipId -shr 8),($R.ipId -band 255),1,0,0,1,0,0,0,0,0,0))
    $first=if ($R.kind -like 'translation*') { 'map' } else { 'tag' }
    $domain=if ($R.kind -like 'domain-*' -or $R.kind -eq 'dns-tunnel') { 'issue18' } else { 'lab253' }
    foreach ($label in $first,$R.id,$domain,'test') {
        $data.Add($label.Length)
        $data.AddRange([Text.Encoding]::ASCII.GetBytes($label))
    }
    $typ = if ($R.kind -eq 'domain-AAAA') { 28 } else { 1 }
    $data.AddRange([byte[]]@(0,0,$typ,0,1))
    return ,$data.ToArray()
}

function Get-MigaEvents($R) {
    $b = ([ipaddress]$R.remote).GetAddressBytes()
    [array]::Reverse($b)
    $key = [BitConverter]::ToUInt32($b,0)
    foreach ($line in Get-MigaProbeLines 'events.tsv') {
        $f=$line.Split([char]9)
        if ($f.Length -eq 4 -and $f[2] -eq "$key") {
            [pscustomobject]@{at=[long]$f[0];op=$f[1];value=[int]$f[3]}
        }
    }
}

function Start-MigaDiagnostic {
    Assert-MigaGuest
    $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','MigaDiagnostics-v1',[IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(3000)
    $bytes=[Text.Encoding]::ASCII.GetBytes('{"command":"begin","mode":"rules"}'+[char]10)
    $pipe.Write($bytes,0,$bytes.Length)
    $read=[IO.StreamReader]::new($pipe).ReadLineAsync()
    if (!$read.Wait(5000) -or !($read.Result | ConvertFrom-Json).ok) { $pipe.Dispose(); throw 'Diagnostic begin failed' }
    $script:Diagnostic=$pipe
}

function Initialize-MigaCase($Name) {
    $r=Get-MigaCase $Name
    if ($Name -in 'unsolicited-cold','unsolicited-direct') {
        $marker="$PSScriptRoot\pktmon.ready"
        if (![IO.File]::Exists($marker)) {
            $null = & "$env:SystemRoot\System32\pktmon.exe" filter add MIGA253 -t UDP -i 192.88.99.10 192.0.2.130 -p 42519
            if ($LASTEXITCODE) { throw "PktMon filter failed $LASTEXITCODE" }
            [IO.File]::WriteAllText($marker,'1')
        }
        if ($Name -eq 'unsolicited-direct') { return @{id=$Name} }
    }
    if ($Name -eq 'shared-released') {
        if (Test-Path "$PSScriptRoot\reference.txt") { throw 'Shared reference still armed' }
        $off=@(Get-MigaEvents $r | Where-Object { $_.op -eq 'fixture-off' -and $_.value -eq 7 })
        if ($off.Count -ne 1) { throw 'Missing shared reference release' }
        $until=(Get-MigaMs)+5000
        do {
            $rules=@(Get-MigaRuleSnapshot)
            if (!$rules.Count) { throw 'Missing table after release' }
            $pending=@($rules | Where-Object {
                $_.action -eq 3 -and $_.key.Length -eq 296 -and
                $_.key.Substring(112,16) -eq 'c633642dffffffff' -and $_.key.Substring(152,2) -eq '11'
            })
            if (!$pending.Count) { return @{id=$Name} }
            Start-Sleep -Milliseconds 100
        } while ((Get-MigaMs) -lt $until)
        throw 'Shared UDP rule still installed after cleanup'
    }
    if ($Name -eq 'capture-recovered') {
        Restart-Service MigaClient
        Start-Sleep -Seconds 2
    }
    $enabled=$r.kind -notin 'off','live-flow-enable','fallback-confirmed' -and
        $r.group -notin 'enable','set-failure','read-failure','mode-failure','limit','partial-install','initial-read-failure','initial-mismatch'
    $mode=if ($Name -eq 'full') { 'full' } else { 'split' }
    $resolve=$r.kind -like 'dns-internal*' -or $r.kind -like 'translation*'
    if ($resolve) { Set-MigaResolver '192.88.99.10' }
    $oldProbe=$Name -in 'server-old','server-old-live'
    if ($oldProbe) {
        $cursor=@(Get-MigaControl $r).Count
        $next=Get-MigaCase 'server-new'
    }
    Set-MigaScenarioMode $mode $enabled -Resolver:$resolve -Backup:($Name -eq 'server-backup')
    if ($r.group -in 'batch-delete-reacquire','urgent-add') {
        $limit=(Get-MigaMs)+10000
        do {
            Start-Sleep -Milliseconds 200
            $split=@(Get-MigaRuleSnapshot | Where-Object { !$_.full })
        } until ($split.Count -or (Get-MigaMs) -ge $limit)
        if (!$split.Count) { throw "Missing split capture before $Name" }
    }
    if ($r.group -eq 'full') {
        Set-MigaResolver $r.remote
        $seed=New-MigaSocket
        try { Send-MigaBytes $seed (New-MigaQuestion $r) $r.remote 53 }
        finally { $seed.Dispose() }
        Start-Sleep -Milliseconds 200
    }
    if ($Name -eq 'server-port-change') { Set-MigaScenarioMode split -Rotate }
    if ($oldProbe) {
        $live=$Name -eq 'server-old-live'
        $receipt="$env:ProgramFiles\M.I.G.A\config.applied.sha256"
        $prior=[IO.File]::ReadAllLines($receipt)
        $old=Wait-MigaControlReply $r $cursor
        $nextCursor=@(Get-MigaControl $next).Count
        $since=Get-MigaMs
        Set-MigaScenarioMode split -Backup:$live -ReplaceServer:(!$live)
        $current=[IO.File]::ReadAllLines($receipt)
        if ($live) { $cursor=@(Get-MigaControl $r).Count }
        $new=Wait-MigaControlReply $next $nextCursor
        $active=$null
        if ($live) { $active=Wait-MigaControlReply $r $cursor }
        if (!$live -and (Get-Item "$PSScriptRoot\miga_client.exe").VersionInfo.FileVersion -eq '1.4.4.0') {
            $limit=(Get-MigaMs)+10000
            do {
                Start-Sleep -Milliseconds 100
                $free=@(Read-MigaTrace $since | Where-Object { $_.key -eq $old.server -and $_.op -eq 'release' -and $_.value -eq 0 })
            } until ($free.Count -or (Get-MigaMs) -ge $limit)
            if (!$free.Count) { throw 'Old server still referenced' }
        }
        return @{id=$Name;serverChange=@{since=$since;prior=$prior;current=$current;old=$old;new=$new;active=$active}}
    }
    if ($Name -eq 'server-new') { Set-MigaScenarioMode split -ReplaceServer }
    if ($Name -in 'startup','server-first','unsolicited-cold') {
        $previousPid=(Get-CimInstance Win32_Service -Filter "Name='MigaClient'").ProcessId
        Restart-Service MigaClient
        $limit=(Get-MigaMs)+35000
        do {
            Start-Sleep -Milliseconds 150
            $status=Get-ItemPropertyValue 'HKLM:\SOFTWARE\MIGA\Tunnel' Status
        } until ($status -match ':4:0$' -or (Get-MigaMs) -gt $limit)
        if ($status -notmatch ':4:0$') { throw 'Startup failed' }
        if ($Name -eq 'unsolicited-cold') {
            $servicePid=(Get-CimInstance Win32_Service -Filter "Name='MigaClient'").ProcessId
            if (!$servicePid -or $previousPid -eq $servicePid) { throw 'No fresh service process' }
            return @{id=$Name;started=@{pid=$servicePid;previous=$previousPid;readyAt=(Get-MigaMs)}}
        }
    }
    @{id=$Name;mode=$mode;enabled=$enabled}
}

function Invoke-MigaMonitored([ValidateSet('unsolicited-cold','unsolicited-direct')][string]$Id,[guid]$TraceId) {
    Assert-MigaGuest
    $tool="$env:SystemRoot\System32\pktmon.exe"
    $file=Join-Path $PSScriptRoot ($TraceId.ToString('N')+'.etl')
    if (![IO.File]::Exists("$PSScriptRoot\pktmon.ready") -or [IO.File]::Exists($file)) { throw 'Invalid PktMon setup' }
    $null = & $tool start --capture --comp all --type all --pkt-size 160 --file-size 8 --file-name $file
    if ($LASTEXITCODE) { throw "PktMon start failed $LASTEXITCODE" }
    try {
        $sample=Invoke-MigaSingle $Id ''
    } finally {
        $null = & $tool stop
        if ($LASTEXITCODE) { throw "PktMon stop failed $LASTEXITCODE" }
    }
    if (!(Get-Item -LiteralPath $file).Length) { throw 'Empty PktMon trace' }
    $sample.observation.evidence.client.pktmon=$TraceId.ToString('N')
    $sample
}

function Set-MigaResolver($Address) {
    Assert-MigaGuest
    Set-DnsClientServerAddress -InterfaceIndex 6 -ServerAddresses @($Address)
    if ($Address -notin (Get-DnsClientServerAddress -InterfaceIndex 6 -AddressFamily IPv4).ServerAddresses) {
        throw 'Resolver not applied'
    }
}

function Read-MigaTrace([long]$Since) {
    foreach ($line in Get-MigaProbeLines 'events.tsv') {
        $f=$line.Split([char]9)
        if ($f.Length -eq 4 -and [long]$f[0] -ge $Since) {
            [pscustomobject]@{at=[long]$f[0];op=$f[1];key=[long]$f[2];value=[long]$f[3]}
        }
    }
}

function Wait-MigaReference($Key,$State) {
    $limit=(Get-MigaMs)+5000
    $ack="$script:MigaProbeRoot\reference.ack"
    do {
        try { $last=[IO.File]::ReadAllText($ack) }
        catch [IO.IOException] { $last='unavailable' }
        if ($last -ceq "$Key $State") { return }
        if ($last -ceq "$Key ERROR") { throw "Reference ERROR $Key during $State" }
        Start-Sleep -Milliseconds 80
    } while ((Get-MigaMs) -lt $limit)
    $split=@(Get-MigaRuleSnapshot | Where-Object { !$_.full }).Count
    throw "Reference timeout $Key $State, last ack $last, split rules $split"
}

function Set-MigaReference([ValidateRange(0,7)][int]$Operation,[string]$RequestId=[guid]::NewGuid().ToString('N')) {
    Assert-MigaGuest
    $path="$script:MigaProbeRoot\reference.txt"
    $tmp="$path.$([guid]::NewGuid().ToString('N'))"
    try {
        if ($Operation) {
            if ($script:Reference -or $RequestId -cnotmatch '^[a-f0-9]{32}$') { throw 'Invalid reference owner' }
            $key="$RequestId $Operation"
            [IO.File]::WriteAllText($tmp,"$key ON")
            [IO.File]::Move($tmp,$path)
            $script:Reference=$key
            Wait-MigaReference $key ON
        } else {
            $key=$script:Reference
            if (!$key -or [IO.File]::ReadAllText($path) -cne "$key ON") { throw 'Reference owner mismatch' }
            [IO.File]::WriteAllText($tmp,"$key OFF")
            [IO.File]::Replace($tmp,$path,"$tmp.old")
            Wait-MigaReference $key OFF
            if ([IO.File]::ReadAllText($path) -cne "$key OFF") { throw 'Reference changed during release' }
            [IO.File]::Delete($path)
            $script:Reference=$null
        }
    } finally { [IO.File]::Delete($tmp); [IO.File]::Delete("$tmp.old") }
}

function Get-MigaControl($R) {
    $gateway=if ($R.remote -eq '192.0.2.133') { '3221226117' } else { '3221226113' }
    $low=if ($R.remote -eq '192.0.2.133') { 26110 } else { 26010 }
    foreach ($line in Get-MigaProbeLines 'capture.tsv') {
        $f=$line.Split([char]9)
        if ($f.Length -ne 12 -or $f[3] -ne '17') { continue }
        $tx=$f[2] -eq '1'
        $ip=if ($tx) { $f[7] } else { $f[6] }
        $port=if ($tx) { [int]$f[9] } else { [int]$f[8] }
        if ($ip -eq $gateway -and (($port -ge $low -and $port -lt ($low+10)) -or
            ($R.kind -eq 'server-port-change' -and $port -ge 26210 -and $port -lt 26220))) {
            [pscustomobject]@{at=[long]$f[0];server=$ip;port=$port;outbound=$tx;ipId=[int]$f[4]}
        }
    }
}

function Wait-MigaControlReply($Case, [int]$Cursor) {
    $limit=(Get-MigaMs)+25000
    do {
        $reply=Get-MigaControl $Case | Select-Object -Skip $Cursor | Where-Object { !$_.outbound } | Select-Object -Last 1
        if ($reply) { return $reply }
        Start-Sleep -Milliseconds 250
    } while ((Get-MigaMs) -lt $limit)
    throw "No fresh control reply for $($Case.id)"
}

function Enter-MigaTransition($Kind) {
    Assert-MigaGuest
    switch ($Kind) {
        'disable' { Set-MigaScenarioMode split $false }
        'full' { Set-MigaScenarioMode full }
        'diagnostics' { Start-MigaDiagnostic }
        'dns' { Set-MigaResolver '192.88.99.10' }
        'adapter' {
            $script:Metric = Get-NetIPInterface -InterfaceIndex 6 -AddressFamily IPv4
            Set-NetIPInterface -InterfaceIndex 6 -AddressFamily IPv4 -InterfaceMetric ($script:Metric.InterfaceMetric+1) -PolicyStore ActiveStore
        }
        'server' { Set-MigaScenarioMode split -Backup }
        {$_ -in 'batch-delete-reacquire','urgent-add'} {
            $script:BatchStart=Get-MigaMs
            $operation=if ($Kind -eq 'urgent-add') { 4 } else { 3 }
            Set-MigaReference $operation
            $script:BatchEnd=Get-MigaMs
        }
        default { Set-MigaScenarioMode split }
    }
    $script:Entered=$Kind
}

function Exit-MigaTransition($Kind) {
    try {
        if ($script:Reference) { Set-MigaReference 0 }
        if ($Kind -eq 'diagnostics' -and $script:Diagnostic) { $script:Diagnostic.Dispose() }
        if ($Kind -eq 'dns') { Set-DnsClientServerAddress -InterfaceIndex 6 -ResetServerAddresses }
        if ($Kind -eq 'adapter' -and $script:Metric) {
            if ($script:Metric.AutomaticMetric -eq 'Enabled') {
                Set-NetIPInterface -InterfaceIndex 6 -AddressFamily IPv4 -AutomaticMetric Enabled -PolicyStore ActiveStore
            } else {
                Set-NetIPInterface -InterfaceIndex 6 -AddressFamily IPv4 -InterfaceMetric $script:Metric.InterfaceMetric -PolicyStore ActiveStore
            }
        }
        if ($Kind -in 'set-failure','read-failure','mode-failure','limit','partial-install','initial-read-failure','initial-mismatch','enable') {
            Set-MigaScenarioMode split $false
        }
        if ($Kind -ne 'enable') { Set-MigaScenarioMode split }
        if ($Kind -eq 'diagnostics') {
            $limit=(Get-MigaMs)+5000
            do {
                Start-Sleep -Milliseconds 75
                $split=@(Get-MigaRuleSnapshot | Where-Object { !$_.full })
            } until ($split.Count -or (Get-MigaMs) -ge $limit)
            if (!$split.Count) { throw 'Diagnostics did not restore split capture' }
        }
    } finally { $script:Entered=$null }
}

function Initialize-MigaTimers {
    Assert-MigaGuest
    Set-MigaScenarioMode split
    @{ready=$true}
}

function Close-MigaTimers {
    Assert-MigaGuest
    if (Test-Path "$script:MigaProbeRoot\reference.txt") { throw 'Unconfirmed reference cleanup' }
    @{closed=$true}
}

function Start-MigaTimer($Name,$RequestId) {
    $r=Get-MigaCase $Name
    $s=New-MigaSocket $r.port
    try {
        $shared=$Name -eq 'dns-still-shared-301s'
        if ($shared) {
            if ($r.remote -in (Get-DnsClientServerAddress -InterfaceIndex 6 -AddressFamily IPv4).ServerAddresses) {
                throw 'Shared test IP is a system resolver'
            }
            Set-MigaReference 7 $RequestId
        }
        $origin=Get-MigaMs
        if ($shared -or $r.remotePort -eq 53) { Send-MigaBytes $s (New-MigaQuestion $r) $r.remote 53 }
        else { Send-MigaBytes $s ([byte[]]@(42)) $r.remote 42522 }
        if ($r.remotePort -eq 42522 -or (Get-Item "$PSScriptRoot\miga_client.exe").VersionInfo.FileVersion -eq '1.4.4.0') {
            $op=if ($r.remotePort -eq 42522) { 'commit' } else { 'dns' }
            $bound=$origin+2400
            do {
                Start-Sleep -Milliseconds 30
                $seed=@(Get-MigaEvents $r | Where-Object { $_.at -ge $origin -and $_.op -eq $op })
            } until ($seed.Count -or (Get-MigaMs) -gt $bound)
            if ($seed.Count -ne 1) { throw "Missing or ambiguous timer origin $Name" }
            $origin=$seed[0].at
        }
        $time = "$PSScriptRoot\$Name.origin"
        [IO.File]::WriteAllText($time,"$origin")
        @{id=$Name;origin=$origin}
    } catch {
        if ($shared -and $script:Reference) { Set-MigaReference 0 }
        throw
    } finally { $s.Dispose() }
}

function Stop-MigaTimer($Name,$RequestId) {
    $null=Get-MigaCase $Name
    if ($Name -eq 'dns-still-shared-301s') {
        if ($RequestId -cnotmatch '^[a-f0-9]{32}$') { throw 'Missing shared reference owner' }
        $script:Reference="$RequestId 7"
        Set-MigaReference 0
    }
    [IO.File]::Delete("$PSScriptRoot\$Name.origin")
    @{id=$Name}
}

function Read-MigaRenewal([long]$Deadline) {
    Assert-MigaGuest
    if (!(Test-Path "$PSScriptRoot\renewal.json")) { return }
    $data = [IO.File]::ReadAllText("$PSScriptRoot\renewal.json") | ConvertFrom-Json
    if ($data.deadline -ne $Deadline) { throw 'Wrong renewal' }
    $data
}

function Prepare-MigaWindow($Name) {
    $r=Get-MigaCase $Name
    $script:Row=$r
    if ($r.group -and $r.sequence -eq 0) {
        $primary=Get-MigaCase 'server-first'
        $limit=(Get-MigaMs)+21500
        do {
            $last=@(Get-MigaControl $primary | Where-Object outbound | Select-Object -Last 1)
            if ($last.Count -and (Get-MigaMs)-$last[0].at -lt 6500) { break }
            Start-Sleep -Milliseconds 200
        } while ((Get-MigaMs) -lt $limit)
        Start-Sleep -Milliseconds 150
    }
    $script:Applied=[IO.File]::ReadAllLines("$env:ProgramFiles\M.I.G.A\config.applied.sha256")
    if ($script:Applied.Length -ne 3) { throw 'Missing initial receipt' }
    $script:Since=Get-MigaMs
    if ($Name -in 'server-old','server-old-live') {
        if (!$script:ServerChangeSince) { throw 'Missing server transition' }
        $script:Since=$script:ServerChangeSince
    }
    if ($Name -eq 'tcp-protected-udp-free') { Set-MigaReference 1 }
    if ($Name -in 'udp-protected-tcp-free','tcp-free-control') { Set-MigaReference 2 }
    if ($Name -eq 'overcapture-shared') { Set-MigaReference 6 }
    $script:Changed=$false
    $script:Seeded=$false
    $script:Parts=''
    $script:Mapped=''
    $script:Suffix=''
    $script:Timer=Test-Path "$PSScriptRoot\$Name.origin"
    if ($r.protocol -eq 6) {
        $script:ProbeStart=Get-MigaMs
        $script:Sock=[Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([ipaddress]'192.0.2.130',$r.port))
        if (!$script:Sock.ConnectAsync($r.remote,42519).Wait(4000)) { throw 'TCP connect timeout' }
        $script:Sock.ReceiveTimeout=1200
        return
    }
    if ($Name -eq 'owner-change') {
        $job=Start-Job -ArgumentList $r.port,$r.remote -ScriptBlock {
            param($Port,$Remote)
            $s=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]'192.0.2.130',$Port))
            try {
                if ($s.Send([byte[]]@(42),1,$Remote,42519) -ne 1) { throw 'Owner seed' }
                Start-Sleep -Milliseconds 150
                $PID
            } finally { $s.Dispose() }
        }
        try {
            if (!(Wait-Job $job -Timeout 10)) { throw 'Previous owner did not exit' }
            $script:PreviousPid=[int]::Parse([string](Receive-Job $job -ErrorAction Stop))
            if (!$script:PreviousPid -or $script:PreviousPid -eq $PID) { throw 'Wrong owner' }
        } finally { Remove-Job $job -Force }
    }
    $script:Sock=New-MigaSocket $r.port
    if ($Name -eq 'diagnostics') { Start-MigaDiagnostic }
    if ($r.probeDns) {
        $script:Uncached=Read-MigaRoute $r
        $script:RouteBeforeAt=Get-MigaMs
        if ($script:Uncached -ne 'DIRECT') { throw "Non-direct initial DNS route $Name" }
    }
    if ($Name -eq 'malformed-tunnel') {
        $lastTx=@(Get-MigaControl $r | Where-Object outbound | Select-Object -Last 1)
        if ($lastTx.Count -and (Get-MigaMs) - $lastTx[0].at -ge 17000) {
            $until=(Get-MigaMs)+4500
            do {
                Start-Sleep -Milliseconds 100
                $latest=@(Get-MigaControl $r | Where-Object { !$_.outbound -and $_.at -gt $lastTx[0].at+17000 })
            } until ($latest.Count -or (Get-MigaMs) -gt $until)
        }
        $control=@(Get-MigaProbeLines 'capture.tsv' | ForEach-Object {
            $f=$_.Split([char]9)
            if ($f.Count -eq 12 -and $f[2] -eq '1' -and $f[3] -eq '17' -and $f[7] -eq '3221226113' -and
                [int]$f[9] -ge 26010 -and [int]$f[9] -le 26019) { "|$($f[9])|$($f[8])" }
        })
        if (!$control.Count) { throw 'No active control tuple' }
        $script:Suffix=$control[-1]
    }
    if ($r.kind -like 'translation*') {
        $query=New-MigaSocket
        try {
            Send-MigaBytes $query (New-MigaQuestion $r) $r.remote 53
            $from=[Net.IPEndPoint]::new([ipaddress]::Any,0)
            $query.Client.ReceiveTimeout=5000
            $answer=$query.Receive([ref]$from)
            if ($answer.Length -lt 16 -or ($answer[0]*256+$answer[1]) -ne $r.ipId -or $answer[-4] -ne 198 -or
                $answer[-3] -notin 18,19) { throw 'No synthetic answer' }
            $script:Mapped=$answer[-4..-1] -join '.'
        } finally { $query.Dispose() }
        $seed=if ($Name -eq 'translation-neighbour') { New-MigaSocket } else { $script:Sock }
        Send-MigaBytes $seed ([byte[]]@(42)) $script:Mapped 42519
        $from=[Net.IPEndPoint]::new([ipaddress]::Any,0)
        $data=$seed.Receive([ref]$from)
        if ($data.Length -ne 1 -or $data[0] -ne 42 -or "$($from.Address)" -ne $script:Mapped) { throw 'Translation seed' }
        if ($Name -eq 'translation-neighbour') { $script:Other=$seed }
        if ($Name -eq 'translation-shared-release') {
            Set-MigaReference 5
        }
        $script:Seeded=$true
    }
    if ($Name -eq 'fallback-confirmed' -and (Get-Item "$PSScriptRoot\miga_client.exe").VersionInfo.FileVersion -eq '1.4.4.0') {
        $script:Fallback=Start-MigaFault 'set-failure'
        try { Set-MigaScenarioMode split }
        finally { $script:FallbackReceipt=Stop-MigaFault $script:Fallback }
    }
    if ($Name -in 'dns-system','dns-private','dns-known-123','dns-known-231','dns-old-resolver','dns-new-resolver','dns-late-resolver') {
        Set-MigaResolver $r.remote
        if ($Name -eq 'dns-old-resolver') { Set-MigaResolver '192.0.2.129' }
    }
    if ($Name -eq 'dns-bootstrap') { Set-MigaResolver $r.remote; Start-Sleep -Milliseconds 1200 }
    if (!$script:Timer -and $r.remotePort -eq 53 -and $r.kind -notin 'dns-unknown','domain-unsolicited','dns-bootstrap','dns-tunnel' -and
        !(Test-Path "$PSScriptRoot\fault.txt")) {
        $target=if ($Name -eq 'dns-internal-wrong-source') { '192.88.99.10' } else { $r.remote }
        if ($Name -eq 'dns-late-resolver') {
            $script:AtQuery=@((Get-DnsClientServerAddress -InterfaceIndex 6 -AddressFamily IPv4).ServerAddresses)
            if ($script:AtQuery.Count -ne 1 -or $script:AtQuery[0] -ne $r.remote) { throw 'Unexpected initial resolver' }
        }
        Send-MigaBytes $script:Sock (New-MigaQuestion $r) $target 53
        if ($Name -eq 'dns-late-resolver') {
            $marker=New-MigaSocket
            try {
                Send-MigaBytes $marker ([Text.Encoding]::ASCII.GetBytes("M253|$Name|before")) '10.253.0.53' 42530
                Set-MigaResolver '192.0.2.129'
                $script:SwitchedAt=Get-MigaMs
                if ($script:Sock.Available) { throw 'DNS response arrived before resolver change' }
                Send-MigaBytes $marker ([Text.Encoding]::ASCII.GetBytes("M253|$Name|after")) '10.253.0.53' 42530
            } finally { $marker.Dispose() }
        }
        if ($Name -eq 'dns-internal-disabled-port') { Start-Sleep -Milliseconds 150 }
        if ($Name -eq 'dns-internal-disabled-port') { Set-MigaScenarioMode split }
        if ($Name -in 'dns-internal-expired','domain-late') {
            $delay=if ($Name -eq 'domain-late') { 32 } else { 6 }
            Start-Sleep -Seconds $delay
            if ($Name -eq 'dns-internal-expired' -and $script:Sock.Available) {
                $from=[Net.IPEndPoint]::new([ipaddress]::Any,0)
                $expired=$script:Sock.Receive([ref]$from)
                if ($expired.Length -lt 12 -or ($expired[3] -band 15) -ne 2) { throw 'Unexpected pre-expiry delivery' }
            }
        }
        if ($Name -eq 'domain-late' -and $script:Sock.Available) { throw 'Early DNS response' }
        if ($Name -eq 'dns-retry') { Send-MigaBytes $script:Sock (New-MigaQuestion $r) $r.remote 53 }
        $script:Seeded=$true
    }
    if ($r.kind -in 'owned-direct','direct','direct-transition','flow-close','owner-change','live-flow-enable','policy-change','ownerless-direct') {
        Send-MigaBytes $script:Sock ([Text.Encoding]::ASCII.GetBytes("seed:$Name")) $r.remote 42519
        $peer=[Net.IPEndPoint]::new([ipaddress]::Any,0)
        $echo=$script:Sock.Receive([ref]$peer)
        if ([Text.Encoding]::ASCII.GetString($echo) -cne "seed:$Name") { throw 'Missing seed reply' }
        $script:Seeded=$true
        if ($Name -eq 'flow-close') {
            $script:Sock.Dispose()
            $script:Sock=New-MigaSocket $r.port
        }
        if ($Name -eq 'live-flow-enable') { Set-MigaScenarioMode split }
        if ($Name -eq 'policy-change') { Set-MigaScenarioMode split -Change }
    }
    if ($Name -eq 'udp-protected-tcp-free') {
        $script:Other=[Net.Sockets.TcpClient]::new()
        if (!$script:Other.ConnectAsync('192.88.99.10',42519).Wait(4000)) { throw 'TCP control timeout' }
    }
    if ($Name -eq 'tcp-protected-udp-free') {
        $script:Other=[Net.Sockets.TcpClient]::new()
        if (!$script:Other.ConnectAsync($r.remote,42519).Wait(4000)) { throw 'TCP seed timeout' }
    }
    $script:ProbeStart=Get-MigaMs
    Start-Sleep -Milliseconds 45
}

function Set-MigaPart($Part) {
    if ($script:Parts.Length -eq 1 -and $script:Row.kind -in 'direct-transition','protected-transition') {
        Set-MigaScenarioMode split $false
        $script:Changed=$true
    }
}

function Send-MigaId($Name,$Part) {
    $r=$script:Row
    if ($Name -cne $r.id) { throw 'Wrong prepared case' }
    $s=$script:Sock
    $inputBytes=[Text.Encoding]::ASCII.GetBytes(("M253:$Name").PadRight(96,'.'))
    $now=[long]([Diagnostics.Stopwatch]::GetTimestamp() * (1e9 / [Diagnostics.Stopwatch]::Frequency))
    $held=$Name -eq 'capture-lost' -and (Test-Path "$PSScriptRoot\fault.txt")
    if ($held) {
        Send-MigaBytes $s (New-MigaQuestion $r) $r.remote 53
        Start-Sleep -Milliseconds 250
    } elseif ($Name -eq 'dns-bootstrap') {
        [IO.File]::WriteAllText("$PSScriptRoot\bootstrap.once",'1')
        $limit=(Get-MigaMs)+4000
        do {
            Start-Sleep -Milliseconds 25
            $ready=@(Read-MigaTrace $script:ProbeStart | Where-Object op -eq 'bootstrap-result')
        } until ($ready.Count -or (Get-MigaMs) -gt $limit)
    } elseif ($Name -eq 'dns-tunnel') {
        Send-MigaBytes $s (New-MigaQuestion $r) $r.remote 53
    } elseif ($Name -eq 'outbound') {
        Send-MigaBytes $s $inputBytes $r.remote 42519
    } else {
        $ctrl=New-MigaSocket
        try { Send-MigaBytes $ctrl ([Text.Encoding]::ASCII.GetBytes("M253|$Name|$Part$script:Suffix")) '10.253.0.53' 42530 }
        finally { $ctrl.Dispose() }
    }
    if ($r.order) {
        $script:Parts+=$Part
        if ($script:Parts.Length -lt 3) { Start-Sleep -Milliseconds 75; return }
    }
    $from=[Net.IPEndPoint]::new([ipaddress]::Any,0)
    $bytes=$null
    $count=0
    if ($r.protocol -eq 6) {
        $bytes=[byte[]]::new(96)
        $n=0
        while ($n -lt 96) {
            $size=$s.GetStream().Read($bytes,$n,96-$n)
            if (!$size) { throw 'Short TCP read' }
            $n+=$size
        }
        $from=$s.Client.RemoteEndPoint
        $count=1
    } elseif (!$held -and $Name -ne 'dns-bootstrap') {
        try {
            $bytes=$s.Receive([ref]$from)
            $count=1
            while ($s.Client.Poll(10000,[Net.Sockets.SelectMode]::SelectRead)) {
                $extra=[Net.IPEndPoint]::new([ipaddress]::Any,0)
                $null=$s.Receive([ref]$extra)
                ++$count
                if ($count -gt 10) { throw 'Excess packets' }
            }
        } catch [Net.Sockets.SocketException] {
            if ($_.Exception.SocketErrorCode -ne 'TimedOut') { throw }
        }
    }
    $result=if ($count) { 'delivered' } elseif ($held) { 'held' } else { 'lost' }
    $facts=@{}
    if ($r.group) { $facts.sequence=[int]$r.sequence; $facts.transition=$r.group }
    if ($r.protocol -eq 6) { $facts.tcp=$true }
    if ($script:Changed) { $facts.changed=$true }
    $payload=''
    $valid=$false
    if ($count) {
        $payload=[Convert]::ToBase64String($bytes)
        $valid=$payload -ceq [Convert]::ToBase64String($inputBytes)
        if ($r.remotePort -eq 53) {
            $valid=$bytes.Length -ge 12 -and $bytes[0]*256+$bytes[1] -eq $r.ipId -and ($bytes[2] -band 128) -ne 0
        }
        $source=if ($script:Mapped -and $Name -ne 'translation-neighbour') { $script:Mapped } else { $r.remote }
        $valid=$valid -and $from.Port -eq $r.remotePort -and "$($from.Address)" -eq $source
    }
    $normalized=@{id=$Name;payload=$payload;source="$($from.Address)";port=$from.Port}
    $evidence=@{sender=@{id=$Name;sent=(!$held)};receiver=@{id=$Name;count=$count;normalized=$normalized}
        client=@{id=$Name;nextRoute='';blocked=$held;seed=$script:Seeded}}
    @{id=$Name;order=$script:Parts;facts=$facts;sentNs=$now;result=$result;coverage=$false
        integrity=($valid -and $count -eq 1);mandatoryBypass=$false;released=(!$held);capture='split'
        timing=@{probeMs=[long][math]::Floor($now/1e6)};evidence=$evidence}
}

function Read-MigaRoute($R) {
    $ip=if ($R.probeDns) { $R.answer } elseif ($R.remote -in '192.88.99.9','192.88.99.11') { $R.remote } else { '192.88.99.10' }
    if ($R.id -eq 'full' -or ($R.group -eq 'full' -and $script:Entered)) { $ip='192.88.99.9' }
    $v6=$ip.Contains(':')
    $probe=if ($v6) { [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]'2001:db8:18:3::2',0)) } else { New-MigaSocket }
    $probe.Client.ReceiveTimeout=1800
    try {
        $query="route:$($R.id)"
        Send-MigaBytes $probe ([Text.Encoding]::ASCII.GetBytes($query)) $ip 42521
        $peer=[Net.IPEndPoint]::new([ipaddress]::Any,0)
        if ($v6) { $peer=[Net.IPEndPoint]::new([ipaddress]::IPv6Any,0) }
        $reply=[Text.Encoding]::ASCII.GetString($probe.Receive([ref]$peer))
        $label,$echo=$reply.Split('|')
        if ("$($peer.Address)" -ne $ip -or $peer.Port -ne 42521 -or $echo -cne $query -or $label -notin 'DIRECT','TUNNEL:1') { throw 'Wrong route echo' }
        $label
    } finally { $probe.Dispose() }
}

function Complete-MigaTimer($Observation) {
    $r=$script:Row
    $origin=[long][IO.File]::ReadAllText("$PSScriptRoot\$($r.id).origin")
    $t=$Observation.timing
    if ($r.id -eq 'dns-renew-299s') {
        $renewed=Get-MigaMs
        Send-MigaBytes $script:Sock (New-MigaQuestion $r) $r.remote 53
        $deadline=$origin+301000
        $left=$deadline-(Get-MigaMs)
        while ($left -gt 0) {
            Start-Sleep -Milliseconds $left
            $left=$deadline-(Get-MigaMs)
        }
        $checked=Get-MigaMs
        $rules=@(Get-MigaRuleSnapshot)
    }
    $events=@(Get-MigaEvents $r | Where-Object { $_.at -ge $origin })
    if ($r.id -in 'dns-release-300s','dns-still-shared-301s' -and @($events | Where-Object op -eq 'dns').Count) {
        while ((Get-MigaMs) -lt $origin+302000 -and !@($events | Where-Object op -eq 'release').Count) {
            Start-Sleep -Milliseconds 40
            $events=@(Get-MigaEvents $r | Where-Object { $_.at -ge $origin })
        }
    }
    $Observation.evidence.client.events=$events
    if ($r.id -like 'flow-*') {
        $flow=@($events | Where-Object { $_.value -eq $r.port -and $_.op -eq 'commit' })
        $expired=@($events | Where-Object { $_.value -eq $r.port -and $_.op -eq 'erase' })
        $arrivals=@($events | Where-Object { $_.op -eq 'arrived' -and $_.value -eq $r.ipId })
        if ($flow.Count -eq 1 -and $expired.Count -le 1 -and $arrivals.Count -le 1) {
            if ($arrivals.Count) {
                $t.order=if ($expired.Count -and [array]::IndexOf($events,$expired[0]) -lt [array]::IndexOf($events,$arrivals[0])) { 'timer-first' } else { 'packet-first' }
            } elseif ($expired.Count -and $expired[0].at -le $t.probeMs) { $t.order='timer-first' }
            $Observation.coverage=[bool]$t.order
        }
        return
    }
    $dns=@($events | Where-Object op -eq 'dns')
    $drops=@($events | Where-Object op -eq 'release')
    $ends=@($events | Where-Object op -eq 'expired')
    $Observation.coverage=$script:Timer
    if ($r.id -eq 'dns-renew-299s') {
        $renewal=@{deadline=$deadline;checkedMs=$checked;reinstalled=($drops.Count -gt 0)
            stillProtected=($dns.Count -eq 2 -and $ends.Count -eq 0 -and $dns[1].at -lt ($origin+300000) -and
                $renewed -lt ($origin+300000) -and $rules.Count -gt 0)}
        $Observation.evidence.client.renewal=$renewal
        [IO.File]::WriteAllText("$PSScriptRoot\renewal.json",($renewal | ConvertTo-Json -Compress))
    } else {
        $t.releasedReference=$ends.Count -eq 1 -and $drops.Count -and $drops[-1].at -ge $ends[0].at
        if ($drops.Count) { $t.releaseMs=$drops[-1].at }
        $t.otherReference=$t.releasedReference -and $drops[-1].value -gt 0
    }
}

function Complete-MigaObservation($Observation,$Windows) {
    $r=$script:Row
    $item=$Observation
    $client=$item.evidence.client
    $client.schema=2
    if ($script:Applied) {
        $client.initialReceipt=$script:Applied
        if (!$client.blocked) {
            $client.finalReceipt=[IO.File]::ReadAllLines("$env:ProgramFiles\M.I.G.A\config.applied.sha256")
        }
    }
    $client.pid=$PID
    $client.probeStart=$script:ProbeStart
    $client.observedAt=Get-MigaMs
    if ($r.group -in 'urgent-add','batch-delete-reacquire' -and $script:Entered) {
        $client.trace=@(Read-MigaTrace $script:BatchStart)
    } elseif (!$r.group) {
        $client.trace=@(Read-MigaTrace $script:Since)
    }
    if ($r.id -in 'dns-still-shared-301s','shared-released') {
        $client.shared=@(Get-MigaEvents $r)
    }
    if ($r.kind -like 'server-*' -or $r.kind -in 'startup','tunnel','malformed-tunnel') {
        $client.control=@(Get-MigaControl $r | Select-Object -Last 32)
    }
    if ($r.kind -in 'dns-old-resolver','dns-new-resolver','dns-late-resolver','dns-private','dns-system','dns-unknown') {
        $client.resolvers=@((Get-DnsClientServerAddress -InterfaceIndex 6 -AddressFamily IPv4).ServerAddresses)
    }
    if ($r.probeDns) {
        $client.target=$r.answer
        $client.preparedAt=$script:Since
        $client.routeBeforeAt=$script:RouteBeforeAt
        $item.uncachedRoute=$script:Uncached
        if ($r.kind -eq 'dns-late-resolver') {
            $client.atQuery=$script:AtQuery
            $client.switchedAt=$script:SwitchedAt
        }
    }
    if ($r.kind -eq 'owner-change') { $client.previousPid=$script:PreviousPid }
    try {
        if ($client.blocked) {
            $client.nextRoute='NONE'
            $item.integrity=$item.coverage=([bool]@(Get-MigaProbeLines 'hits.tsv' | Where-Object { $_.EndsWith('capture-lost') }).Count)
            return
        }
        $full=$Windows.Count -gt 0
        foreach ($win in $Windows) {
            if (!$win.before.Count -or !$win.after.Count) { $full=$false }
            foreach ($rule in @($win.before)+@($win.after)) { if (!$rule.full) { $full=$false } }
        }
        if ($full) { $item.capture='full' }
        if ($script:Timer) { Complete-MigaTimer $item }
        if ($r.kind -like 'domain-*') { Start-Sleep -Milliseconds 100 }
        $client.nextRoute=Read-MigaRoute $r
        $client.routeAt=Get-MigaMs
        if ($r.group) {
            $inside=$r.sequence -ge 16 -and $r.sequence -lt 48
            $client.active=$script:Entered
            $item.coverage=($inside -eq ($script:Entered -eq $r.group))
        } elseif (!$script:Timer) {
            $item.coverage=$item.integrity -and [bool]$client.nextRoute
        }
        if ($r.kind -in 'tcp-protected-udp-free','udp-protected-tcp-free') {
            $client.tcpPeer=$script:Other.Client.RemoteEndPoint.ToString()
            $client.tcpPort=$script:Other.Client.LocalEndPoint.Port
        }
        if ($script:Mapped) {
            $client.synthetic=$script:Mapped
            $item.coverage=$script:Seeded -and $item.integrity
        }
        if ($r.kind -eq 'owned-direct') { $item.facts.direct=$script:Seeded -and $client.nextRoute -eq 'DIRECT' }
        if ($r.kind -eq 'direct-transition') { $item.facts.ordinaryDirect=$client.nextRoute -eq 'DIRECT' }
        if ($r.kind -eq 'dns-unknown') {
            $item.facts.unknown=(!$script:Seeded -and $r.remote -notin $client.resolvers)
            $item.facts.requestWithin300s=[bool]@(Get-MigaEvents $r | Where-Object { $_.op -eq 'dns' -and $_.at -ge $script:ProbeStart-300000 }).Count
            $item.facts.sourcePort=$item.evidence.receiver.normalized.port
        }
        if ($r.kind -eq 'fallback-confirmed') {
            $item.facts.fallback=$full
            $client.fallback=$script:FallbackReceipt
        }
        if ($r.kind -eq 'overcapture-shared') {
            $client.events=@(Get-MigaEvents $r)
            $item.facts.extra=[bool]@($client.events | Where-Object { $_.op -eq 'require' -and $_.value -gt 1 }).Count
            if ($item.facts.extra -and !$full) { $item.capture='extra'; $item.coverage=$true }
        }
    } finally {
        $script:Sock.Dispose()
        if ($r.group -eq 'full' -and $r.sequence -eq 63) { Set-DnsClientServerAddress -InterfaceIndex 6 -ResetServerAddresses }
        if ($script:Other) { $script:Other.Dispose(); $script:Other=$null }
        if ($r.id -eq 'diagnostics') { $script:Diagnostic.Dispose() }
        if ($r.kind -like 'translation*' -or $r.kind -like 'dns-internal*' -or $r.kind -in 'dns-bootstrap','dns-system','dns-private','dns-known','dns-old-resolver','dns-new-resolver','dns-late-resolver') {
            Set-DnsClientServerAddress -InterfaceIndex 6 -ResetServerAddresses
        }
        if ($script:Changed -or $r.kind -like 'translation*' -or $r.kind -like 'dns-internal*' -or $r.id -in 'full','off','policy-change','fallback-confirmed') { Set-MigaScenarioMode split }
    }
}