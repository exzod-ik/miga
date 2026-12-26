param([Parameter(Mandatory)][string]$Peer4, [Parameter(Mandatory)][string]$Peer6)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Invoke-EchoCheck([string]$Target, [string]$Protocol, [bool]$Deny) {
    $address = [Net.IPAddress]::Parse($Target)
    $kind = if ($Protocol -eq 'Tcp') { 'Stream' } else { 'Dgram' }
    $socket = [Net.Sockets.Socket]::new($address.AddressFamily, $kind, $Protocol)
    try {
        $socket.ReceiveTimeout = 1200
        $socket.SendTimeout = 1200
        $connect = $socket.BeginConnect($address, 39011, $null, $null)
        if (!$connect.AsyncWaitHandle.WaitOne(1500)) { throw 'connect timeout' }
        $socket.EndConnect($connect)
        $payload = [Guid]::NewGuid().ToByteArray()
        if ($socket.Send($payload) -ne 16) { throw 'send' }
        $buffer = [byte[]]::new(64)
        if ($Deny) {
            if ($socket.Poll(600000, 'SelectRead')) { throw 'unexpected direct response' }
            "PASS blocked $Protocol $Target"
            return
        }
        $offset = 0
        while ($offset -lt 16) {
            $read = $socket.Receive($buffer, $offset, 64 - $offset, 'None')
            if (!$read -or ($Protocol -eq 'Udp' -and $read -ne 16)) { throw 'length' }
            $offset += $read
        }
        if ($offset -ne 16 -or [BitConverter]::ToString($buffer,0,16) -ne [BitConverter]::ToString($payload)) { throw 'payload' }
        Start-Sleep -Milliseconds 250
        if ($socket.Available) { throw 'duplicate' }
        "PASS $Protocol $Target"
    } finally {
        $socket.Dispose()
    }
}

foreach ($mode in '--isolated-vm', '--deny-vm') {
    $output = Join-Path $env:TEMP ([IO.Path]::GetRandomFileName())
    $process = Start-Process -WindowStyle Hidden .\WinpkFilterVm.exe -ArgumentList $mode -PassThru -RedirectStandardOutput $output
    try {
        $limit = [DateTime]::UtcNow.AddSeconds(5)
        while (!(Select-String -Path $output -Pattern '^(READY|DENY)$' -Quiet)) {
            if ($process.HasExited -or [DateTime]::UtcNow -ge $limit) { throw "startup failed $mode" }
            Start-Sleep -Milliseconds 100
        }
        foreach ($ip in $Peer4,$Peer6) {
            if ($mode -eq '--isolated-vm') { Invoke-EchoCheck $ip Tcp $false }
            Invoke-EchoCheck $ip Udp ($mode -eq '--deny-vm')
        }
        $process.WaitForExit()
        $lines = Get-Content $output
        if ($mode -eq '--deny-vm') {
            if ($lines -notcontains 'blocked=2') { throw 'denial count' }
        } else {
            if ($lines -notcontains 'PASS') { throw 'runtime stopped or cleanup failed' }
            foreach ($protocol in 6,17) {
                foreach ($direction in 0,1) {
                    $packets = $lines -match "packet_received protocol=$protocol .*:39011 .*outbound=$direction "
                    if ($protocol -eq 6) { $packets = $packets -match 'tcp_flags=24 ' }
                    if (@($packets -match '[0-9]+\.[0-9]+\.[0-9]+\.').Count -ne 1 -or
                        @($packets -match 'local=\[').Count -ne 1) { throw "capture count $protocol/$direction" }
                }
            }
        }
    } finally {
        if (!$process.HasExited) { $process.WaitForExit() }
        Remove-Item -LiteralPath $output
    }
}
'PASS WinpkFilter Split'
