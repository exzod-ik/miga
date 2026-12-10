#requires -Version 5.1
#requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string]$Msi,
    [Parameter(Mandatory)][string]$Invitation,
    [Parameter(Mandatory)][string]$EchoAddress,
    [Parameter(Mandatory)][ValidateRange(1, 65535)][int]$EchoPort,
    [Parameter(Mandatory)][string]$Workspace,
    [string]$DnsName
)

$ErrorActionPreference = 'Stop'
$msiPath = (Resolve-Path -LiteralPath $Msi).Path
$invitationPath = (Resolve-Path -LiteralPath $Invitation).Path
$echoIp = [Net.IPAddress]::Parse($EchoAddress)
if ($echoIp.AddressFamily -ne 'InterNetwork') { throw 'The echo endpoint must be IPv4.' }
$work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Workspace)
if (Test-Path -LiteralPath $work) { throw 'The test workspace must be a new directory.' }
if ((Get-Service -Name MigaClient -ErrorAction SilentlyContinue) -or
    (Get-Process -Name miga_client -ErrorAction SilentlyContinue)) {
    throw 'The disposable Windows VM must start without an installed service or running MIGA client.'
}
$installPath = Join-Path $work 'install'
$configPath = Join-Path $installPath 'config.json'
$receiptPath = Join-Path $installPath 'config.applied.sha256'
$client = Join-Path $installPath 'miga_client.exe'

function Invoke-Program([string]$Executable, [string]$Arguments, [string]$InputLine, [int]$Timeout = 30) {
    $info = [Diagnostics.ProcessStartInfo]::new($Executable)
    $info.UseShellExecute = $false
    $info.WorkingDirectory = $work
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.Arguments = $Arguments
    $process = [Diagnostics.Process]::Start($info)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if ($InputLine) { $process.StandardInput.WriteLine($InputLine) }
        $process.StandardInput.Close()
        if (!$process.WaitForExit($Timeout * 1000)) {
            $process.Kill()
            $process.WaitForExit()
            throw "Process timed out: $(Split-Path -Leaf $Executable)"
        }
        $null = $errors.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) { throw "$(Split-Path -Leaf $Executable) exited with code $($process.ExitCode)." }
        $output.GetAwaiter().GetResult().Trim()
    } finally {
        $process.Dispose()
    }
}

function Test-TcpEcho([string]$Destination) {
    $request = [Text.Encoding]::ASCII.GetBytes([guid]::NewGuid().ToString('N') * 128)
    $socket = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    try {
        $task = $socket.ConnectAsync($Destination, $EchoPort)
        if (!$task.Wait(1600)) { return $false }
        $stream = $socket.GetStream()
        $stream.ReadTimeout = 2000
        $stream.Write($request, 0, $request.Length)
        $reply = [byte[]]::new($request.Length)
        $received = 0
        while ($received -lt $reply.Length) {
            $count = $stream.Read($reply, $received, $reply.Length - $received)
            if ($count -eq 0) { return $false }
            $received += $count
        }
        return [Convert]::ToBase64String($reply) -ceq [Convert]::ToBase64String($request)
    } catch {
        return $false
    } finally {
        $socket.Dispose()
    }
}

function Test-UdpEcho {
    $request = [Text.Encoding]::ASCII.GetBytes([guid]::NewGuid().ToString('N'))
    $socket = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    try {
        $socket.Client.ReceiveTimeout = 1600
        $socket.Connect($echoIp, $EchoPort)
        $null = $socket.Send($request, $request.Length)
        $sender = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $reply = $socket.Receive([ref]$sender)
        return [Convert]::ToBase64String($reply) -ceq [Convert]::ToBase64String($request)
    } catch {
        return $false
    } finally {
        $socket.Dispose()
    }
}

function Wait-Miga([scriptblock]$Condition, [string]$Failure) {
    $timeout = [Diagnostics.Stopwatch]::StartNew()
    while ($timeout.Elapsed.TotalSeconds -lt 50) {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 250
    }
    throw $Failure
}

function Write-ClientConfig([string]$Mode, [string]$Profile) {
    $server = @{ protocol = 2; profile_id = $Profile; redirect_ips = @($EchoAddress) }
    $settings = @{ protocol = 2; log_level = 'info'; routing_mode = $Mode; servers = @($server) }
    if ($Mode -eq 'full') { $settings.full_routing_profile_id = $Profile }
    [IO.File]::WriteAllText("$configPath.next", ($settings | ConvertTo-Json -Depth 5 -Compress))
    if (Test-Path -LiteralPath $configPath) {
        [IO.File]::Replace("$configPath.next", $configPath, "$configPath.previous")
        Remove-Item -LiteralPath "$configPath.previous"
    }
    else { [IO.File]::Move("$configPath.next", $configPath) }
    (Get-FileHash -LiteralPath $configPath -Algorithm SHA256).Hash
}

function Wait-AppliedConfig([string]$Hash, [string]$Mode) {
    Wait-Miga {
        if (!(Test-Path -LiteralPath $receiptPath)) { return $false }
        try {
            $receipt = [IO.File]::ReadAllLines($receiptPath)
        } catch [IO.IOException] {
            return $false
        }
        $receipt.Length -eq 3 -and $receipt[0] -eq $Hash -and $receipt[2] -eq "routing_mode=$Mode"
    } "The Windows service did not apply the $Mode configuration."
}

if ((Test-TcpEcho $EchoAddress) -or (Test-UdpEcho)) { throw 'The echo fixture is directly reachable without MIGA.' }
New-Item -ItemType Directory -Path $work | Out-Null
$profile = $null
$installed = $false
$started = $false
try {
    $null = Invoke-Program 'msiexec.exe' ('/i "{0}" /qn /norestart INSTALLFOLDER="{1}"' -f $msiPath, $installPath) '' 180
    $installed = $true
    if (!(Get-Service -Name MigaClient -ErrorAction SilentlyContinue) -or !(Test-Path -LiteralPath $client)) {
        throw 'The Windows package did not install its executable and service.'
    }
    if (!(Test-Path -LiteralPath (Join-Path $installPath 'MIGA.exe'))) { throw 'Windows Agent is missing from the installed package.' }
    Write-Output 'PASS Windows MSI, Agent payload and service registration'

    $secret = [IO.File]::ReadAllText($invitationPath).Trim()
    $profile = Invoke-Program $client '--import-profile' $secret
    if ($profile -notmatch '^[0-9a-f]{32}$') { throw 'The DPAPI profile import did not return a profile ID.' }
    $again = Invoke-Program $client '--import-profile' "$secret`n$profile"
    if ($again -cne $profile -or (Invoke-Program $client "--export-profile $profile" '') -cne $secret) {
        throw 'Windows DPAPI profile reimport or export changed the invitation.'
    }
    $secret = $null

    $hash = Write-ClientConfig 'split' $profile
    Start-Service -Name MigaClient
    $started = $true
    Wait-AppliedConfig $hash 'split'
    Wait-Miga { (Test-TcpEcho $EchoAddress) -and (Test-UdpEcho) } 'Split routing did not deliver TCP and UDP.'
    if ($DnsName) {
        Wait-Miga { (Test-TcpEcho $DnsName) } 'The test DNS name did not deliver TCP through the tunnel.'
    }
    Write-Output 'PASS Windows DPAPI profile and split TCP/UDP through WinDivert'

    $hash = Write-ClientConfig 'full' $profile
    $null = Invoke-Program 'sc.exe' 'control MigaClient 128' ''
    Wait-AppliedConfig $hash 'full'
    Wait-Miga { (Test-TcpEcho $EchoAddress) -and (Test-UdpEcho) } 'Full routing did not deliver TCP and UDP.'
    Write-Output 'PASS Windows hot reload and full TCP/UDP through WinDivert'

    Restart-Service -Name MigaClient
    Wait-AppliedConfig $hash 'full'
    Wait-Miga { (Test-TcpEcho $EchoAddress) -and (Test-UdpEcho) } 'Windows did not reconnect after service restart.'
    Stop-Service -Name MigaClient
    (Get-Service MigaClient).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    $started = $false
    if ((Test-TcpEcho $EchoAddress) -or (Test-UdpEcho)) { throw 'The isolated echo endpoint is still reachable after stop.' }
    Write-Output 'PASS Windows restart, reconnect and stop'
} finally {
    try {
        if ($started) {
            Stop-Service -Name MigaClient
            (Get-Service MigaClient).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
        }
        if ($profile -match '^[0-9a-f]{32}$' -and (Test-Path -LiteralPath $client)) {
            $null = Invoke-Program $client "--remove-unreferenced-profile $profile" ''
        }
    } finally {
        if ($installed -or (Get-Service -Name MigaClient -ErrorAction SilentlyContinue)) {
            $null = Invoke-Program 'msiexec.exe' ('/x "{0}" /qn /norestart' -f $msiPath) '' 180
            if (Get-Service -Name MigaClient -ErrorAction SilentlyContinue) { throw 'MSI uninstall left the Windows service registered.' }
            Write-Output 'PASS Windows MSI uninstall'
        }
    }
}
