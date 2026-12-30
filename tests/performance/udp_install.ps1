param([Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$Hash,
      [Parameter(Mandatory)][ValidateSet('1.4.3.0','1.4.4.0')][string]$Version)
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).Model -notlike '*VirtualBox*' -or
    $PSScriptRoot -ne 'C:\Program Files\MIGA-253') { throw 'Guest required' }
$up = @(Get-NetAdapter | Where-Object Status -eq Up)
if ($up.Count -ne 1 -or $up[0].ifIndex -ne 6 -or
    @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex 6 -ErrorAction SilentlyContinue).Count) {
    throw 'Unexpected network'
}
Set-Location -LiteralPath $PSScriptRoot
$install = Join-Path $env:ProgramFiles 'M.I.G.A'
if ((Get-FileHash .\miga_client.exe).Hash -ne $Hash -or
    (Get-Item .\miga_client.exe).VersionInfo.FileVersion -ne $Version) { throw 'Wrong build' }
Stop-Service MigaClient
if (!(Test-Path HKLM:\SYSTEM\CurrentControlSet\Services\ndisrd)) {
    $msi = Join-Path $PSScriptRoot 'Windows.Packet.Filter.3.6.2.1.x64.msi'
    $proc = Start-Process msiexec.exe -ArgumentList ('/i "'+$msi+'" /qn /norestart') -Wait -WindowStyle Hidden -PassThru
    if ($proc.ExitCode -notin 0,3010) { throw "Driver MSI $($proc.ExitCode)" }
}
$driver = Get-Item "$env:windir\System32\drivers\ndisrd.sys"
"DRIVER $($driver.VersionInfo.FileVersion) $((Get-FileHash $driver.FullName).Hash)"
foreach ($name in 'WinDivert.dll','WinDivert64.sys','miga_client.exe') {
    Copy-Item -LiteralPath $name -Destination "$install\$name" -Force
    if ((Get-FileHash $name).Hash -ne (Get-FileHash "$install\$name").Hash) { throw 'Copy failed' }
}
Start-Service MigaClient
New-NetFirewallRule -DisplayName 'MIGA 253 UDP probes' -InterfaceAlias $up[0].Name -Direction Inbound -Action Allow -Protocol UDP -LocalPort '31001-32099' -RemoteAddress '192.0.2.129','192.0.2.133','10.253.0.53','192.88.99.9','192.88.99.10','192.88.99.11','198.51.100.0/24' | Out-Null
& "$PSScriptRoot\guest.ps1" -Index 6 -Hash $Hash -Case init -Transport '3.0'
New-NetIPAddress -InterfaceIndex 6 -IPAddress '192.0.2.134' -PrefixLength 30 -PolicyStore ActiveStore | Out-Null
$reserveId = [IO.File]::ReadAllText("$PSScriptRoot\reserve").Trim() | & "$install\miga_client.exe" --import-profile
if ($LASTEXITCODE -or $reserveId -notmatch '^[0-9a-f]{32}$') { throw 'Standby import failed' }
[IO.File]::Delete("$PSScriptRoot\reserve")
[IO.File]::WriteAllText("$PSScriptRoot\standby",$reserveId)
$altId = [IO.File]::ReadAllText("$PSScriptRoot\alternate").Trim() | & "$install\miga_client.exe" --import-profile
if ($LASTEXITCODE -or $altId -notmatch '^[0-9a-f]{32}$') { throw 'Alternate import failed' }
[IO.File]::Delete("$PSScriptRoot\alternate")
[IO.File]::WriteAllText("$PSScriptRoot\rotated",$altId)
New-NetIPAddress -InterfaceIndex 6 -IPAddress '2001:db8:18:3::2' -PrefixLength 64 -PolicyStore ActiveStore | Out-Null
New-NetRoute -InterfaceIndex 6 -DestinationPrefix '2001:db8:18:2::9/128' -NextHop '2001:db8:18:3::1' -PolicyStore ActiveStore | Out-Null
foreach ($dest in '198.18.0.0/15','198.51.100.0/24','10.253.0.53/32','192.88.99.0/24') {
    New-NetRoute -InterfaceIndex 6 -DestinationPrefix $dest -NextHop '192.0.2.129' -PolicyStore ActiveStore | Out-Null
}
. "$PSScriptRoot\scenarios.ps1"
Set-MigaScenarioMode 'split'
