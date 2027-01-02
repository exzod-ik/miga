[CmdletBinding()]
param([switch]$SelfTest)

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Запустите 64-разрядный PowerShell.' }
$start = Get-Date
$root = Join-Path $PSScriptRoot '..\..\Artifacts\MIGA-3'
$tag = if ($SelfTest) { 'test' } else { 'vpn' }
$dir = (New-Item -ItemType Directory -Path (Join-Path $root "$tag-$($start.ToString('yyyyMMdd-HHmmss-fff'))")).FullName
$timeline = Join-Path $dir 'timeline.jsonl'
Write-Host "Каталог сбора $dir"
if (-not ('MigaVpnInterfaces' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Collections.Generic;
public static class MigaVpnInterfaces {
    [StructLayout(LayoutKind.Sequential)]
    struct Row {
        public uint length, index;
        public IntPtr next, name, unicast, anycast, multicast, dns, suffix, description, friendly;
        public ulong mac;
        public uint macLength, flags, mtu, type, status, index6;
    }
    [DllImport("iphlpapi.dll")]
    static extern uint GetAdaptersAddresses(uint family, uint flags, IntPtr reserved, IntPtr buffer, ref uint size);
    public static object[] Read() {
        uint size = 16384;
        for (int attempt = 0; attempt < 4; ++attempt) {
            IntPtr buffer = Marshal.AllocHGlobal(checked((int)size));
            try {
                uint rc = GetAdaptersAddresses(0, 0, IntPtr.Zero, buffer, ref size);
                if (rc == 111) continue;
                if (rc != 0) throw new System.ComponentModel.Win32Exception((int)rc);
                var result = new List<object>();
                var groups = new List<ulong>();
                Row row;
                for (IntPtr p = buffer; p != IntPtr.Zero; p = row.next) {
                    row = (Row)Marshal.PtrToStructure(p, typeof(Row));
                    if (row.status != 1 || row.type == 24 || row.unicast == IntPtr.Zero) continue;
                    ulong key = row.mac & 0xffffffffffffUL;
                    if (!groups.Contains(key)) groups.Add(key);
                    result.Add(new {
                        index = row.index, index6 = row.index6, type = row.type, mtu = row.mtu,
                        macBytes = row.macLength, macGroup = row.macLength == 6 ? groups.IndexOf(key)+1 : 0,
                        invalidForCapture = row.macLength != 6 || row.index == 0
                    });
                }
                return result.ToArray();
            } finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new InvalidOperationException();
    }
}
'@
}
$state = [hashtable]::Synchronized(@{stop=$false; ready=$false; failed=$false; phase='before'; count=0; last=''; invalid=$false})
$watch = [PowerShell]::Create()
[void]$watch.AddScript({
    param($state,$timeline)
    $ErrorActionPreference = 'Stop'
    $writer = [IO.StreamWriter]::new($timeline,$false,[Text.UTF8Encoding]::new($false))
    $writer.AutoFlush = $true
    try {
        $prev = ''
        while (!$state.stop) {
            $now = [datetime]::UtcNow
            $phase = $state.phase
            $status = 'Unavailable'
            try {
                $raw = Get-ItemPropertyValue HKLM:\SOFTWARE\MIGA\Tunnel Status
                if ($raw -cmatch '^(\d+):\d+:([1-4]):\d+(?::(Missing|Conflict|Incompatible|SetupFailed|ReaderStopped|Lost|WaitingNetwork))?$') {
                    $clientId = [int]$Matches[1]
                    $running = $Matches[2] -eq '4'
                    $capture = $Matches[3]
                    if ((Get-Process -Id $clientId).ProcessName -eq 'miga_client') {
                        $status = $raw
                        if ($running -and $capture -eq 'SetupFailed') { $state.failed = $true }
                    }
                }
            } catch {}
            try {
                $rows = [MigaVpnInterfaces]::Read()
                foreach ($row in $rows) { if ($row.invalidForCapture) { $state.invalid = $true } }
            } catch { $rows = 'Unavailable' }
            $data = [ordered]@{phase=$phase;status=$status;interfaces=$rows}
            $key = ConvertTo-Json -InputObject $data -Depth 5 -Compress
            if ($key -ne $prev -or $state.count % 10 -eq 0) {
                $data.utc = $now.ToString('o')
                $writer.WriteLine((ConvertTo-Json -InputObject $data -Depth 5 -Compress))
                $prev = $key
            }
            $state.count++
            $state.last = $status
            $state.ready = $true
            Start-Sleep -Milliseconds 200
        }
    } finally { $writer.Dispose() }
}).AddArgument($state).AddArgument($timeline)
function Save-MigaVpnSnapshot([string]$Phase) {
    $record = [ordered]@{utc=[datetime]::UtcNow.ToString('o');status=$state.last}
    try {
        $record.routes = @(Get-NetRoute -PolicyStore ActiveStore | Group-Object InterfaceIndex,AddressFamily | ForEach-Object {
            $r = $_.Group[0]
            [ordered]@{index=$r.InterfaceIndex;family=[int]$r.AddressFamily;count=$_.Count
                defaultMetrics=@($_.Group | Where-Object DestinationPrefix -in '0.0.0.0/0','::/0' | ForEach-Object {$_.RouteMetric + $_.InterfaceMetric})
                halfRoutes=@($_.Group | Where-Object DestinationPrefix -Match '/1$').Count}
        })
    } catch { $record.routes = 'Unavailable' }
    try {
        $record.bindings = @(Get-NetAdapter -IncludeHidden | Where-Object Status -eq Up | ForEach-Object {
            $adapter = $_
            $filters = @($adapter | Get-NetAdapterBinding -AllBindings | Where-Object ComponentID -Match 'ndisrd|winpkfilter')
            [ordered]@{index=$adapter.ifIndex;physical=$adapter.HardwareInterface;ndisrdEnabled=@($filters | ForEach-Object Enabled)}
        })
    } catch { $record.bindings = 'Unavailable' }
    try {
        $record.drivers = @(Get-CimInstance Win32_SystemDriver -Filter "Name='ndisrd' OR Name LIKE 'WinDivert%'" | Select-Object Name,State,StartMode)
    } catch { $record.drivers = 'Unavailable' }
    $record | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $dir "$Phase.json") -Encoding UTF8
}
$job = $watch.BeginInvoke()
try {
    while (!$state.ready -and !$job.IsCompleted) { Start-Sleep -Milliseconds 100 }
    if (!$state.ready -or $state.last -notmatch '^\d+:\d+:4:0$') {
        throw "Для старта нужен работающий туннель MIGA без ошибки. Статус $($state.last)"
    }
    Save-MigaVpnSnapshot before
    $state.phase = 'connecting'
    if (!$SelfTest) { [void](Read-Host 'Подключите рабочий VPN. После подключения или ошибки MIGA нажмите Enter') }
    $state.phase = 'connected'
    Start-Sleep -Milliseconds 600
    Save-MigaVpnSnapshot connected
    Write-Host "Статус MIGA $($state.last)"
    $state.phase = 'disconnecting'
    if (!$SelfTest) { [void](Read-Host 'Отключите рабочий VPN. После отключения нажмите Enter') }
    $state.phase = 'after'
    Write-Host 'Проверяю восстановление перехвата...'
    if ($SelfTest) { Start-Sleep -Seconds 1 } else { Start-Sleep -Seconds 15 }
    Save-MigaVpnSnapshot after
} finally {
    $state.stop = $true
    try { $watch.EndInvoke($job) } finally { $watch.Dispose() }
}
$end = Get-Date
$summary = [ordered]@{
    selfTest=[bool]$SelfTest;startUtc=$start.ToUniversalTime().ToString('o');endUtc=$end.ToUniversalTime().ToString('o')
    windows=[Environment]::OSVersion.Version.ToString();samples=$state.count;setupFailed=$state.failed
    invalidInterfaceSeen=$state.invalid;finalStatus=$state.last
}
try {
    $exe = Join-Path $env:ProgramFiles 'M.I.G.A\miga_client.exe'
    $summary.clientVersion = (Get-Item $exe).VersionInfo.FileVersion
    $summary.clientHash = (Get-FileHash $exe).Hash
    $log = Join-Path (Split-Path $exe) session.log
    $summary.logLevels = @(Get-Content $log -Tail 5000 | ForEach-Object {
        if ($_ -cmatch '^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\] (DEBUG|INFO|WARNING|ERROR|FATAL):' -and $Matches[1] -ge $start.ToString('yyyy-MM-dd HH:mm:ss.fff')) { $Matches[2] }
    } | Group-Object | Select-Object Name,Count)
} catch { $summary.logLevels = 'Unavailable' }
foreach ($name in 'RasClient','NetworkProfile','Service Control Manager') {
    $filter = @{StartTime=$start;EndTime=$end}
    switch ($name) {
        'RasClient' { $filter.LogName='Application';$filter.ProviderName=$name }
        'NetworkProfile' { $filter.LogName='Microsoft-Windows-NetworkProfile/Operational';$filter.Id=10000,10001 }
        default { $filter.LogName='System';$filter.ProviderName=$name }
    }
    try {
        $summary[$name] = @(Get-WinEvent -FilterHashtable $filter | Where-Object {
            $name -ne 'Service Control Manager' -or $_.Message -match 'M\.?I\.?G\.?A|ndisrd|WinDivert'
        } | ForEach-Object { [ordered]@{utc=$_.TimeCreated.ToUniversalTime().ToString('o');id=$_.Id} })
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $summary[$name]=@() }
        else { $summary[$name]='Unavailable' }
    }
}
$summary | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $dir 'summary.json') -Encoding UTF8
Compress-Archive -LiteralPath $dir -DestinationPath "$dir.zip"
Write-Host "SetupFailed = $($state.failed). Итоговый статус $($state.last)"
Write-Host "Архив $dir.zip"
