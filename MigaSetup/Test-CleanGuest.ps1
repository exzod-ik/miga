param([switch]$ExpectUnknownDriver, [switch]$ExpectSharedDriver, [switch]$RemoveDriver, [switch]$Uninstall, [switch]$InstallAndAcceptBothLicenses, [switch]$Upgrade, [switch]$ExpectRollback, [switch]$ReuseDriver, [switch]$ExpectRecoveryWarning)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($Upgrade) {
    $priorState = (Get-Service MigaClient).Status
    $priorClient = (Get-FileHash "$env:ProgramFiles\M.I.G.A.\miga_client.exe").Hash
} elseif (!$Uninstall -and (Get-Service MigaClient, ndisrd -ErrorAction SilentlyContinue)) { throw 'Expected clean test VM.' }
Add-Type -AssemblyName System.Windows.Forms
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class Ui {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string type, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string type, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder name, int length);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int SendMessage(IntPtr h, int m, int w, StringBuilder text);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
    public static IntPtr Window(string title) { return FindWindow(null,title); }
    public static IntPtr Child(IntPtr parent, IntPtr after, string title) { return FindWindowEx(parent,after,null,String.IsNullOrEmpty(title) ? null : title); }
    public static int Send(IntPtr h, int message, int arg) { return SendMessage(h,message,arg,null); }
}
"@
function Find-Control([string]$text) {
    $h = [Ui]::Child($window,0,$text)
    if (!$h.ToInt64()) { throw "Missing control: $text" }
    return $h
}
function Assert-Ready([bool]$enabled) {
    if ([Ui]::IsWindowEnabled($apply) -ne $enabled) { throw "Expected install enabled = $enabled" }
}
function Invoke-Click($h) { [void][Ui]::Send($h,245,0) }
if ($ReuseDriver) {
    $priorDriver = (Get-FileHash "$env:windir\System32\drivers\ndisrd.sys").Hash
}
$action = if ($Uninstall) { '/uninstall' } else { '/install' }
$title = if ($Uninstall) { 'Удаление M.I.G.A.' } else { 'Установка M.I.G.A.' }
$setup = Start-Process "$PSScriptRoot\MIGA-Setup.exe" -ArgumentList "$action /log $PSScriptRoot\burn.log" -PassThru
$window = [IntPtr]::Zero
for ($i=0; $i -lt 40 -and !$setup.HasExited; $i++) {
    $window = [Ui]::Window($title)
    if ($window.ToInt64()) { break }
    Start-Sleep -Milliseconds 500
}
if (!$window.ToInt64()) { throw "Missing wizard. Exit code $($setup.ExitCode)" }
if ($Uninstall) {
    $priorDriver = (Get-FileHash "$env:windir\System32\drivers\ndisrd.sys").Hash
    $apply = Find-Control 'Удалить'
    $driver = Find-Control 'Удалить драйвер WinpkFilter'
    for ($i=0; $i -lt 40 -and ![Ui]::IsWindowEnabled($apply); $i++) { Start-Sleep -Milliseconds 250 }
    Assert-Ready $true
    if ([Ui]::Send($driver,240,0)) { throw 'Driver removal preselected.' }
    if ($ExpectSharedDriver) {
        if ([Ui]::IsWindowEnabled($driver)) { throw 'Shared driver removal enabled.' }
        [void](Find-Control 'Обнаружены зависимости, правила или активные привязки WinpkFilter. Драйвер будет сохранён.')
    }
    if ($RemoveDriver) {
        if ([Ui]::IsWindowEnabled($driver)) { throw 'Missing administrator inventory.' }
        $inventory = Find-Control 'Я проверил установленные программы и службы. Других потребителей WinpkFilter нет.'
        if (![Ui]::IsWindowEnabled($inventory) -or [Ui]::Send($inventory,240,0)) { throw 'Expected unchecked audit confirmation.' }
        Invoke-Click $inventory
        if (![Ui]::IsWindowEnabled($driver) -or [Ui]::Send($driver,240,0)) { throw 'Expected opt-in for owned unused driver.' }
        Invoke-Click $driver
        Invoke-Click $inventory
        if ([Ui]::IsWindowEnabled($driver) -or [Ui]::Send($driver,240,0)) { throw 'Stale audit.' }
        Invoke-Click $inventory
        Invoke-Click $driver
    }
    Invoke-Click $apply
    for ($i=0; $i -lt 180; $i++) {
        Start-Sleep -Seconds 1
        $close = [Ui]::Child($window,0,'Закрыть')
        if ($close.ToInt64()) { Invoke-Click $close; break }
    }
    if (!$setup.WaitForExit(30000) -or $setup.ExitCode -notin 0,3010) { throw "Uninstall failed: $($setup.ExitCode)" }
    if (Get-Service MigaClient -ErrorAction SilentlyContinue) { throw 'Client service remains.' }
    if ($RemoveDriver) {
        if (Get-Service ndisrd -ErrorAction SilentlyContinue) { throw 'Driver service remains.' }
        if (Test-Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{4EC4289E-7F4B-424C-8EA9-B7AC9850FFBE}') { throw 'Driver MSI remains.' }
        'Client and owned driver removed.'
        return
    }
    if ((Get-FileHash "$env:windir\System32\drivers\ndisrd.sys").Hash -ne $priorDriver -or
        (Get-Service ndisrd).Status -ne 'Running') { throw 'Driver was modified.' }
    'Client removed, driver preserved.'
    return
}
$apply = Find-Control 'Установить'
$miga = Find-Control 'Я принимаю лицензию M.I.G.A.'
$driver = Find-Control 'Я принимаю лицензию WinpkFilter 3.6.2.1'
$licenses = @()
$child = [IntPtr]::Zero
while (($child = [Ui]::Child($window,$child,$null)).ToInt64()) {
    $buffer = [Text.StringBuilder]::new(32000)
    [void][Ui]::GetClassName($child,$buffer,32000)
    if ($buffer.ToString() -notmatch 'RichEdit') { continue }
    [void][Ui]::SendMessage($child,13,32000,$buffer)
    $licenses += $buffer.ToString().Replace("`r",'').Replace("`n",'').Replace([char]160,[char]32)
    [void][Ui]::Send($child,277,7)
    if ([Ui]::Send($child,206,0) -le 0) { throw 'License does not scroll.' }
}
if ($licenses.Count -ne 2) { throw 'Expected two scrolling license texts.' }
foreach ($file in 'License.rtf','WinpkFilter.rtf') {
    $box = [Windows.Forms.RichTextBox]::new()
    $box.LoadFile("$PSScriptRoot\$file")
    if ($box.Text.Replace("`r",'').Replace("`n",'').Replace([char]160,[char]32) -cnotin $licenses) { throw "Incomplete: $file" }
    $box.Dispose()
}
if ([Ui]::Send($miga,240,0) -or [Ui]::Send($driver,240,0)) { throw 'Consent preselected.' }
Assert-Ready $false
Invoke-Click $miga
Assert-Ready $false
Invoke-Click $driver
if ($ExpectUnknownDriver) {
    Assert-Ready $false
    [void](Find-Control 'Не удалось проверить WinpkFilter. После удаления запустите мастер от имени администратора. Неизвестные файлы драйвера блокируют установку.')
    Invoke-Click (Find-Control 'Закрыть')
    if (!$setup.WaitForExit(30000) -or $setup.ExitCode -ne 1638) { throw 'Expected unverified driver rejection.' }
    'Unverified driver rejected.'
    return
}
if ($ReuseDriver) {
    Assert-Ready $false
    $reuse = [Ui]::Child($window,0,'Я согласен использовать установленный WinpkFilter без его замены')
    if (!$reuse.ToInt64() -or [Ui]::Send($reuse,240,0)) {
        [void][Ui]::Send($window,16,0)
        throw 'Expected separate driver consent.'
    }
    if (!$InstallAndAcceptBothLicenses) {
        Invoke-Click (Find-Control 'Отмена')
        if (!$setup.WaitForExit(30000) -or $setup.ExitCode -ne 1602) { throw 'Expected cancellation.' }
        if ((Get-FileHash "$env:windir\System32\drivers\ndisrd.sys").Hash -ne $priorDriver -or
            (Get-Service MigaClient).Status -ne $priorState -or
            (Get-FileHash "$env:ProgramFiles\M.I.G.A.\miga_client.exe").Hash -ne $priorClient) { throw 'Changes without consent.' }
        'Declined existing driver.'
        return
    }
    Invoke-Click $reuse
}
Assert-Ready $true
Invoke-Click $miga
Assert-Ready $false
'Both license texts, scroll and separate consent passed.'
if (!$InstallAndAcceptBothLicenses) {
    Invoke-Click (Find-Control 'Отмена')
    if (!$setup.WaitForExit(30000) -or $setup.ExitCode -ne 1602) { throw 'Expected cancellation.' }
    if ($Upgrade) {
        if ((Get-Service MigaClient).Status -ne $priorState -or
            (Get-FileHash "$env:ProgramFiles\M.I.G.A.\miga_client.exe").Hash -ne $priorClient) { throw 'Changed prior installation.' }
    } elseif (Get-Service MigaClient, ndisrd -ErrorAction SilentlyContinue) { throw 'Unexpected installation.' }
    'Cancellation passed.'
    return
}
Invoke-Click $miga
Invoke-Click $apply
for ($i=0; $i -lt 300; $i++) {
    Start-Sleep -Seconds 1
    $close = [Ui]::Child($window,0,'Закрыть')
    if ($close.ToInt64()) {
        $warning = [Ui]::Child($window,0,'Не удалось подтвердить откат M.I.G.A. Проверьте клиент и службу MigaClient перед подключением.')
        $restored = [Ui]::Child($window,0,'Установка не выполнена. Прежняя версия M.I.G.A. и состояние службы восстановлены.')
        Invoke-Click $close
        break
    }
}
if ($ExpectRecoveryWarning) {
    if (!$setup.WaitForExit(30000) -or $setup.ExitCode -in 0,3010 -or !$warning.ToInt64() -or
        (Get-Service MigaClient).Status -eq $priorState) { throw 'Expected a failed recovery and a warning.' }
    'Incomplete recovery warning confirmed.'
    return
}
if ($ExpectRollback) {
    if (!$setup.WaitForExit(30000) -or $setup.ExitCode -in 0,3010) { throw 'Expected failure.' }
    if ((Get-Service MigaClient).Status -ne $priorState -or
        (Get-FileHash "$env:ProgramFiles\M.I.G.A.\miga_client.exe").Hash -ne $priorClient) { throw 'Rollback failed.' }
    if (!$restored.ToInt64()) { throw 'Rollback not confirmed in UI.' }
    'Rollback confirmed.'
    return
}
if (!$setup.WaitForExit(30000) -or $setup.ExitCode -notin 0,3010) { throw "Install failed: $($setup.ExitCode)" }
if ($ReuseDriver -and ((Get-FileHash "$env:windir\System32\drivers\ndisrd.sys").Hash -ne $priorDriver -or
    (Get-Service ndisrd).Status -ne 'Running' -or (Select-String 'Applying execute package: Driver,' "$PSScriptRoot\burn.log"))) {
    throw 'Driver was modified.'
}
"Installed: $($setup.ExitCode)"
