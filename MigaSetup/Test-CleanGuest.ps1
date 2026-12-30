param([switch]$ExpectUnknownDriver, [switch]$ExpectSharedDriver, [switch]$RemoveDriver, [switch]$Uninstall, [switch]$InstallAndAcceptBothLicenses, [switch]$Upgrade, [switch]$ExpectRollback, [switch]$ReuseDriver, [switch]$ExpectRecoveryWarning, [switch]$VerifyLaunch)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($VerifyLaunch -and (!$InstallAndAcceptBothLicenses -or $Upgrade -or $Uninstall -or (Get-Process MIGA -ErrorAction SilentlyContinue))) {
    throw 'Launch verification requires a clean installation with no running client.'
}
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
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, int m, IntPtr w, IntPtr l);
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
    if ($Upgrade -and !$Uninstall -and !$window.ToInt64()) { $window = [Ui]::Window('Обновление M.I.G.A.') }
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
function Assert-LicensePage([string]$file, [string]$consent) {
    $check = Find-Control $consent
    if (![Ui]::IsWindowVisible($check) -or [Ui]::Send($check,240,0)) { throw "Expected visible unchecked $consent" }
    $licenses = @()
    $child = [IntPtr]::Zero
    while (($child = [Ui]::Child($window,$child,$null)).ToInt64()) {
        if (![Ui]::IsWindowVisible($child)) { continue }
        $buffer = [Text.StringBuilder]::new(32000)
        [void][Ui]::GetClassName($child,$buffer,32000)
        if ($buffer.ToString() -notmatch 'RichEdit') { continue }
        [void][Ui]::SendMessage($child,13,32000,$buffer)
        $licenses += $buffer.ToString().Replace("`r",'').Replace("`n",'').Replace([char]160,[char]32)
        [void][Ui]::Send($child,277,7)
        if ([Ui]::Send($child,206,0) -le 0) { throw 'License does not scroll.' }
    }
    if ($licenses.Count -ne 1) { throw 'Expected one visible license.' }
    $box = [Windows.Forms.RichTextBox]::new()
    $box.LoadFile("$PSScriptRoot\$file")
    if ($box.Text.Replace("`r",'').Replace("`n",'').Replace([char]160,[char]32) -cne $licenses[0]) { throw "Incomplete: $file" }
    $box.Dispose()
    return $check
}

if ($ExpectUnknownDriver) {
    for ($i=0; $i -lt 40 -and ![Ui]::Child($window,0,'Закрыть').ToInt64(); $i++) { Start-Sleep -Milliseconds 250 }
    [void](Find-Control 'Не удалось подтвердить совместимость WinpkFilter. Проверьте версию и файлы драйвера, затем повторите установку.')
    Invoke-Click (Find-Control 'Закрыть')
    if (!$setup.WaitForExit(30000) -or $setup.ExitCode -ne 1638) { throw 'Expected unverified driver rejection.' }
    'Unverified driver rejected.'
    return
}
for ($i=0; $i -lt 60; $i++) {
    $apply = [Ui]::Child($window,0,'Далее')
    if (($apply.ToInt64() -and [Ui]::IsWindowVisible($apply)) -or [Ui]::Child($window,0,'Обновить').ToInt64()) { break }
    Start-Sleep -Milliseconds 250
}
$verb = if ($Upgrade) { 'Обновить' } else { 'Установить' }
if ($apply.ToInt64()) {
    Assert-Ready $true
    Invoke-Click $apply
    $count = 0
    foreach ($item in @(
        @{File='License.rtf'; Text='Я принимаю условия лицензии M.I.G.A.'}
        @{File='WinpkFilter.rtf'; Text='Я принимаю условия лицензии WinpkFilter'}
    )) {
        $check = [Ui]::Child($window,0,$item.Text)
        if ($Upgrade -and (!$check.ToInt64() -or ![Ui]::IsWindowVisible($check))) { continue }
        $check = Assert-LicensePage $item.File $item.Text
        $apply = Find-Control 'Далее'
        Assert-Ready $false
        Invoke-Click $check
        Assert-Ready $true
        Invoke-Click (Find-Control 'Назад')
        Invoke-Click (Find-Control 'Далее')
        Assert-Ready $true
        Invoke-Click $check
        Assert-Ready $false
        Invoke-Click $check
        Invoke-Click $apply
        $count++
    }
    if (!$Upgrade) {
        if ($count -ne 2) { throw 'Expected both licenses.' }
        [void](Find-Control 'Параметры установки')
        $shortcut = Find-Control 'Создать ярлык на рабочем столе'
        if (![Ui]::Send($shortcut,240,0)) { throw 'Expected desktop shortcut by default.' }
        Invoke-Click (Find-Control 'Далее')
    }
}
$apply = Find-Control $verb
Assert-Ready $true
if (!$InstallAndAcceptBothLicenses) {
    [void][Ui]::PostMessage((Find-Control 'Отмена'),245,0,0)
    for ($i=0; $i -lt 40; $i++) {
        $dialog = [Ui]::Window($(if ($Upgrade) {'Обновление M.I.G.A.'} else {'Установка M.I.G.A.'}))
        if ($dialog.ToInt64() -and $dialog -ne $window) { break }
        Start-Sleep -Milliseconds 100
    }
    if (!$dialog.ToInt64() -or $dialog -eq $window) { throw 'Expected cancellation prompt.' }
    [void][Ui]::PostMessage($dialog,273,6,0)
    if (!$setup.WaitForExit(30000) -or $setup.ExitCode -ne 1602) { throw 'Expected cancellation.' }
    if ($Upgrade) {
        if ((Get-Service MigaClient).Status -ne $priorState -or
            (Get-FileHash "$env:ProgramFiles\M.I.G.A.\miga_client.exe").Hash -ne $priorClient) { throw 'Changed prior installation.' }
    } elseif (Get-Service MigaClient, ndisrd -ErrorAction SilentlyContinue) { throw 'Unexpected installation.' }
    if ($ReuseDriver -and (Get-FileHash "$env:windir\System32\drivers\ndisrd.sys").Hash -ne $priorDriver) { throw 'Driver changed on cancellation.' }
    'Cancellation passed.'
    return
}
Invoke-Click $apply
for ($i=0; $i -lt 300; $i++) {
    Start-Sleep -Seconds 1
    $restart = [Ui]::Window('Необходимо перезагрузить компьютер')
    if ($restart.ToInt64()) {
        Invoke-Click ([Ui]::Child($restart,0,'Перезагрузить позже'))
        break
    }
    $done = [Ui]::Child($window,0,'Готово')
    if ($done.ToInt64()) {
        $launch = [Ui]::Child($window,0,'Запустить M.I.G.A.')
        if ($VerifyLaunch) {
            if (!$launch.ToInt64() -or ![Ui]::IsWindowVisible($launch)) { throw 'Missing launch option.' }
        } elseif ($launch.ToInt64() -and [Ui]::Send($launch,240,0)) { Invoke-Click $launch }
        Invoke-Click $done
        break
    }
    $close = [Ui]::Child($window,0,'Закрыть')
    if ($close.ToInt64()) {
        $child = [IntPtr]::Zero
        $warning = $restored = [IntPtr]::Zero
        while (($child = [Ui]::Child($window,$child,$null)).ToInt64()) {
            $text = [Text.StringBuilder]::new(2048)
            [void][Ui]::SendMessage($child,13,2048,$text)
            if ($text.ToString().Contains('Не удалось подтвердить откат')) { $warning = $child }
            if ($text.ToString().Contains('состояние службы восстановлены')) { $restored = $child }
        }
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
if ($VerifyLaunch) {
    if ($setup.ExitCode -eq 3010) { throw 'Restart required. Launch not verified.' }
    $expected = Join-Path $env:ProgramFiles 'M.I.G.A\MIGA.exe'
    for ($i=0; $i -lt 30; $i++) {
        $client = Get-Process MIGA -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $expected -and $_.Responding } | Select-Object -First 1
        if ($client) { break }
        Start-Sleep -Seconds 1
    }
    if (!$client) { throw 'Setup finished without launching the installed client.' }
    Start-Sleep -Seconds 5
    $client.Refresh()
    if ($client.HasExited -or !$client.Responding) { throw 'Client exited or stopped responding after launch.' }
    "Client launched: $($client.Path)"
}
if ($ReuseDriver -and ((Get-FileHash "$env:windir\System32\drivers\ndisrd.sys").Hash -ne $priorDriver -or
    (Get-Service ndisrd).Status -ne 'Running' -or (Select-String 'Applying execute package: Driver,' "$PSScriptRoot\burn.log"))) {
    throw 'Driver was modified.'
}
"Installed: $($setup.ExitCode)"
