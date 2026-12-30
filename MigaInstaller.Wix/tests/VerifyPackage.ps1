[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [string]$ReportDirectory,
    [Parameter(Mandatory)][string]$PayloadDir,
    [string]$BuildOutputRoot,
    [string]$RuntimeVersion = '10.0.14'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
if (!$ReportDirectory) { $ReportDirectory = Join-Path $repo 'Artifacts\msi-verification' }
New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
$wix = Join-Path $env:USERPROFILE '.nuget\packages\wixtoolset.sdk\7.0.0\tools\net472\x64\wix.exe'
$source = Join-Path $ReportDirectory 'package.wxs'
$extracted = Join-Path $ReportDirectory 'files'
$acceptance = if ($env:AcceptEula) { @('-acceptEula', $env:AcceptEula) }
& $wix msi decompile @acceptance $MsiPath -o $source -x $extracted
if ($LASTEXITCODE -ne 0) { throw 'MSI extraction failed.' }
[xml]$xml = Get-Content -LiteralPath $source
$stage = (Resolve-Path -LiteralPath $PayloadDir).ProviderPath
if (!$BuildOutputRoot) { $BuildOutputRoot = Join-Path $repo 'Build' }
$features = @{}
$componentFeatures = @{}
function Get-ExtractedSha256([string]$Path) {
    for ($attempt = 0; ; $attempt++) {
        try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash }
        catch {
            $cause = $_.Exception
            while ($cause.InnerException) { $cause = $cause.InnerException }
            $code = $cause.HResult -band 0xffff
            if ($attempt -ge 19 -or $cause -isnot [IO.IOException] -or $code -notin @(32, 33)) { throw }
            Start-Sleep -Milliseconds 400
        }
    }
}
foreach ($feature in $xml.SelectNodes('//*[local-name()="Feature"]')) {
    $features[$feature.Id] = [int]$feature.Level
    foreach ($reference in $feature.SelectNodes('./*[local-name()="ComponentRef"]')) {
        if ($componentFeatures.ContainsKey($reference.Id)) { throw 'Shared file component assigned to multiple features.' }
        $componentFeatures[$reference.Id] = [string]$feature.Id
    }
}
if ($features.Count -ne 2 -or $features.Client -ne 1 -or $features.Common -ne 1) { throw 'Unexpected installation features.' }
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$installer,@([IO.Path]::GetFullPath($MsiPath),0))
function Query([string]$Sql, [int]$Count) {
    $view = $database.OpenView($Sql)
    [void]$view.Execute()
    while ($record = $view.Fetch()) {
        $values = @(for ($index=1; $index -le $Count; $index++) { $record.GetType().InvokeMember('StringData','GetProperty',$null,$record,$index) })
        ,$values
    }
}
$productVersion = @(Query 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductVersion''' 1)[0][0]
$files = @()
$targetPaths = @{}
function RelativeDirectory([string]$Id) {
    if ($Id -eq 'INSTALLFOLDER') { return '' }
    $node = $xml.SelectSingleNode('//*[local-name()="Directory" and @Id="' + $Id + '"]')
    if (!$node) { throw "Unexpected payload directory: $Id" }
    $parentId = [string]$node.ParentNode.Id
    $prefix = RelativeDirectory $parentId
    if ($prefix) { return Join-Path $prefix ([string]$node.Name) }
    return [string]$node.Name
}
foreach ($file in $xml.SelectNodes('//*[local-name()="File"]')) {
    $name = [string]$file.Name
    $component = $file.ParentNode
    $directory = $component.GetAttribute('Directory')
    if (!$directory) { $directory = [string]$component.ParentNode.Id }
    $relativeDirectory = RelativeDirectory $directory
    $relative = if ($relativeDirectory) { Join-Path $relativeDirectory $name } else { $name }
    if ($targetPaths.ContainsKey($relative)) { throw "Duplicate installed path: $relative" }
    $targetPaths[$relative] = [string]$component.Id
    $runtime = $relative.StartsWith('Runtime\', [StringComparison]::OrdinalIgnoreCase)
    if ($name -match '(?i)\.(log|pdb|p12|pem|key|dpapi)$' -or $name -in @('MIGA Agent.exe','MIGA Client.exe','MIGA Admin.exe') -or ($name -match '(?i)\.json$' -and (!$runtime -or $name -notin @('Microsoft.NETCore.App.deps.json', 'Microsoft.NETCore.App.runtimeconfig.json', 'Microsoft.WindowsDesktop.App.deps.json', 'Microsoft.WindowsDesktop.App.runtimeconfig.json')))) { throw "Forbidden payload: $relative" }
    $expectedFeature = switch -Regex ($name) {
        '^(MIGA\.exe|MigaUpdater\.exe|miga_client\.exe|miga_diagnostics\.exe|WinDivert\.dll|WinDivert64\.sys)$' { 'Client'; break }
        '^(miga_server|install\.sh|install-v2\.sh|update-v2\.py|ServerVersion\.inc|prepare-dependencies\.sh)$' { 'Client'; break }
        default { 'Common' }
    }
    if ($componentFeatures[[string]$file.ParentNode.Id] -ne $expectedFeature) { throw "Wrong feature: $name" }
    $input = if ($runtime) { Join-Path $stage $relative } else { switch ($name) {
        'MIGA.exe' { Join-Path $stage "Client\$name" }
        'miga_diagnostics.exe' { Join-Path $stage "Diagnostics\$name" }
        default { Join-Path $stage $name }
    } }
    $output = Join-Path $extracted ("File\" + $file.Id)
    $hash = Get-ExtractedSha256 $output
    if ($hash -ne (Get-FileHash -LiteralPath $input -Algorithm SHA256).Hash) { throw "Payload hash mismatch: $name" }
    if ($name -match '^(udp_rules|WinpkFilterVm|ClientUiTests|network-runtime-tests)\.exe$|^(reference\.(txt|ack)|fault\.txt|events\.tsv|capture\.tsv)$') {
        throw "Unexpected test file: $relative"
    }
    if ($name -eq 'miga_client.exe') {
        $bytes = [IO.File]::ReadAllBytes($output)
        $ascii = [Text.Encoding]::ASCII.GetString($bytes)
        foreach ($marker in 'experimental_kernel_rules','kernel_tcp_pass_enabled','kernel_udp_pass_enabled') {
            if (!$ascii.Contains($marker)) { throw "Missing kernel rules support: $marker" }
        }
        $wide = [Text.Encoding]::Unicode.GetString($bytes)
        foreach ($marker in 'MIGA-253','reference.txt','reference.ack','fixture-on','partial-install','initial-read-failure') {
            if ($ascii.Contains($marker) -or $wide.Contains($marker)) { throw "Unexpected lab hook: $marker" }
        }
    }
    $version = $null
    if ($name -in @('MIGA.exe','miga_client.exe','miga_diagnostics.exe')) {
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($output).FileVersion
        if ($version -ne "$productVersion.0") { throw "Unexpected version: $name $version" }
    }
    $files += [pscustomobject]@{ name=$name; path=$relative; feature=$expectedFeature; sha256=$hash; version=$version }
}
$runtimeFiles = @($files | Where-Object path -Like 'Runtime\*')
if ($runtimeFiles.Count -ne @(Get-ChildItem -LiteralPath (Join-Path $stage Runtime) -Recurse -File -Force).Count -or 'ZXing-LICENSE.txt' -notin $files.name -or 'WinDivert-LICENSE.txt' -notin $files.name -or 'ServerVersion.inc' -notin $files.name) { throw 'Missing runtime files or package license.' }
foreach ($required in @('Runtime\LICENSE.txt', 'Runtime\ThirdPartyNotices.txt', "Runtime\host\fxr\$runtimeVersion\hostfxr.dll", "Runtime\shared\Microsoft.NETCore.App\$runtimeVersion\coreclr.dll", "Runtime\shared\Microsoft.WindowsDesktop.App\$runtimeVersion\PresentationFramework.dll")) {
    if (!$targetPaths.ContainsKey($required)) { throw "Missing private runtime file: $required" }
}
$shortcuts = @($xml.SelectNodes('//*[local-name()="Shortcut"]'))
if ($shortcuts.Count -ne 2 -or @($shortcuts | Where-Object Name -ne 'MIGA').Count -ne 0 -or
    @($shortcuts | Where-Object Directory -eq 'ProgramMenuFolder').Count -ne 1 -or
    @($shortcuts | Where-Object Directory -eq 'DesktopFolder').Count -ne 1) {
    throw 'Expected one MIGA shortcut in the Start menu and one on the desktop.'
}
foreach ($required in @('LICENSE.txt','NDISAPI-LICENSE.txt','WinDivert-LICENSE.txt','OpenSSL-LICENSE.txt','Noise-C-LICENSE.txt','libsodium-LICENSE.txt','ZXing-LICENSE.txt','WinDivert.dll','WinDivert64.sys','msvcp140.dll','vcruntime140.dll','vcruntime140_1.dll','MIGA.exe','MigaUpdater.exe','miga_client.exe','miga_diagnostics.exe','miga_server','install.sh','install-v2.sh','update-v2.py','ServerVersion.inc','prepare-dependencies.sh')) {
    if (!$targetPaths.ContainsKey($required)) { throw "Missing unified payload: $required" }
}
$service = $xml.SelectSingleNode('//*[local-name()="ServiceInstall" and @Name="MigaClient"]')
$guiAcl = @(Query 'SELECT `SDDLText` FROM `MsiLockPermissionsEx` WHERE `LockObject` = ''ClientGuiExe''' 1)
if ($guiAcl.Count -ne 1 -or $guiAcl[0][0] -ne 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)') { throw 'GUI must be executable by standard users.' }
$controls = @(Query 'SELECT `Event` FROM `ServiceControl` WHERE `Name` = ''MigaClient''' 1)
if ($controls.Count -ne 1 -or !([int]$controls[0][0] -band 1)) { throw 'MSI must start the tunnel controller.' }
$operator = @(Query 'SELECT `Value` FROM `Registry` WHERE `Name` = ''OperatorSid''' 1)
if ($operator.Count -ne 1 -or $operator[0][0] -ne '[UserSID]') { throw 'Missing per-user tunnel authorization.' }
if (!$service -or $componentFeatures[[string]$service.ParentNode.Id] -ne 'Client') { throw 'Service is outside the mandatory application feature.' }
$msiSigner = (Get-AuthenticodeSignature -LiteralPath $MsiPath).SignerCertificate
if ($msiSigner) {
    $updater = Join-Path $stage 'MigaUpdater.exe'
    & $updater --verify-msi $MsiPath $productVersion | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Updater rejected signed MSI.' }
    & $updater --verify-msi $MsiPath '0.0.0' | Out-Null
    if ($LASTEXITCODE -ne 1620) { throw 'Updater failed version check.' }
    $damaged = Join-Path $ReportDirectory 'damaged.msi'
    Copy-Item -LiteralPath $MsiPath -Destination $damaged
    $stream = [IO.File]::Open($damaged,'Open','ReadWrite','None')
    try {
        $stream.Position = [long]($stream.Length / 2)
        $byte = $stream.ReadByte()
        $stream.Position--
        $stream.WriteByte($byte -bxor 1)
    } finally { $stream.Dispose() }
    & $updater --verify-msi $damaged $productVersion | Out-Null
    if ($LASTEXITCODE -ne 13) { throw 'Updater failed integrity check.' }
}
$clientDeps = Get-Content -LiteralPath (Join-Path $BuildOutputRoot 'MIGA Agent\bin\Release\net10.0-windows\win-x64\MIGA.deps.json') -Raw
if ($clientDeps -notmatch 'SSH.NET' -or $clientDeps -notmatch 'System.ServiceProcess.ServiceController') { throw 'MIGA does not reference both SSH and the local service.' }
$sdkVersion = (& dotnet --version).Trim()
$dotnetRoot = Split-Path (Get-Command dotnet).Source -Parent
$hostModel = [Reflection.Assembly]::LoadFrom((Join-Path $dotnetRoot "sdk\$sdkVersion\Microsoft.NET.HostModel.dll"))
$searchOptions = [Activator]::CreateInstance($hostModel.GetType('Microsoft.NET.HostModel.AppHost.HostWriter+DotNetSearchOptions'))
$searchOptions.Location = [Enum]::Parse($hostModel.GetType('Microsoft.NET.HostModel.AppHost.HostWriter+DotNetSearchOptions+SearchLocation'), 'AppRelative')
$searchOptions.AppRelativeDotNet = 'Runtime'
$searchBytes = $hostModel.GetType('Microsoft.NET.HostModel.AppHost.HostWriter').GetMethod('GetSearchOptionBytes', [Reflection.BindingFlags]'NonPublic,Static').Invoke($null, @($searchOptions))
if (!('MigaBundleSearch' -as [type])) { Add-Type 'using System; public static class MigaBundleSearch { public static int Find(byte[] data, byte[] pattern) => data.AsSpan().IndexOf(pattern); }' }
foreach ($application in @(@('MIGA', 'MIGA Agent', 'Client'), @('miga_diagnostics', 'miga_diagnostics', 'Diagnostics'))) {
    $name = $application[0]
    $configuration = Join-Path $BuildOutputRoot ( $application[1] + "\bin\Release\net10.0-windows\win-x64\$name.runtimeconfig.json")
    $bytes = [IO.File]::ReadAllBytes((Join-Path $stage ($application[2] + "\$name.exe")))
    $configBytes = [IO.File]::ReadAllBytes($configuration)
    $options = (Get-Content -LiteralPath $configuration -Raw | ConvertFrom-Json).runtimeOptions
    if ($options.PSObject.Properties.Name -contains 'includedFrameworks') { throw "Self-contained runtime still bundled: $name" }
    $frameworks = if ($options.PSObject.Properties.Name -contains 'frameworks') { @($options.frameworks) } else { @($options.framework) }
    foreach ($framework in $frameworks) {
        if ($framework.name -notin @('Microsoft.NETCore.App', 'Microsoft.WindowsDesktop.App') -or [version]$framework.version -gt [version]$runtimeVersion -or ([version]$framework.version).Major -ne 10) { throw "Private runtime cannot satisfy $name" }
    }
    $searchOffset = [MigaBundleSearch]::Find($bytes, $searchBytes)
    if ($searchOffset -lt 0 -or $searchOffset -gt 1048576 -or [MigaBundleSearch]::Find($bytes, $configBytes) -lt 0) { throw "Embedded FDD/private-only config mismatch: $name" }
}
$dialogs = @(Query 'SELECT `Dialog` FROM `Dialog`' 1 | ForEach-Object { $_[0] })
if ('CustomizeDlg' -in $dialogs -or 'InstallDirDlg' -notin $dialogs) { throw 'Expected directory selection without component selection.' }
$installDirectory = @(Query 'SELECT `Value` FROM `Property` WHERE `Property` = ''WIXUI_INSTALLDIR''' 1)
if ($installDirectory.Count -ne 1 -or $installDirectory[0][0] -ne 'INSTALLFOLDER') { throw 'The wizard targets the wrong installation directory.' }
$dialogTransitions = @(Query 'SELECT `Dialog_`,`Control_`,`Argument`,`Ordering` FROM `ControlEvent` WHERE `Event` = ''NewDialog''' 4)
foreach ($transition in @(@('LicenseAgreementDlg', 'Next', 'InstallDirDlg'), @('InstallDirDlg', 'Next', 'MigaReadyDlg'), @('MigaReadyDlg', 'Back', 'InstallDirDlg'))) {
    $selected = $dialogTransitions | Where-Object { $_[0] -eq $transition[0] -and $_[1] -eq $transition[1] } |
        Sort-Object { [int]$_[3] } -Descending | Select-Object -First 1
    if (!$selected -or $selected[2] -ne $transition[2]) {
        throw "Wrong dialog transition from $($transition[0]) via $($transition[1])."
    }
}
$checkbox = @(Query 'SELECT `Type`,`Property` FROM `Control` WHERE `Dialog_` = ''MigaReadyDlg'' AND `Control` = ''DesktopShortcut''' 2)
$defaultDesktop = @(Query 'SELECT `Value` FROM `Property` WHERE `Property` = ''CREATEDESKTOPSHORTCUT'' OR `Property` = ''MigaDesktopShortcutChecked''' 1)
$secure = @(Query 'SELECT `Value` FROM `Property` WHERE `Property` = ''SecureCustomProperties''' 1)
if ($checkbox.Count -ne 1 -or $checkbox[0][0] -ne 'CheckBox' -or $checkbox[0][1] -ne 'MigaDesktopShortcutChecked' -or
    $defaultDesktop.Count -ne 2 -or ($defaultDesktop | Where-Object { $_[0] -ne '1' }) -or
    'CREATEDESKTOPSHORTCUT' -notin ($secure[0][0] -split ';')) {
    throw 'Desktop shortcut must be selected by default and its choice passed to elevated installation.'
}
$desktopChoice = @(Query 'SELECT `Argument`,`Condition`,`Ordering` FROM `ControlEvent` WHERE `Dialog_` = ''MigaReadyDlg'' AND `Control_` = ''Install'' AND `Event` = ''[CREATEDESKTOPSHORTCUT]''' 3)
if ($desktopChoice.Count -ne 2 -or
    !($desktopChoice | Where-Object { $_[0] -eq '1' -and $_[1] -eq 'MigaDesktopShortcutChecked' -and $_[2] -eq '1' }) -or
    !($desktopChoice | Where-Object { $_[0] -eq '0' -and $_[1] -eq 'NOT MigaDesktopShortcutChecked' -and $_[2] -eq '2' })) {
    throw 'The Install button must pass both checkbox states to the installation sequence.'
}
$shortcutRows = @(Query 'SELECT `Shortcut`,`Component_`,`Target` FROM `Shortcut`' 3)
$desktop = @($shortcutRows | Where-Object { $_[0] -eq 'MigaDesktopShortcut' })
$startMenu = @($shortcutRows | Where-Object { $_[0] -eq 'MigaStartMenuShortcut' })
$desktopCondition = @(Query 'SELECT `Condition` FROM `Component` WHERE `Component` = ''DesktopShortcut''' 1)
if ($desktop.Count -ne 1 -or $desktop[0][1] -ne 'DesktopShortcut' -or $desktop[0][2] -ne '[#ClientGuiExe]' -or
    $startMenu.Count -ne 1 -or $startMenu[0][1] -ne 'ClientGui' -or
    $desktopCondition.Count -ne 1 -or $desktopCondition[0][0] -ne 'NOT Installed AND CREATEDESKTOPSHORTCUT = "1"') {
    throw 'Desktop shortcut must be optional independently of the Start menu shortcut.'
}
$previousDesktop = @(Query 'SELECT `Component_`,`FileName`,`DirProperty`,`InstallMode` FROM `RemoveFile` WHERE `FileKey` = ''PreviousDesktopShortcut''' 4)
$cleanupCondition = @(Query 'SELECT `Condition` FROM `Component` WHERE `Component` = ''RemovePreviousDesktopShortcut''' 1)
if ($previousDesktop.Count -ne 1 -or $previousDesktop[0][0] -ne 'RemovePreviousDesktopShortcut' -or
    $previousDesktop[0][1] -ne 'MIGA.lnk' -or $previousDesktop[0][2] -ne 'DesktopFolder' -or $previousDesktop[0][3] -ne '1' -or
    $cleanupCondition.Count -ne 1 -or $cleanupCondition[0][0] -ne 'NOT Installed AND WIX_UPGRADE_DETECTED AND CREATEDESKTOPSHORTCUT <> "1"') {
    throw 'An upgrade with the checkbox cleared must remove the previous desktop shortcut.'
}
$level = @(Query 'SELECT `Value` FROM `Property` WHERE `Property` = ''INSTALLLEVEL''' 1)
if ($level[0][0] -ne '1') { throw 'INSTALLLEVEL is not 1.' }
$commonFeature = @(Query 'SELECT `Attributes` FROM `Feature` WHERE `Feature` = ''Common''' 1)
if (($commonFeature[0][0] -band 16) -eq 0) { throw 'Common runtime feature can be removed separately.' }
$applicationFeature = @(Query 'SELECT `Attributes` FROM `Feature` WHERE `Feature` = ''Client''' 1)
if (($applicationFeature[0][0] -band 16) -eq 0) { throw 'Main application feature can be removed separately.' }
$lookup = @(Query 'SELECT `ComponentId`,`Type` FROM `CompLocator` WHERE `Signature_` = ''InstalledMigaServiceDirectory''' 2)
$search = @(Query 'SELECT `Property` FROM `AppSearch` WHERE `Signature_` = ''InstalledMigaServiceDirectory''' 1)
if ($lookup.Count -ne 1 -or $search.Count -ne 1 -or $lookup[0][0] -ne $service.ParentNode.Guid -or $lookup[0][1] -ne 1 -or $search[0][0] -ne 'INSTALLFOLDER') {
    throw 'Upgrade does not reuse the service directory.'
}
$registry = @(Query 'SELECT `Key`, `Value`, `Component_` FROM `Registry`' 3)
$association = @($registry | Where-Object {
    $_[0] -in @('.miga', 'Software\Classes\.miga') -and $_[1] -eq 'MIGA.Client.Invitation.2' -and
    $componentFeatures[[string]$_[2]] -eq 'Client'
})
$openCommand = @($registry | Where-Object {
    $_[0] -in @('MIGA.Client.Invitation.2\shell\open\command', 'Software\Classes\MIGA.Client.Invitation.2\shell\open\command') -and
    $_[1].Contains('[#ClientGuiExe]') -and $_[1].Contains('"%1"') -and
    $componentFeatures[[string]$_[2]] -eq 'Client'
})
if ($association.Count -ne 1 -or $openCommand.Count -ne 1) { throw 'Missing or malformed .miga file association.' }

$upgrades = @(Query 'SELECT `VersionMin`,`VersionMax`,`Attributes`,`ActionProperty` FROM `Upgrade`' 4)
if ([IO.Path]::GetFileName($MsiPath) -ne "MIGA-$productVersion-x64.msi") {
    throw "MSI name does not match ProductVersion $productVersion."
}
$productCode = @(Query 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductCode''' 1)[0][0]
if (@(Query 'SELECT `Value` FROM `Property` WHERE `Property` = ''MSIRESTARTMANAGERCONTROL''' 1)[0][0] -ne 'DisableShutdown') {
    throw 'Restart Manager can stop the previous service before the rollback actions are registered.'
}
$inclusive = @($upgrades | Where-Object { $_[1] -eq $productVersion -and ([int]$_[2] -band 512) -ne 0 -and ([int]$_[2] -band 1) -eq 0 -and $_[3] -eq 'WIX_UPGRADE_DETECTED' })
if ($inclusive.Count -ne 1) { throw 'Same-version replacement range missing.' }
$sequence = @{}
$conditions = @{}
foreach ($row in (Query 'SELECT `Action`,`Sequence`,`Condition` FROM `InstallExecuteSequence`' 3)) {
    $sequence[$row[0]] = [int]$row[1]
    $conditions[$row[0]] = [string]$row[2]
}
$remove = $sequence.RemoveExistingProducts
if ($conditions.RemoveExistingProducts -ne 'WIX_UPGRADE_DETECTED AND NOT Installed') {
    throw 'Old product removal must be skipped on clean installation.'
}
if (!($sequence.FindRelatedProducts -lt $sequence.SetREINSTALLMODE -and
      $sequence.SetREINSTALLMODE -lt $sequence.CostFinalize -and
      $sequence.FindRelatedProducts -lt $sequence.CaptureMigaServiceState -and
      $sequence.CaptureMigaServiceState -lt $sequence.InstallValidate -and
      $sequence.InstallInitialize -lt $sequence.RestoreOldMigaService -and
      $sequence.RestoreOldMigaService -lt $sequence.ProcessComponents -and
      $sequence.InstallServices -lt $sequence.InstallExecute -and
      $remove -eq $sequence.InstallExecute + 1 -and
      $remove -lt $sequence.StopReplacementMigaService -and
      $sequence.StopReplacementMigaService -lt $sequence.RestoreNewMigaService -and
      $sequence.RestoreNewMigaService -lt $sequence.InstallFinalize)) {
    throw 'Unexpected service state or legacy package removal sequence.'
}
$expectedServiceActions = @{
    CaptureMigaServiceState = @(1, 'CaptureServiceState')
    RestoreOldMigaService = @(3393, 'RestoreServiceState')
    StopReplacementMigaService = @(3393, 'StopReplacementService')
    RestoreNewMigaService = @(3073, 'RestoreServiceState')
}
$reinstall = @(Query 'SELECT `Type`,`Source`,`Target` FROM `CustomAction` WHERE `Action` = ''SetREINSTALLMODE''' 3)
if ($reinstall.Count -ne 1 -or ($reinstall[0] -join ',') -ne '51,REINSTALLMODE,amus' -or
    $conditions.SetREINSTALLMODE -ne 'WIX_UPGRADE_DETECTED AND NOT Installed') {
    throw 'Upgrade does not replace equal-file-version binaries.'
}
foreach ($row in (Query 'SELECT `Action`,`Type`,`Source`,`Target` FROM `CustomAction`' 4)) {
    if (!$expectedServiceActions.ContainsKey($row[0])) { continue }
    $action = $expectedServiceActions[$row[0]]
    if ([int]$row[1] -ne $action[0] -or $row[2] -ne 'MigaServiceState' -or $row[3] -ne $action[1] -or
        $conditions[$row[0]] -notmatch 'WIX_UPGRADE_DETECTED AND NOT Installed') {
        throw "Unexpected service transaction action: $($row[0])"
    }
    $expectedServiceActions.Remove($row[0])
}
if ($expectedServiceActions.Count) { throw 'Missing upgrade service state actions.' }
$helper = Join-Path $BuildOutputRoot 'ServiceState\bin\x64\Release\ServiceState.dll'
$helperHash = (Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash
if ((Get-ExtractedSha256 (Join-Path $extracted 'Binary\MigaServiceState')) -ne $helperHash) {
    throw 'Packaged service-state helper does not match the build.'
}
$result = [pscustomobject]@{
    msi=[IO.Path]::GetFileName($MsiPath)
    product_version=$productVersion
    product_code=$productCode
    sha256=(Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash
    size=(Get-Item -LiteralPath $MsiPath).Length
    features=$features
    verified_file_count=$files.Count
    files=$files
    shortcut_count=$shortcuts.Count
    shortcut_directories=@($shortcuts | ForEach-Object Directory | Sort-Object)
    miga_file_association=$true
    unified_gui_contains_client_and_ssh=$true
    upgrade_reuses_service_directory=$true
    common_runtime_file_count=$runtimeFiles.Count
    unique_installed_paths=$true
    common_runtime_required_for_all_feature_selections=$true
    application_bundles_use_private_runtime_only=$true
    same_version_upgrade_inclusive=$true
    upgrade_service_transaction_sequence_verified=$true
    service_state_helper_sha256=$helperHash
    remove_existing_products_sequence=$remove
    client_service_component_guid=[string]$service.ParentNode.Guid
    wizard_skips_component_selection=$true
    wizard_install_directory='INSTALLFOLDER'
    installation_executed=$false
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $ReportDirectory 'verification.json') -Encoding utf8
$result | Select-Object msi,sha256,size,verified_file_count,shortcut_count,same_version_upgrade_inclusive,remove_existing_products_sequence,client_service_component_guid
