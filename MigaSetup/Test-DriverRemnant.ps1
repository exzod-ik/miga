param([Parameter(Mandatory)][string]$Wizard)

$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) { throw 'Run in 64-bit PowerShell.' }
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path $Wizard).Path)
$probe = $assembly.GetType('DriverProbe', $true)
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\MIGA\Installer')
try {
    if ($null -ne $key -and $null -ne $key.GetValue('RemovedWinpkFilter')) {
        throw 'This test requires a separately removed driver without a removal receipt.'
    }
} finally {
    if ($key) { $key.Dispose() }
}
if (!$probe.GetMethod('Inactive', [Reflection.BindingFlags]'NonPublic,Static').Invoke($null, @()) -or
    !$probe::FileIdentity()) {
    throw 'This test requires an inactive bundled ndisrd.sys after MSI removal.'
}
if (!$probe::Matches($null, $false)) { throw 'Setup blocked an inactive bundled driver remnant.' }
if (!$probe::Matches($null, $true)) { throw 'Pre-MSI check blocked an inactive bundled driver remnant.' }
'Inactive bundled driver remnant accepted.'
