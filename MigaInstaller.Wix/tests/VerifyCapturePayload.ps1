param([Parameter(Mandatory)][string]$MsiPath)
$ErrorActionPreference = 'Stop'
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.OpenDatabase((Resolve-Path -LiteralPath $MsiPath).Path, 0)
$view = $database.OpenView('SELECT `FileName` FROM `File`')
$view.Execute()
$names = while ($row = $view.Fetch()) { ($row.StringData(1) -split '\|')[-1] }
foreach ($file in 'NDISAPI-LICENSE.txt', 'WinDivert.dll', 'WinDivert64.sys', 'WinDivert-LICENSE.txt') {
    if ($file -notin $names) { throw "Missing capture payload: $file" }
}
