[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ClientMsi,
    [Parameter(Mandatory)][string]$DriverMsi,
    [Parameter(Mandatory)][string]$DriverLicense
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'build-support.ps1')
$work = New-MigaBuildWorkspace $root
$previous = $env:MigaWorkRoot
try {
    Write-Warning 'LAB ONLY. Distribution blocked pending written permission to redistribute WinpkFilter and install silently.'
    $env:MigaWorkRoot = "$work\obj\"
    $wizard = "$work\wizard"
    $driver = "$work\Windows.Packet.Filter.3.6.2.1.x64.msi"
    $license = "$work\WinpkFilter.rtf"
    Copy-Item -LiteralPath $DriverMsi -Destination $driver
    Copy-Item -LiteralPath $DriverLicense -Destination $license
    if ((Get-FileHash $driver).Hash -ne '9C388C0B7F189F7FA98720BAE2CAECF7D64F30910838B80B438ECF8956B8502C' -or
        (Get-AuthenticodeSignature $driver).Status -ne 'Valid') { throw 'Untrusted WinpkFilter MSI.' }
    if ((Get-FileHash $license).Hash -ne '8AB330F7A0466E813621437AEAB3E21ED886036E0BD21FD1FA78AC32807613B7') {
        throw 'Expected original WinpkFilter 3.6.2.1 EULA.'
    }
    & "$root\MigaInstaller.Wix\tests\VerifyCapturePayload.ps1" $ClientMsi
    & dotnet build "$PSScriptRoot\Wizard.csproj" -c Release -o $wizard
    if ($LASTEXITCODE) { throw 'Wizard build failed.' }
    $wix = Join-Path $env:USERPROFILE '.nuget\packages\wixtoolset.sdk\7.0.0\tools\net472\x64\wix.exe'
    & $wix build "$PSScriptRoot\Bundle.wxs" -arch x64 -intermediateFolder "$work\burn" -o "$work\MIGA-Setup.exe" `
        -d "Wizard=$wizard" -d "ClientMsi=$ClientMsi" -d "DriverMsi=$driver" -d "DriverLicense=$license" `
        -d "MigaLicense=$root\MigaInstaller.Wix\License.rtf"
    if ($LASTEXITCODE) { throw 'Bundle build failed.' }
    & "$PSScriptRoot\VerifyBundle.ps1" "$work\MIGA-Setup.exe" $ClientMsi
    Copy-Item "$work\MIGA-Setup.exe" -Destination "$root\Build\MIGA-Setup.exe" -Force
} finally {
    $env:MigaWorkRoot = $previous
    Remove-MigaBuildWorkspace $work
}
