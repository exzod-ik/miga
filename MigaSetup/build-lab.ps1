[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ClientMsi,
    [string]$DriverMsi = $env:MigaDriverMsi,
    [string]$DriverLicense = $env:MigaDriverLicense,
    [string]$Updater,
    [string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (!$DriverMsi -or !$DriverLicense) { throw 'Set MigaDriverMsi and MigaDriverLicense to the WinpkFilter MSI and EULA paths.' }
if (!$OutputDirectory) { $OutputDirectory = Join-Path $root 'Build' }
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
    & pwsh.exe -NoProfile -File "$root\MigaInstaller.Wix\tests\VerifyCapturePayload.ps1" -MsiPath $ClientMsi
    if ($LASTEXITCODE) { throw 'Capture payload verification failed.' }
    & dotnet build "$PSScriptRoot\Wizard.csproj" -c Release -o $wizard
    if ($LASTEXITCODE) { throw 'Wizard build failed.' }
    $wix = Join-Path $env:USERPROFILE '.nuget\packages\wixtoolset.sdk\7.0.0\tools\net472\x64\wix.exe'
    & $wix build "$PSScriptRoot\Bundle.wxs" -arch x64 -intermediateFolder "$work\burn" -o "$work\MIGA-Setup.exe" `
        -d "Wizard=$wizard" -d "ClientMsi=$ClientMsi" -d "DriverMsi=$driver" -d "DriverLicense=$license" `
        -d "MigaLicense=$root\MigaInstaller.Wix\License.rtf" -d "MigaIcon=$root\MIGA Agent\Icon.ico"
    if ($LASTEXITCODE) { throw 'Bundle build failed.' }
    if (Test-Path -LiteralPath "$env:USERPROFILE\.miga\windows-release\signing-key.dpapi") {
        if (!$Updater -or !(Test-Path -LiteralPath $Updater -PathType Leaf)) { throw 'Missing MigaUpdater.exe for signed bundle verification.' }
        $sign = "$root\MigaInstaller.Wix\sign-msi.ps1"
        $engine = "$work\engine.exe"
        $unsigned = "$work\unsigned.exe"
        $setup = "$work\MIGA-Setup.exe"
        New-Item -ItemType Directory -Path "$work\detach","$work\reattach" | Out-Null
        Move-Item -LiteralPath $setup -Destination $unsigned
        & $wix burn detach $unsigned -engine $engine -intermediateFolder "$work\detach"
        if ($LASTEXITCODE) { throw 'Burn detach failed.' }
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sign -MsiPath $engine
        if ($LASTEXITCODE) { throw 'Engine signing failed.' }
        & $wix burn reattach $unsigned -engine $engine -o $setup -intermediateFolder "$work\reattach"
        if ($LASTEXITCODE) { throw 'Burn reattach failed.' }
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sign -MsiPath $setup
        if ($LASTEXITCODE) { throw 'Bundle signing failed.' }
        $version = (Get-Item -LiteralPath $setup).VersionInfo.ProductVersion
        & $Updater --verify-msi $ClientMsi $version | Out-Null
        if ($LASTEXITCODE) { throw 'MSI signature or version mismatch.' }
        & $Updater --verify $setup $version | Out-Null
        if ($LASTEXITCODE) { throw "Updater rejected signed bundle: $LASTEXITCODE" }
        & $Updater --verify $setup "$version.1" | Out-Null
        if ($LASTEXITCODE -ne 1620) { throw 'Unexpected bundle version accepted.' }
        $damaged = "$work\damaged.exe"
        Copy-Item -LiteralPath $setup -Destination $damaged
        $stream = [IO.File]::Open($damaged,'Open','ReadWrite','None')
        try {
            $stream.Position = [long]($stream.Length / 2)
            $byte = $stream.ReadByte()
            $stream.Position--
            $stream.WriteByte($byte -bxor 1)
        } finally { $stream.Dispose() }
        & $Updater --verify $damaged $version | Out-Null
        if ($LASTEXITCODE -ne 13) { throw 'Damaged bundle was not rejected.' }
    } else {
        Write-Warning 'Unsigned lab bundle. In-app updates require the release key.'
    }
    & "$PSScriptRoot\VerifyBundle.ps1" "$work\MIGA-Setup.exe" $ClientMsi
    $destination = New-Item -ItemType Directory -Path $OutputDirectory -Force
    $bundle = Join-Path $destination.FullName 'MIGA-Setup.exe'
    Copy-Item -LiteralPath "$work\MIGA-Setup.exe" -Destination $bundle -Force
    Write-Output $bundle
} finally {
    $env:MigaWorkRoot = $previous
    Remove-MigaBuildWorkspace $work
}
