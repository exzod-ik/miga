[CmdletBinding()]
param(
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$ProductVersion = '1.4.1',
    [string]$ServerBinary,
    [string]$ServerOpenSslLicense,
    [string]$VisualStudioPath,
    [string]$CrtDirectory,
    [string]$DotNetRoot = (Split-Path (Get-Command dotnet -ErrorAction Stop).Source -Parent),
    [string]$DotNetRuntimeVersion = '10.0.14',
    [string]$WinDivertArchive,
    [string]$OutputDirectory,
    [string]$DriverMsi = $env:MigaDriverMsi,
    [string]$DriverLicense = $env:MigaDriverLicense,
    [string]$VerificationDirectory,
    [string]$StageForWix,
    [switch]$Verify
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repoRoot = Split-Path $PSScriptRoot -Parent
if (!$StageForWix -and (!$DriverMsi -or !$DriverLicense)) {
    throw 'Specify -DriverMsi and -DriverLicense or set MigaDriverMsi and MigaDriverLicense.'
}
if (!$PSBoundParameters.ContainsKey('DotNetRoot') -and
    !(Test-Path -LiteralPath (Join-Path $DotNetRoot "host\fxr\$DotNetRuntimeVersion\hostfxr.dll"))) {
    $localRuntime = Join-Path $repoRoot "Artifacts\toolchains\dotnet-$DotNetRuntimeVersion"
    if (Test-Path -LiteralPath (Join-Path $localRuntime "host\fxr\$DotNetRuntimeVersion\hostfxr.dll")) {
        $DotNetRoot = $localRuntime
    }
}
if (!$ServerOpenSslLicense) { $ServerOpenSslLicense = Join-Path $PSScriptRoot 'OpenSSL-LICENSE.txt' }
if (!(Test-Path -LiteralPath $ServerOpenSslLicense -PathType Leaf)) { throw 'Missing OpenSSL license matching the Linux server.' }
if (!$ServerBinary) {
    $ServerBinary = Join-Path $repoRoot 'Build\miga_server\bin\x64\Release\miga_server'
}
if (!(Test-Path -LiteralPath $ServerBinary -PathType Leaf)) {
    throw 'Build the Linux server first, or specify -ServerBinary with its ELF executable.'
}
$serverStream = [IO.File]::OpenRead($ServerBinary)
try {
    $magic = New-Object byte[] 4
    if ($serverStream.Read($magic, 0, 4) -ne 4 -or [BitConverter]::ToString($magic) -ne '7F-45-4C-46') {
        throw 'ServerBinary must be a Linux ELF executable.'
    }
} finally { $serverStream.Dispose() }
if (!$VisualStudioPath) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $VisualStudioPath = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($LASTEXITCODE -ne 0 -or !$VisualStudioPath) { throw 'Visual Studio C++ build tools not found.' }
}
$msbuild = Join-Path $VisualStudioPath 'MSBuild\Current\Bin\amd64\MSBuild.exe'
if (!$CrtDirectory) {
    $redistRoot = Join-Path $VisualStudioPath 'VC\Redist\MSVC'
    $redistVersion = Get-ChildItem -LiteralPath $redistRoot -Directory |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+$' } |
        Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    $crt = Get-ChildItem -LiteralPath (Join-Path $redistVersion.FullName 'x64') -Directory -Filter 'Microsoft.VC*.CRT' |
        Select-Object -First 1
    $CrtDirectory = $crt.FullName
}
foreach ($required in @('msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll')) {
    if (!(Test-Path -LiteralPath (Join-Path $CrtDirectory $required))) { throw "Missing CRT file: $required" }
}
. (Join-Path $repoRoot 'build-support.ps1')
$work = New-MigaBuildWorkspace $repoRoot
$previousWork = $env:MigaWorkRoot
$previousOutput = $env:MigaOutputRoot
$previousWinDivert = $env:MigaWinDivertDirectory
try {
    $env:MigaWorkRoot = (Join-Path $work 'obj') + '\'
    $env:MigaOutputRoot = (Join-Path $work 'packages') + '\'
    # Fresh staging prevents obsolete files from entering the package. No local configs are copied.
    $payload = Join-Path $work 'payload'
    New-Item -ItemType Directory -Path $payload -Force | Out-Null
    & (Join-Path $PSScriptRoot 'prepare-runtime.ps1') -Destination (Join-Path $payload 'Runtime') -RuntimeVersion $DotNetRuntimeVersion -DotNetRoot $DotNetRoot
    if (!$env:MigaWinDivertDirectory) { $env:MigaWinDivertDirectory = Join-Path $repoRoot 'miga_client\windivert\x64' }
    $winDivertLicense = Join-Path $PSScriptRoot 'WinDivert-LICENSE.txt'
    if ($WinDivertArchive) {
        $env:MigaWinDivertDirectory = Join-Path $work 'windivert'
        & (Join-Path $repoRoot 'dependencies\prepare-windivert.ps1') -Archive $WinDivertArchive -Destination $env:MigaWinDivertDirectory
        $winDivertLicense = Join-Path $env:MigaWinDivertDirectory 'WinDivert-LICENSE.txt'
    }
    foreach ($name in @('WinDivert.lib', 'WinDivert.dll', 'WinDivert64.sys')) {
        $file = Join-Path $env:MigaWinDivertDirectory $name
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing WinDivert file: $file" }
    }
    if (!(Test-Path -LiteralPath $winDivertLicense -PathType Leaf)) { throw "Missing WinDivert license: $winDivertLicense" }
    & (Join-Path $repoRoot 'dependencies\build-windows.ps1') -MSBuild $msbuild
    if ($LASTEXITCODE -ne 0) { throw 'Protocol v2 static dependency build failed.' }
    $clientPublishDir = Join-Path $payload 'Client'
    $publishOptions = @('--configuration', 'Release', "/p:Version=$ProductVersion", "/p:FileVersion=$ProductVersion.0", "/p:AssemblyVersion=$ProductVersion.0", '--runtime', 'win-x64', '--self-contained', 'false', '/p:PublishSingleFile=true', '/p:IncludeNativeLibrariesForSelfExtract=true', '/p:EnableCompressionInSingleFile=false', '/p:AppHostDotNetSearch=AppRelative', '/p:AppHostRelativeDotNet=Runtime', "/p:RuntimeFrameworkVersion=$DotNetRuntimeVersion")
    & dotnet publish (Join-Path $repoRoot 'MIGA Agent\MIGA Agent.csproj') @publishOptions /p:PublishReadyToRun=true "/p:SolutionDir=$repoRoot\" --output $clientPublishDir
    if ($LASTEXITCODE -ne 0) { throw 'Client publication failed.' }
    $diagnosticsPublishDir = Join-Path $payload 'Diagnostics'
    & dotnet publish (Join-Path $repoRoot 'miga_diagnostics\miga_diagnostics.csproj') @publishOptions --output $diagnosticsPublishDir
    if ($LASTEXITCODE -ne 0) { throw 'Diagnostics publication failed.' }
    $stamp = New-MigaClientVersionTargets -Directory $work -ProductVersion $ProductVersion
    & $msbuild (Join-Path $repoRoot 'miga_client\miga_client.vcxproj') "/p:ForceImportBeforeCppTargets=$stamp" /t:Build /p:Configuration=Release /p:Platform=x64 /p:PreferredToolArchitecture=x64 "/p:SolutionDir=$repoRoot\" /m
    if ($LASTEXITCODE -ne 0) { throw 'Client build failed.' }
    $clientOutput = Join-Path $env:MigaOutputRoot 'miga_client\bin\x64\Release'
    Copy-Item -LiteralPath (Join-Path $clientOutput 'miga_client.exe') -Destination $payload
    foreach ($driverFile in @('WinDivert.dll', 'WinDivert64.sys')) {
        Copy-Item -LiteralPath (Join-Path $env:MigaWinDivertDirectory $driverFile) -Destination $payload
    }
    Copy-Item -LiteralPath $winDivertLicense -Destination $payload
    Copy-Item -LiteralPath (Join-Path $clientOutput 'NDISAPI-LICENSE.txt') -Destination $payload
    Get-ChildItem -LiteralPath $CrtDirectory -File -Filter '*.dll' | Copy-Item -Destination $payload
    Copy-Item -LiteralPath $ServerBinary -Destination (Join-Path $payload 'miga_server')
    $serverScripts = Join-Path $repoRoot 'miga_server'
    foreach ($name in @('install.sh', 'install-v2.sh', 'update-v2.py', 'ServerVersion.inc', 'prepare-dependencies.sh')) {
        Copy-Item -LiteralPath (Join-Path $serverScripts $name) -Destination $payload
    }
    Copy-Item -LiteralPath (Join-Path $repoRoot 'dependencies\libsodium-1.0.22\LICENSE') -Destination (Join-Path $payload 'libsodium-LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $repoRoot 'dependencies\noise-c-cfe25410979a87391bb9ac8d4d4bef64e9f268c6\COPYING') -Destination (Join-Path $payload 'Noise-C-LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE.txt') -Destination $payload
    Copy-Item -LiteralPath $ServerOpenSslLicense -Destination (Join-Path $payload 'OpenSSL-LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ZXing-LICENSE.txt') -Destination $payload
    & $msbuild (Join-Path $PSScriptRoot 'ServiceState.vcxproj') /t:Build /p:Configuration=Release /p:Platform=x64 /p:PreferredToolArchitecture=x64
    if ($LASTEXITCODE -ne 0) { throw 'Installer service-state helper build failed.' }
    & $msbuild (Join-Path $PSScriptRoot 'MigaUpdater.vcxproj') /t:Build /p:Configuration=Release /p:Platform=x64 /p:PreferredToolArchitecture=x64
    if ($LASTEXITCODE -ne 0) { throw 'Updater build failed.' }
    Copy-Item -LiteralPath (Join-Path $env:MigaOutputRoot 'MigaUpdater\bin\x64\Release\MigaUpdater.exe') -Destination $payload
    if ($StageForWix) {
        New-Item -ItemType Directory -Path $StageForWix -ErrorAction Stop | Out-Null
        Copy-Item -LiteralPath (Join-Path $env:MigaOutputRoot 'ServiceState\bin\x64\Release\ServiceState.dll') -Destination $StageForWix
        Copy-Item -LiteralPath $payload -Destination $StageForWix -Recurse
        return
    }
    & dotnet build (Join-Path $PSScriptRoot 'MigaInstaller.Wix.wixproj') --configuration Release "/p:ProductVersion=$ProductVersion" "/p:PayloadDir=$payload" "/p:ClientPublishDir=$clientPublishDir" "/p:DotNetRuntimeVersion=$DotNetRuntimeVersion"
    if ($LASTEXITCODE -ne 0) { throw 'WiX build failed.' }
    $relativePackage = "MigaInstaller.Wix\bin\Release\ru-RU\MIGA-$ProductVersion-x64.msi"
    $package = Join-Path $env:MigaOutputRoot $relativePackage
    if (!$OutputDirectory) { $OutputDirectory = Join-Path $repoRoot 'Build\MigaInstaller.Wix\bin\Release\ru-RU' }
    if ($Verify) {
        $verificationWork = Join-Path $work 'verification'
        $verifyShell = if ($PSVersionTable.PSEdition -eq 'Core') { (Get-Process -Id $PID).Path } else { (Get-Command pwsh.exe -ErrorAction Stop).Source }
        & $verifyShell -NoProfile -File (Join-Path $PSScriptRoot 'tests\VerifyPackage.ps1') -MsiPath $package -PayloadDir $payload -BuildOutputRoot $env:MigaOutputRoot -RuntimeVersion $DotNetRuntimeVersion -ReportDirectory $verificationWork
        if ($LASTEXITCODE -ne 0) { throw 'MSI payload verification failed.' }
    }
    & (Join-Path $repoRoot 'MigaSetup\build-lab.ps1') -ClientMsi $package -DriverMsi $DriverMsi -DriverLicense $DriverLicense -OutputDirectory $OutputDirectory -Updater "$payload\MigaUpdater.exe"
    if ($Verify) {
        if (!$VerificationDirectory) { $VerificationDirectory = Join-Path $repoRoot 'Artifacts\msi-verification' }
        New-Item -ItemType Directory -Path $VerificationDirectory -Force | Out-Null
        $report = Join-Path (Resolve-Path -LiteralPath $VerificationDirectory).ProviderPath 'verification.json'
        Copy-Item -LiteralPath (Join-Path $verificationWork 'verification.json') -Destination $report -Force
        Write-Host "MSI verification report: $report"
    }
} finally {
    $env:MigaWorkRoot = $previousWork
    $env:MigaOutputRoot = $previousOutput
    $env:MigaWinDivertDirectory = $previousWinDivert
    Remove-MigaBuildWorkspace $work
}
