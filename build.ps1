[CmdletBinding()]
param(
    [ValidateSet('Windows','Client','Diagnostics','Server','Android','Installer')]
    [string]$Target = 'Windows',
    [ValidateSet('Debug','Release')]
    [string]$Configuration = 'Release',
    [string]$ServerOpenSslRoot = $env:MIGA_SERVER_OPENSSL_ROOT,
    [string]$WinDivertArchive
)
$ErrorActionPreference = 'Stop'
if ($Target -eq 'Installer') {
    & (Join-Path $PSScriptRoot 'MigaInstaller.Wix\build.ps1') -WinDivertArchive $WinDivertArchive
    return
}
if ($Target -eq 'Android') {
    if ($Configuration -eq 'Debug') {
        $android = Join-Path $PSScriptRoot 'miga_android'
        & (Join-Path $android 'gradlew.bat') -p $android :core:jar :app:assembleDebug :devicechecks:assembleDebug
        if ($LASTEXITCODE -ne 0) { throw 'Android build failed.' }
    } else {
        & (Join-Path $PSScriptRoot 'miga_android\release.ps1')
    }
    return
}
. (Join-Path $PSScriptRoot 'build-support.ps1')
$vswhere = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Microsoft Visual Studio\Installer\vswhere.exe'
if ($Target -eq 'Server') {
    $instances = & $vswhere -all -sort -prerelease -products '*' -property installationPath
    if ($LASTEXITCODE -ne 0) { throw 'Visual Studio discovery failed.' }
    $vs = $instances | Where-Object {
        (Test-Path -LiteralPath (Join-Path $_ 'MSBuild\Current\Bin\amd64\MSBuild.exe') -PathType Leaf) -and
        (Get-ChildItem -LiteralPath (Join-Path $_ 'MSBuild\Microsoft\VC') -Directory -ErrorAction SilentlyContinue | Where-Object {
            Test-Path -LiteralPath (Join-Path $_.FullName 'Application Type\Linux\1.0\Linux.targets') -PathType Leaf
        } | Select-Object -First 1)
    } | Select-Object -First 1
    if (!$vs) { throw 'Visual Studio C++ Linux build tools not found.' }
} else {
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($LASTEXITCODE -ne 0 -or !$vs) { throw 'Visual Studio C++ build tools not found.' }
}
$msbuild = Join-Path $vs 'MSBuild\Current\Bin\amd64\MSBuild.exe'
$work = New-MigaBuildWorkspace $PSScriptRoot
$previousWork = $env:MigaWorkRoot
$previousWinDivert = $env:MigaWinDivertDirectory
try {
    $env:MigaWorkRoot = $work + '\'
    $managed = switch ($Target) {
        Windows { 'MIGA Agent\MIGA Agent.csproj'; 'miga_diagnostics\miga_diagnostics.csproj' }
        Diagnostics { 'miga_diagnostics\miga_diagnostics.csproj' }
    }
    foreach ($project in $managed) {
        & dotnet build (Join-Path $PSScriptRoot $project) --configuration $Configuration
        if ($LASTEXITCODE -ne 0) { throw "Build failed: $project" }
    }
    if ($Target -in @('Windows','Client','Server')) {
        $name = if ($Target -eq 'Server') { 'miga_server' } else { 'miga_client' }
        $project = Join-Path $PSScriptRoot "$name\$name.vcxproj"
        $options = @("/p:Configuration=$Configuration", '/p:Platform=x64', '/p:PreferredToolArchitecture=x64')
        if ($Target -eq 'Server') {
            $run = Split-Path $work -Leaf
            $options += "/p:SolutionDir=$PSScriptRoot\", "/p:MigaRemoteWorkId=$run"
            if ($ServerOpenSslRoot) {
                $options += "/p:MigaOpenSslIncludeDirectory=$ServerOpenSslRoot/include"
                $options += "/p:MigaOpenSslLibraryDirectory=$ServerOpenSslRoot/lib"
            }
            try {
                & $msbuild $project /t:Build @options /m
                if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
            } finally {
                & $msbuild $project /t:RemotePostBuildEvent @options /p:MigaCleanRemoteWork=true
                if ($LASTEXITCODE -ne 0) { Write-Warning "Remote intermediate cleanup failed for build $run." }
            }
        } else {
            if ($WinDivertArchive) {
                $env:MigaWinDivertDirectory = Join-Path $work 'windivert'
                & (Join-Path $PSScriptRoot 'dependencies\prepare-windivert.ps1') -Archive $WinDivertArchive -Destination $env:MigaWinDivertDirectory
            }
            & (Join-Path $PSScriptRoot 'dependencies\build-windows.ps1') -MSBuild $msbuild
            & $msbuild $project /t:Build @options /m
            if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
        }
    }
} finally {
    $env:MigaWorkRoot = $previousWork
    $env:MigaWinDivertDirectory = $previousWinDivert
    Remove-MigaBuildWorkspace $work
}
