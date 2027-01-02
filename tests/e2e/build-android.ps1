#requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$ServerBinary,
    [string]$Python = 'python'
)

$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $repository 'build-support.ps1')
$binary = (Resolve-Path -LiteralPath $ServerBinary).Path
$digest = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
$work = New-MigaBuildWorkspace $repository
$previous = $env:MIGA_ANDROID_WORKSPACE
$android = Join-Path $repository 'miga_android'
try {
    $assets = Join-Path $work 'assets'
    & $Python -B (Join-Path $repository 'miga_server/build-vpn-install-bundle.py') --server $binary --server-sha256 $digest --assets-dir $assets
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the Linux bundle for Android.' }
    $env:MIGA_ANDROID_WORKSPACE = $work
    $gradleArgs = @('--offline', '--no-daemon', '--project-cache-dir', (Join-Path $work 'cache'),
        "-Pkotlin.project.persistent.dir=$work\kotlin", "-PmigaServerAssets=$assets", '-PmigaE2e=true',
        ':devicechecks:assembleDebug', ':app:assembleSelfHostedDebug', ':app:assembleSelfHostedDebugAndroidTest', ':app:testSelfHostedDebugUnitTest')
    Push-Location -LiteralPath $android
    try {
        & (Join-Path $android 'gradlew.bat') @gradleArgs
        if ($LASTEXITCODE -ne 0) { throw 'Android end-to-end APK build failed.' }
    } finally {
        Pop-Location
    }
    $output = Join-Path $repository ('Build/android/e2e/' + (Split-Path $work -Leaf))
    New-Item -ItemType Directory -Path $output | Out-Null
    Copy-Item -LiteralPath (Join-Path $work 'app/outputs/apk/selfHosted/debug/app-selfHosted-debug.apk') -Destination (Join-Path $output 'app-debug.apk')
    Copy-Item -LiteralPath (Join-Path $work 'app/outputs/apk/androidTest/selfHosted/debug/app-selfHosted-debug-androidTest.apk') -Destination (Join-Path $output 'app-debug-androidTest.apk')
    Copy-Item -LiteralPath (Join-Path $work 'devicechecks/outputs/apk/debug/devicechecks-debug.apk') -Destination $output
    Write-Output $output
} finally {
    $env:MIGA_ANDROID_WORKSPACE = $previous
    Remove-MigaBuildWorkspace $work
}
