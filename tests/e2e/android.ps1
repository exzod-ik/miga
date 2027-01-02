#requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$Adb,
    [Parameter(Mandatory)][string]$Serial,
    [Parameter(Mandatory)][ValidateRange(0, 10000)][int]$AndroidUser,
    [Parameter(Mandatory)][string]$Config,
    [Parameter(Mandatory)][ValidateSet('provision', 'reject-unreachable-bind', 'transport')][string]$Suite,
    [string]$Invitation
)

$ErrorActionPreference = 'Stop'
$adbPath = (Get-Command $Adb -CommandType Application).Source
$package = 'org.miga.android.selfhosted.e2e'
$testPackage = "$package.test"
$configPath = (Resolve-Path -LiteralPath $Config).Path
$invitationPath = if ($Suite -eq 'transport') { (Resolve-Path -LiteralPath $Invitation).Path }
if ((& $adbPath -s $Serial get-state).Trim() -ne 'device') { throw 'The selected Android device is not ready.' }

foreach ($required in @($package, $testPackage)) {
    $apk = & $adbPath -s $Serial shell pm path --user $AndroidUser $required
    if ($LASTEXITCODE -ne 0 -or $apk -notmatch '^package:') { throw "Missing test APK for Android user: $required" }
}

function Send-TestFile([string]$File, [string]$RemoteName) {
    $contents = [IO.File]::ReadAllText($File, [Text.Encoding]::UTF8)
    $contents | & $adbPath -s $Serial shell -T "run-as $package --user $AndroidUser sh -c 'umask 077; mkdir -p files && cat > files/$RemoteName'" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not stage Android test input: $RemoteName" }
}

try {
    Send-TestFile $configPath 'e2e.json'
    if ($invitationPath) { Send-TestFile $invitationPath 'e2e.miga' }
    $info = [Diagnostics.ProcessStartInfo]::new($adbPath)
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argument in @('-s', $Serial, 'shell', 'am', 'instrument', '--user', "$AndroidUser",
            '-w', '-r', '-e', 'suite', $Suite, "$testPackage/org.miga.android.EndToEndInstrumentation")) {
        $info.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($info)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(540000)) {
            $process.Kill()
            $process.WaitForExit()
            & $adbPath -s $Serial shell am force-stop --user $AndroidUser $package | Out-Null
            throw 'Android end-to-end test timed out.'
        }
        $null = $stderr.GetAwaiter().GetResult()
        $output = $stdout.GetAwaiter().GetResult()
        $passed = [regex]::Escape($Suite)
        if ($process.ExitCode -ne 0 -or $output -notmatch '(?m)^INSTRUMENTATION_CODE:\s*-1\s*$' -or
            $output -notmatch "(?m)^INSTRUMENTATION_RESULT: passed=$passed\s*$") {
            $failure = ($output -split '\r?\n' | Where-Object { $_ -match '^INSTRUMENTATION_RESULT: failed=' } | Select-Object -Last 1)
            throw "Android suite failed: $Suite. $failure"
        }
        Write-Output "PASS Android $Suite"
    } finally {
        $process.Dispose()
    }
} finally {
    & $adbPath -s $Serial shell -T "run-as $package --user $AndroidUser rm -f files/e2e.json files/e2e.miga" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not remove Android test input files.' }
}
