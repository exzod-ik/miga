param(
    [switch] $CreateKey,
    [switch] $RevealPassword,
    [switch] $SkipCoreTests,
    [string] $ServerBinary = $env:MIGA_SERVER_ELF,
    [string] $ServerSha256 = $env:MIGA_SERVER_SHA256
)

$ErrorActionPreference = 'Stop'
$privateDirectory = Join-Path $env:USERPROFILE '.miga\android-release'
$keyFile = Join-Path $privateDirectory 'release.p12'
$passwordFile = Join-Path $privateDirectory 'password.dpapi'
$keyAlias = 'miga-android'

if ($CreateKey -and $RevealPassword) { throw 'Choose only one action.' }

if ($CreateKey) {
    if ((Test-Path -LiteralPath $keyFile) -or (Test-Path -LiteralPath $passwordFile)) {
        throw 'Release signing material already exists; refusing to replace it.'
    }

    New-Item -ItemType Directory -Path $privateDirectory -Force | Out-Null
    $password = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))
    $previousStorePassword = [Environment]::GetEnvironmentVariable('MIGA_RELEASE_STORE_PASSWORD', 'Process')
    $previousKeyPassword = [Environment]::GetEnvironmentVariable('MIGA_RELEASE_KEY_PASSWORD', 'Process')
    try {
        $env:MIGA_RELEASE_STORE_PASSWORD = $password
        $env:MIGA_RELEASE_KEY_PASSWORD = $password
        & keytool -genkeypair -alias $keyAlias -keyalg RSA -keysize 4096 -validity 10000 `
            -dname 'CN=M.I.G.A. Android' -storetype PKCS12 -keystore $keyFile `
            -storepass:env MIGA_RELEASE_STORE_PASSWORD -keypass:env MIGA_RELEASE_KEY_PASSWORD -noprompt
        if ($LASTEXITCODE -ne 0) { throw 'keytool failed to create the release key.' }

        $plainBytes = [Text.Encoding]::UTF8.GetBytes($password)
        try {
            $protectedBytes = [Security.Cryptography.ProtectedData]::Protect(
                $plainBytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
            [IO.File]::WriteAllBytes($passwordFile, $protectedBytes)
        } finally {
            [Array]::Clear($plainBytes, 0, $plainBytes.Length)
        }
        Write-Output "Release key created at $keyFile"
    } finally {
        [Environment]::SetEnvironmentVariable('MIGA_RELEASE_STORE_PASSWORD', $previousStorePassword, 'Process')
        [Environment]::SetEnvironmentVariable('MIGA_RELEASE_KEY_PASSWORD', $previousKeyPassword, 'Process')
        $password = $null
    }
    return
}

if (!$RevealPassword) {
    $approvedServerSha256 = '72419517cd3c790e17529965162ff65559cbfda78ebb5570740c385c8b530056'
    if (!$ServerBinary) {
        $ServerBinary = Join-Path $PSScriptRoot '../Build/miga_server/bin/x64/Release/miga_server'
    }
    if (!(Test-Path -LiteralPath $ServerBinary -PathType Leaf)) {
        throw 'Supply the approved Linux x86-64 server with -ServerBinary.'
    }
    if (($ServerSha256 -and $ServerSha256 -ne $approvedServerSha256) -or
        (Get-FileHash -LiteralPath $ServerBinary -Algorithm SHA256).Hash -ne $approvedServerSha256) {
        throw "Unapproved Linux server. Expected release SHA-256 $approvedServerSha256."
    }
    $ServerSha256 = $approvedServerSha256
}

if (-not (Test-Path -LiteralPath $keyFile) -or -not (Test-Path -LiteralPath $passwordFile)) {
    throw 'Release key is missing. Run .\release.ps1 -CreateKey first.'
}

$protectedBytes = [IO.File]::ReadAllBytes($passwordFile)
$plainBytes = [Security.Cryptography.ProtectedData]::Unprotect(
    $protectedBytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
$environmentNames = @('MIGA_RELEASE_STORE_FILE', 'MIGA_RELEASE_STORE_PASSWORD', 'MIGA_RELEASE_KEY_ALIAS', 'MIGA_RELEASE_KEY_PASSWORD')
$previousEnvironment = @{}
$environmentWasSet = $false
$work = $null
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot 'build-support.ps1')
try {
    $password = [Text.Encoding]::UTF8.GetString($plainBytes)
    if ($RevealPassword) {
        Write-Output $password
        return
    }
    foreach ($name in $environmentNames) {
        $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    $environmentWasSet = $true
    $env:MIGA_RELEASE_STORE_FILE = $keyFile
    $env:MIGA_RELEASE_STORE_PASSWORD = $password
    $env:MIGA_RELEASE_KEY_ALIAS = $keyAlias
    $env:MIGA_RELEASE_KEY_PASSWORD = $password
    $tasks = @(':app:testSelfHostedDebugUnitTest', ':app:testGooglePlayDebugUnitTest',
        ':app:lintSelfHostedRelease', ':app:lintGooglePlayRelease',
        ':app:assembleSelfHostedRelease', ':app:bundleGooglePlayRelease')
    if (-not $SkipCoreTests) { $tasks = @(':core:test') + $tasks }
    $work = New-MigaBuildWorkspace $repoRoot
    $assets = Join-Path $work 'assets'
    & python (Join-Path $repoRoot 'miga_server/build-vpn-install-bundle.py') --server $ServerBinary --server-sha256 $ServerSha256 --assets-dir $assets
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate the Linux VPN installation assets.' }
    & (Join-Path $PSScriptRoot 'gradle-run.ps1') -p $PSScriptRoot -g (Join-Path $env:USERPROFILE '.gradle') "-PmigaServerAssets=$assets" --offline @tasks --console=plain
    if ($LASTEXITCODE -ne 0) { throw "Release build failed with exit code $LASTEXITCODE" }
} finally {
    [Array]::Clear($plainBytes, 0, $plainBytes.Length)
    $password = $null
    if ($environmentWasSet) {
        foreach ($name in $environmentNames) {
            [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name], 'Process')
        }
    }
    if ($work) { Remove-MigaBuildWorkspace $work }
}
