$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'build-support.ps1')
$work = New-MigaBuildWorkspace $root
$profilePath = $env:USERPROFILE
try {
    $env:USERPROFILE = $work
    $release = Join-Path $work 'miga_android/release.ps1'
    $server = Join-Path $work 'Build/miga_server/bin/x64/Release/miga_server'
    New-Item -ItemType Directory -Path (Split-Path $release), (Split-Path $server) -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'release.ps1') -Destination $release
    Set-Content -LiteralPath $server -Value 'stale server'
    $wrongHash = (Get-FileHash -LiteralPath $server -Algorithm SHA256).Hash
    foreach ($inputPath in @('', $server)) {
        foreach ($hash in @('', $wrongHash)) {
            try {
                & $release -ServerBinary $inputPath -ServerSha256 $hash
                throw 'An unapproved server was accepted.'
            } catch {
                if ($_.Exception.Message -notlike 'Unapproved Linux server*') { throw }
            }
        }
    }
    Write-Output 'Rejected a stale default and explicit server with missing and self-supplied checksums.'
} finally {
    $env:USERPROFILE = $profilePath
    Remove-MigaBuildWorkspace $work
}
