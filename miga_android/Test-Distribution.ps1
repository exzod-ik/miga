#requires -Version 7.0
param(
    [string] $Apk = "$PSScriptRoot/../Build/android/app/outputs/apk/selfHosted/release/app-selfHosted-release.apk",
    [string] $Bundle = "$PSScriptRoot/../Build/android/app/outputs/bundle/googlePlayRelease/app-googlePlay-release.aab"
)

$ErrorActionPreference = 'Stop'

function Test-MigaDistribution([string] $Path, [bool] $SelfHosted) {
    $archive = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Path).Path)
    try {
        $manifest = if ($SelfHosted) { 'AndroidManifest.xml' } else { 'base/manifest/AndroidManifest.xml' }
        $entry = $archive.GetEntry($manifest)
        if (!$entry) { throw "Missing $manifest in $Path" }
        $stream = $entry.Open()
        try {
            $memory = [IO.MemoryStream]::new()
            $stream.CopyTo($memory)
            $content = [Text.Encoding]::Latin1.GetString($memory.ToArray()).Replace([string][char]0, '')
            $memory.Dispose()
        } finally { $stream.Dispose() }

        foreach ($name in 'android.permission.REQUEST_INSTALL_PACKAGES', 'org.miga.android.UpdateReceiver') {
            if ($content.Contains($name) -ne $SelfHosted) { throw "Unexpected manifest entry state for $name in $Path" }
        }

        $dex = @($archive.Entries | Where-Object { $_.FullName -match '^(base/dex/)?classes[0-9]*\.dex$' })
        if (!$dex.Count) { throw "Missing DEX in $Path" }
        $updater = $false
        foreach ($entry in $dex) {
            $reader = [IO.StreamReader]::new($entry.Open(), [Text.Encoding]::Latin1, $false)
            try {
                if ($reader.ReadToEnd().Contains('api.php?action=update&platform=android')) { $updater = $true }
            } finally { $reader.Dispose() }
        }
        if ($updater -ne $SelfHosted) { throw "Unexpected update endpoint state in $Path" }
        Write-Output "Distribution checks passed for $Path"
    } finally { $archive.Dispose() }
}

Test-MigaDistribution $Apk $true
Test-MigaDistribution $Bundle $false
