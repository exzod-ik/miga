function Copy-MigaAdminPackage {
    param(
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$ExpectedManifestSha256,
        [Parameter(Mandatory)][string]$ServerBinary,
        [Parameter(Mandatory)][string]$Destination
    )
    $source = (Resolve-Path -LiteralPath $Directory).ProviderPath
    $manifest = Get-Item -LiteralPath (Join-Path $source 'SHA256SUMS')
    if ($manifest.PSIsContainer -or ($manifest.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid Linux administration package manifest file.'
    }
    $manifest = $manifest.FullName
    if ((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash -ne $ExpectedManifestSha256) {
        throw 'Linux administration package manifest hash mismatch.'
    }
    $manifestText = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($manifest))
    if ($manifestText.Contains("`r")) {
        throw 'Linux administration SHA256SUMS must use LF line endings.'
    }
    if ($manifestText.EndsWith("`n")) { $manifestText = $manifestText.Substring(0, $manifestText.Length - 1) }
    $schemaPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Shared\ServerAdminPackageFiles.json'
    $schema = Get-Content -LiteralPath $schemaPath -Raw | ConvertFrom-Json
    $required = @($schema.Required)
    $allowed = $required + @($schema.LegacyOptional)
    $checksums = @{}
    foreach ($line in ($manifestText -split "`n")) {
        if ($line -cnotmatch '^([0-9a-f]{64}) [ *]([A-Za-z0-9_.-]+)$') { throw 'Invalid SHA256SUMS entry.' }
        $hash = $Matches[1]
        $name = $Matches[2]
        if ($name -cnotin $allowed -or $checksums.ContainsKey($name)) { throw "Unexpected SHA256SUMS entry: $name" }
        $checksums.Add($name, $hash)
    }
    foreach ($name in $required) {
        if (!$checksums.ContainsKey($name)) { throw "Missing Linux administration component: $name" }
    }
    if ((Get-FileHash -LiteralPath $ServerBinary -Algorithm SHA256).Hash -ne $checksums.miga_server) {
        throw 'The Linux administration package and Windows MSI must use the same server ELF.'
    }
    New-Item -ItemType Directory -Path $Destination | Out-Null
    foreach ($name in $checksums.Keys) {
        $inputFile = Get-Item -LiteralPath (Join-Path $source $name)
        if (!$inputFile.Exists -or $inputFile.PSIsContainer -or ($inputFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Invalid Linux administration package file: $name"
        }
        $outputFile = Join-Path $Destination $name
        Copy-Item -LiteralPath $inputFile.FullName -Destination $outputFile
        if ((Get-FileHash -LiteralPath $outputFile -Algorithm SHA256).Hash -ne $checksums[$name]) {
            throw "Linux administration component hash mismatch: $name"
        }
    }
    $outputManifest = Join-Path $Destination 'SHA256SUMS'
    Copy-Item -LiteralPath $manifest -Destination $outputManifest
    if ((Get-FileHash -LiteralPath $outputManifest -Algorithm SHA256).Hash -ne $ExpectedManifestSha256) {
        throw 'Linux administration package manifest changed while staging.'
    }
}
