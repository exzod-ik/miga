function Copy-MigaAdminPackage {
    param(
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$ExpectedManifestSha256,
        [Parameter(Mandatory)][string]$ServerBinary,
        [Parameter(Mandatory)][string]$Destination
    )
    $source = (Resolve-Path -LiteralPath $Directory).ProviderPath
    $manifest = Join-Path $source 'SHA256SUMS'
    if ((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash -ne $ExpectedManifestSha256) {
        throw 'Linux administration package manifest hash mismatch.'
    }
    $manifestText = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($manifest))
    if ($manifestText.Contains("`r")) {
        throw 'Linux administration SHA256SUMS must use LF line endings.'
    }
    if ($manifestText.EndsWith("`n")) { $manifestText = $manifestText.Substring(0, $manifestText.Length - 1) }
    $required = @(
        'admin_grants.py', 'admin_proof.py', 'admin_rpc.py', 'admin_https.py', 'admin_vpn_ops.py', 'admin_host_ops.py',
        'server-lifecycle.py', 'control-ports.py', 'install-admin.sh', 'install.sh', 'install-v2.sh', 'update-v2.py',
        'prepare-dependencies.sh', 'ServerVersion.inc', 'miga_server',
        'ADMIN_GRANT_PROTOCOL.md', 'LICENSE.txt', 'OpenSSL-LICENSE.txt', 'Noise-C-LICENSE.txt', 'libsodium-LICENSE.txt'
    )
    $checksums = @{}
    foreach ($line in ($manifestText -split "`n")) {
        if ($line -cnotmatch '^([0-9a-f]{64}) [ *]([A-Za-z0-9_.-]+)$') { throw 'Invalid SHA256SUMS entry.' }
        $hash = $Matches[1]
        $name = $Matches[2]
        if ($name -cnotin $required -or $checksums.ContainsKey($name)) { throw "Unexpected SHA256SUMS entry: $name" }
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
