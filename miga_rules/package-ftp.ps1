param([ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Name = 'MIGA-Rules-FTP')

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$output = Join-Path $root 'Build'
New-Item -ItemType Directory -Path $output -Force | Out-Null
$zip = Join-Path $output "$Name.zip"
if (Test-Path -LiteralPath $zip) { throw "Archive already exists. Choose another -Name." }
$manifest = Get-Content "$PSScriptRoot/release.json" -Raw | ConvertFrom-Json
$sha = [Security.Cryptography.SHA256]::Create()
try {
    foreach ($entry in $manifest.files.PSObject.Properties) {
        if ($entry.Name -cnotmatch '^(public/(index\.php|api\.php|style\.css|favicon\.ico)|src/[a-z][a-z0-9-]*\.php)$') { throw 'Invalid release path' }
        $bytes = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot $entry.Name))
        if ($entry.Name -ne 'public/favicon.ico') {
            $bytes = [Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($bytes).Replace("`r`n","`n"))
        }
        if ([BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') -ne $entry.Value) {
            throw "Update release.json before packaging $($entry.Name)"
        }
    }
} finally { $sha.Dispose() }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($file in 'index.php','api.php','style.css','favicon.ico') {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,(Join-Path $PSScriptRoot "public\$file"),$file)
    }
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,(Join-Path $PSScriptRoot 'release.json'),'release.json')
    foreach ($entry in $manifest.files.PSObject.Properties) {
        if ($entry.Name -notmatch '^src/([a-z][a-z0-9-]*)\.php$') { continue }
        $file = $Matches[1]
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,(Join-Path $PSScriptRoot "src\$file.php"),"src/$file.php")
    }
} finally { $archive.Dispose() }
Write-Output $zip
