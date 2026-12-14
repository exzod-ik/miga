param([ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Name = 'MIGA-Rules-FTP')

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$output = Join-Path $root 'Build'
New-Item -ItemType Directory -Path $output -Force | Out-Null
$zip = Join-Path $output "$Name.zip"
if (Test-Path -LiteralPath $zip) { throw "Archive already exists. Choose another -Name." }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($file in 'index.php','api.php','style.css','favicon.ico') {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,(Join-Path $PSScriptRoot "public\$file"),$file)
    }
    foreach ($file in 'account','admin','captcha','captcha-image','mail','recovery','recovery-views','repository','security','smtp','updates','views') {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,(Join-Path $PSScriptRoot "src\$file.php"),"src/$file.php")
    }
} finally { $archive.Dispose() }
Write-Output $zip
