param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Destination
)
$ErrorActionPreference = 'Stop'
$expected = '63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15'
if (!(Test-Path -LiteralPath $Archive -PathType Leaf)) {
    throw "WinDivert SDK archive not found: $Archive. See dependencies/README.md."
}
if ((Get-FileHash -LiteralPath $Archive).Hash -ne $expected) {
    throw 'WinDivert 2.2.2-A archive checksum mismatch.'
}
if (Test-Path -LiteralPath $Destination) { throw 'WinDivert SDK destination must be a new directory.' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Archive).ProviderPath)
try {
    New-Item -ItemType Directory -Path $Destination | Out-Null
    $members = @{
        'x64/WinDivert.lib' = 'WinDivert.lib'
        'x64/WinDivert.dll' = 'WinDivert.dll'
        'x64/WinDivert64.sys' = 'WinDivert64.sys'
        'LICENSE' = 'WinDivert-LICENSE.txt'
    }
    foreach ($member in $members.GetEnumerator()) {
        $entry = $zip.GetEntry('WinDivert-2.2.2-A/' + $member.Key)
        if (!$entry) { throw "WinDivert archive is missing $($member.Key)" }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $Destination $member.Value))
    }
} finally { $zip.Dispose() }
