param(
    [Parameter(Mandatory)][string]$Bundle,
    [Parameter(Mandatory)][string]$ClientMsi
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'build-support.ps1')
$work = New-MigaBuildWorkspace $root
try {
    $wix = Join-Path $env:USERPROFILE '.nuget\packages\wixtoolset.sdk\7.0.0\tools\net472\x64\wix.exe'
    New-Item -ItemType Directory -Path "$work\obj" | Out-Null
    & $wix burn extract $Bundle -o "$work\packages" -oba "$work\wizard" -intermediateFolder "$work\obj"
    if ($LASTEXITCODE) { throw 'Burn extraction failed.' }
    $msi = @(Get-ChildItem "$work\packages" -Recurse -Filter *.msi)
    if ($msi.Count -ne 2) { throw 'Expected two offline MSI packages.' }
    $hashes = ($msi | Get-FileHash).Hash
    if ('9C388C0B7F189F7FA98720BAE2CAECF7D64F30910838B80B438ECF8956B8502C' -notin $hashes -or
        (Get-FileHash -LiteralPath $ClientMsi).Hash -notin $hashes) { throw 'MSI contents changed.' }
    $licenses = (Get-ChildItem "$work\wizard" -Recurse -Filter *.rtf | Get-FileHash).Hash
    if ('8AB330F7A0466E813621437AEAB3E21ED886036E0BD21FD1FA78AC32807613B7' -notin $licenses -or
        (Get-FileHash "$root\MigaInstaller.Wix\License.rtf").Hash -notin $licenses) { throw 'Incomplete license texts.' }
} finally {
    Remove-MigaBuildWorkspace $work
}
