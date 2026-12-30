[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('A','B')][string]$Variant,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Run,
    [string]$NdisApi = $env:MigaNdisApiDirectory
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $root 'build-support.ps1')
if (!$NdisApi) { throw 'Supply -NdisApi or MigaNdisApiDirectory.' }
$sdk = (Resolve-Path -LiteralPath $NdisApi).Path
foreach ($lib in 'libsodium.lib','noiseprotocol.lib') {
    if (!(Test-Path -LiteralPath "$root\Build\protocol-v2\lib\$lib")) { throw 'Run dependencies\build-windows.ps1 first.' }
}
$vswhere = Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio C++ build tools not found.' }
$msbuild = Join-Path $vs 'MSBuild\Current\Bin\amd64\MSBuild.exe'
$Variant = $Variant.ToUpperInvariant()
$out = "$root\Build\split-lab\$Variant\$Run"
$work = New-MigaBuildWorkspace $root
try {
    foreach ($path in "$root\Build\split-lab","$root\Build\split-lab\$Variant") {
        if (!(Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path | Out-Null }
        if ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected link: $path" }
    }
    if (Test-Path -LiteralPath $out) { throw "Choose a new run name. Already exists: $out" }
    $options = @('/t:Build','/m','/v:minimal','/p:Configuration=Release','/p:Platform=x64','/p:PreferredToolArchitecture=x64',
        "/p:MigaNdisApiDirectory=$sdk","/p:MigaWorkRoot=$work\","/p:OutDir=$out\",
        "/p:ForceImportBeforeCppTargets=$PSScriptRoot\split-lab.targets","/p:MigaLabVariant=$Variant","/p:MigaLabRun=$Run")
    & $msbuild "$root\miga_client\miga_client.vcxproj" @options
    if ($LASTEXITCODE) { throw 'Client build failed.' }
    Get-FileHash -LiteralPath "$out\miga_client.exe" -Algorithm SHA256
} finally {
    Remove-MigaBuildWorkspace $work
}
