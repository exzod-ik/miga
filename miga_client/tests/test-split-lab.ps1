[CmdletBinding()]
param([string]$NdisApi = $env:MigaNdisApiDirectory)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
. "$root\build-support.ps1"
if (!$NdisApi) { throw 'Supply -NdisApi or MigaNdisApiDirectory.' }
$headers = (Resolve-Path -LiteralPath "$NdisApi\include").Path
$compiler = (Get-Command cl.exe -CommandType Application).Source
$work = New-MigaBuildWorkspace $root
Push-Location -LiteralPath $work
try {
    $common = @('/nologo','/MD','/std:c++20','/EHsc','/W4','/WX','/DMIGA_LAB_TCP_ONLY=1',
        '/I',"$root\miga_client\include",'/I',"$root\Shared")
    $source = "$root\miga_client\src"
    & $compiler @common "$PSScriptRoot\RuntimeStateTests.cpp" "$source\PacketTypes.cpp" "$source\ProcessIdentityCache.cpp" `
        "$source\runtime\FlowTable.cpp" "$source\runtime\RuntimeTypes.cpp" "$source\runtime\SocketDirectory.cpp" /link ws2_32.lib
    if ($LASTEXITCODE) { throw 'RuntimeStateTests compilation failed.' }
    & "$work\RuntimeStateTests.exe"
    if ($LASTEXITCODE) { throw 'RuntimeStateTests failed.' }
    & $compiler @common /O2 /D_LIB /external:I $headers /external:W0 "$PSScriptRoot\WinpkRedirectTests.cpp"
    if ($LASTEXITCODE) { throw 'WinpkRedirectTests compilation failed.' }
    & "$work\WinpkRedirectTests.exe"
    if ($LASTEXITCODE) { throw 'WinpkRedirectTests failed.' }
} finally {
    Pop-Location
    Remove-MigaBuildWorkspace $work
}
