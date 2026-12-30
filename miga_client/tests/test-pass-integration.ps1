[CmdletBinding()]
param([string]$NdisApi = $env:MigaNdisApiDirectory)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
. "$root\build-support.ps1"
if (!$NdisApi) { throw 'Set MigaNdisApiDirectory or supply -NdisApi.' }
$sdk = (Resolve-Path -LiteralPath $NdisApi).Path
$null = Get-Command cl.exe -CommandType Application
$work = New-MigaBuildWorkspace $root
$previous = $env:MigaNdisApiDirectory
try {
    $env:MigaNdisApiDirectory = $sdk
    & "$PSScriptRoot\run-tests.cmd" "$sdk" --pass-integration (Split-Path $work -Leaf)
    if ($LASTEXITCODE) { throw 'Native test build failed.' }
    $divert = if ($env:MigaWinDivertDirectory) { $env:MigaWinDivertDirectory } else { "$root\miga_client\windivert\x64" }
    Copy-Item -LiteralPath "$divert\WinDivert.dll" -Destination $work
    $project = "$root\MIGA Agent\tests\ClientUi\ClientUiTests.csproj"
    & dotnet build $project -c Release --nologo "-p:MigaWorkRoot=$work\obj/" "-p:MigaOutputRoot=$work\out/"
    if ($LASTEXITCODE) { throw 'Agent test build failed.' }
    Push-Location -LiteralPath $work
    try {
        & "$work\out\ClientUiTests\bin\Release\net10.0-windows\ClientUiTests.exe" --pass-integration
        if ($LASTEXITCODE) { throw 'Agent settings test failed.' }
        foreach ($option in '--pass-integration','--udp-switch','--packet-delay','--udp-coverage') {
            & "$work\network-runtime-tests.exe" $option
            if ($LASTEXITCODE) { throw "Native test failed $option" }
            Write-Output "PASS $option"
        }
    } finally { Pop-Location }
} finally {
    $env:MigaNdisApiDirectory = $previous
    Remove-MigaBuildWorkspace $work
}
