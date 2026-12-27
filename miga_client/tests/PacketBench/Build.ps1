param([string]$SdkRoot)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$out = Join-Path $root 'Build\PacketBench'
$work = Join-Path $root ('Build\.work\PacketBench-' + [guid]::NewGuid().ToString('N'))
$ref = 'ca8726cfbef8163301458886af55c5c2b4a1dd1e'
$files = @{
    'include/Common.h' = '5A987014EE27E6CD83BF246D6558B16496A7776BB012D218E718F161CAD7296E'
    'include/ndisapi.h' = '8387CAAEF173A55ED60A85D22F293A4FA4C4332B89DB1B1BAC4336D66CF66FF6'
    'ndisapi/inet_checksum.h' = '8A3D6BC7F2E59E9586BD399EDC7B302CFF4C8F1BAD55AF58D04D89B5CC707310'
    'ndisapi/iphlp.h' = '878AB7871CF4D1679ED74513BF9FDD334EEC5079FF13CD77904EA16F5522C6C7'
    'ndisapi/ndisapi.cpp' = '76FEB5C14EB0B27A0089B2AC78F3C9B596BED6570AF70AA6D76407E104B58002'
    'ndisapi/precomp.h' = 'F35E0858303B86602E8417C8AF9F6021EBA5452D6BF762FFE2F352B9A893BCFE'
    'LICENSE' = 'B12F4CFCCE43CEF59100CF8C4EAF67AE5246C9A047E00F6059655F6694030EFE'
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio x64 compiler missing' }
[void][IO.Directory]::CreateDirectory($out)
New-Item -ItemType Directory -Path "$work\include","$work\ndisapi" | Out-Null
try {
    foreach ($file in $files.Keys) {
        $path = Join-Path $work $file
        if ($SdkRoot) {
            Copy-Item -LiteralPath (Join-Path $SdkRoot $file) -Destination $path
        } else {
            $uri = 'https://api.github.com/repos/wiresock/ndisapi/contents/' + $file + '?ref=' + $ref
            $source = Invoke-RestMethod -Uri $uri -TimeoutSec 30 -UserAgent 'MIGA-PacketBench'
            [IO.File]::WriteAllBytes($path, [Convert]::FromBase64String($source.content))
        }
        if ((Get-FileHash -LiteralPath $path).Hash -ne $files[$file]) { throw "SDK checksum mismatch $file" }
    }
    Push-Location $work
    try {
        @(
            '@echo off'
            "call ""$vs\VC\Auxiliary\Build\vcvars64.bat"" >nul || exit /b 1"
            "cl /nologo /std:c++20 /utf-8 /MT /O2 /EHsc /W3 /D_WINDOWS /D_LIB /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS /I ndisapi /I ""$root\miga_client\include"" /LD ""$PSScriptRoot\Capture.cpp"" ndisapi\ndisapi.cpp /link /OUT:""$out\PacketCapture.dll"" /IMPLIB:PacketCapture.lib /INCREMENTAL:NO ws2_32.lib iphlpapi.lib advapi32.lib user32.lib"
        ) | Set-Content -Encoding ascii -LiteralPath .\native.cmd
        & .\native.cmd
        if ($LASTEXITCODE) { throw 'Native build failed' }
        $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
        dotnet build "$PSScriptRoot\PacketBench.csproj" -c Release -o $out "-p:MigaWorkRoot=$work\managed\" -p:NuGetAudit=false --disable-build-servers --nologo
        if ($LASTEXITCODE) { throw 'Managed build failed' }
        Copy-Item -LiteralPath "$work\LICENSE" -Destination "$out\NDISAPI-LICENSE.txt"
        Copy-Item -LiteralPath "$PSScriptRoot\Run.cmd" -Destination $out
        & "$out\PacketBench.exe" --self-test
        if ($LASTEXITCODE) { throw 'Self-test failed' }
    } finally { Pop-Location }
} finally {
    $created = Get-Item -LiteralPath $work
    if ($created.FullName -eq $work -and !($created.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $created.FullName -Recurse -Force
    }
}
