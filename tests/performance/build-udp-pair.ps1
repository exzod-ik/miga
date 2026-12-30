param([Parameter(Mandatory)][string]$MigaNdisApiDirectory,
      [string]$VS='C:\Program Files\Microsoft Visual Studio\18\Community')
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. "$root\build-support.ps1"
$target=Join-Path $root 'Build\udp-functional'
$work=New-MigaBuildWorkspace $root
$oldPath=$env:Path
$oldCl=$env:_CL_
$oldLink=$env:_LINK_
try {
    $version=(Get-Content "$VS\VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt" -Raw).Trim()
    $env:Path="$VS\VC\Tools\MSVC\$version\bin\Hostx64\x64;"+$oldPath
    $env:_CL_='/Z7'
    $env:_LINK_='/DEBUG:NONE'
    $sdk=(Resolve-Path $MigaNdisApiDirectory).Path
    $msbuild="$VS\MSBuild\Current\Bin\amd64\MSBuild.exe"
    $pair=Join-Path $work 'pair'
    $hashes=@()
    if (Test-Path "$target\evidence-v6") { throw 'Archive the existing pair before rebuilding' }
    foreach($mode in 'B','C'){
        $minor=if($mode -eq 'B'){3}else{4}
        $enabled=if($mode -eq 'B'){'false'}else{'true'}
        $out="$pair\$mode"
        $stamp="$work\$mode"
        New-Item -ItemType Directory -Path $stamp | Out-Null
        $targets = New-MigaClientVersionTargets -Directory $stamp -ProductVersion "1.4.$minor"
        & $msbuild "$root\miga_client\miga_client.vcxproj" /nologo /v:minimal /t:Build /p:Platform=x64 /p:Configuration=Release /p:MigaKernelRulesDiagnostic=true /p:MigaUdpFunctionalLab=true "/p:MigaUdpPassLab=$enabled" "/p:MigaNdisApiDirectory=$sdk" "/p:ForceImportBeforeCppTargets=$targets" "/p:OutDir=$out\" "/p:IntDir=$work\int-$mode\" "/p:SolutionDir=$root\" /p:CL_MPCount=4 /p:MultiProcessorCompilation=true
        if($LASTEXITCODE){throw "Build failed $mode"}
        $exe="$out\miga_client.exe"
        $str=[Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($exe))
        if((Get-Item $exe).VersionInfo.FileVersion -ne "1.4.$minor.0" -or !$str.Contains('partial-install') -or
           !$str.Contains('initial-read-failure') -or !$str.Contains('initial-mismatch') -or
           !$str.Contains('kernel_tcp_pass_enabled') -or ($str.Contains('kernel_udp_pass_enabled') -ne ($mode -eq 'C'))){throw "Feature verification failed $mode"}
        foreach($name in 'miga_client.exe','WinDivert.dll','WinDivert64.sys','NDISAPI-LICENSE.txt'){
            $hashes+=((Get-FileHash "$out\$name").Hash.ToLowerInvariant()+"  $mode/$name")
        }
    }
    [IO.File]::WriteAllLines("$pair\SHA256SUMS",$hashes,[Text.Encoding]::ASCII)
    [void][IO.Directory]::CreateDirectory($target)
    [IO.Directory]::Move($pair,"$target\evidence-v6")
    $hashes
} finally {
    $env:Path=$oldPath
    $env:_CL_=$oldCl
    $env:_LINK_=$oldLink
    Remove-MigaBuildWorkspace $work
}
