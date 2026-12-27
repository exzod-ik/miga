@echo off
setlocal
set "BENCH_DIR=%~dp0"
if not exist "%BENCH_DIR%PacketBench.exe" set "BENCH_DIR=%~dp0..\..\..\Build\PacketBench\"
if not exist "%BENCH_DIR%PacketBench.exe" (
    echo Build PacketBench with Build.ps1 first.
    pause
    exit /b 1
)
echo PacketBench - Cloudflare HTTPS, up to 386 MiB. Accept UAC and wait for the report.
powershell.exe -NoLogo -NoProfile -Command "$ErrorActionPreference='Stop'; $dir=$env:BENCH_DIR; $start=Get-Date; $p=Start-Process -FilePath (Join-Path $dir 'PacketBench.exe') -WorkingDirectory $dir -Verb RunAs -WindowStyle Normal -Wait -PassThru; $report=Get-ChildItem -LiteralPath (Join-Path $dir '..\..\Artifacts\issue39\winpkfilter') -Filter 'PacketBench-*.json' -File | Where-Object LastWriteTime -ge $start | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if($report){Write-Host 'Report to share' -ForegroundColor Cyan; Write-Host $report.FullName}; exit $p.ExitCode"
set "result=%errorlevel%"
if "%result%"=="0" (echo Complete.) else (echo Test incomplete. Please share the report if available.)
pause
exit /b %result%
