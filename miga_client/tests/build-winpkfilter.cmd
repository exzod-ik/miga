@echo off
setlocal
cd /d "%~dp0..\.."
if "%~1"=="" exit /b 2
if "%~2"=="" exit /b 2
if "%~3"=="" exit /b 2
if not exist Build\winpkfilter\obj mkdir Build\winpkfilter\obj
set V2INCLUDES=/DSODIUM_STATIC /I dependencies\libsodium-1.0.22\src\libsodium\include /I dependencies\noise-c-cfe25410979a87391bb9ac8d4d4bef64e9f268c6\include
set V2SOURCES=miga_client\src\ProtocolCatalog.cpp miga_client\src\V2Transport.cpp miga_client\src\V3Transport.cpp miga_client\src\ProtocolV3Session.cpp Shared\ProtocolV3.cpp miga_client\src\V2DirectAdmin.cpp Shared\DiagnosticLoad.cpp Shared\ProtocolV2.cpp Shared\ProtocolV2Packets.cpp Shared\InternetChecksum.cpp miga_client\src\ProtocolProfiles.cpp miga_client\src\ProtocolV2Session.cpp
set V2LIBS=crypt32.lib advapi32.lib shell32.lib "%~3\libsodium.lib" "%~3\noiseprotocol.lib"
copy /y "%~2\WinDivert.dll" Build\winpkfilter\ >nul || exit /b 1
cl /nologo /MD /DMIGA_WINPKFILTER /std:c++20 /O2 /EHsc /W4 /WX /I miga_client\include /I Shared /external:I "%~1\include" /external:W0 miga_client\tests\WinpkFilterTests.cpp miga_client\src\TunnelDatagram.cpp Shared\InternetChecksum.cpp Shared\ProtocolV2Packets.cpp Shared\ProtocolV2.cpp %V2INCLUDES% /FoBuild\winpkfilter\obj\ /FeBuild\winpkfilter\WinpkFilterTests.exe /link ws2_32.lib iphlpapi.lib "%~2\WinDivert.lib" %V2LIBS% || exit /b 1
Build\winpkfilter\WinpkFilterTests.exe || exit /b 1
cl /nologo /O2 /MP4 /D_LIB /DMIGA_WINPKFILTER /I "%~1\include" /MD /EHsc /std:c++20 /W3 /I miga_client\include /I Shared %V2INCLUDES% "%~1\ndisapi\ndisapi.cpp" miga_client\tests\WinpkFilterVm.cpp %V2SOURCES% miga_client\src\DiagnosticSession.cpp Shared\LogFormat.cpp Shared\LogTime.cpp Shared\Logger.cpp miga_client\src\AsyncTunnelSender.cpp miga_client\src\ConfigManager.cpp miga_client\src\Ipv4Batch.cpp miga_client\src\NetworkRuntime.cpp miga_client\src\PacketBufferPool.cpp miga_client\src\PacketTypes.cpp miga_client\src\ProcessIdentityCache.cpp miga_client\src\TunnelDatagram.cpp miga_client\src\TunnelRouteCache.cpp miga_client\src\WindowsProcessIdentity.cpp miga_client\src\runtime\DnsClassifier.cpp miga_client\src\runtime\SyntheticDnsResolver.cpp miga_client\src\runtime\SyntheticDnsStore.cpp miga_client\src\runtime\SyntheticDnsWire.cpp miga_client\src\runtime\FlowTable.cpp miga_client\src\runtime\ProcessHistory.cpp miga_client\src\runtime\RuntimeConfig.cpp miga_client\src\runtime\RuntimeTypes.cpp miga_client\src\runtime\SocketDirectory.cpp miga_client\src\runtime\WindowsSnapshot.cpp /FoBuild\winpkfilter\obj\ /FeBuild\winpkfilter\WinpkFilterVm.exe /link %V2LIBS% tdh.lib advapi32.lib ws2_32.lib iphlpapi.lib "%~2\WinDivert.lib" || exit /b 1
for %%F in ("%~2\WinDivert.dll" "%~2\WinDivert64.sys") do copy /y "%%~F" Build\winpkfilter\ >nul || exit /b 1
Build\winpkfilter\WinpkFilterVm.exe --test-sessions || exit /b 1
Build\winpkfilter\WinpkFilterVm.exe --test-mtu || exit /b 1
