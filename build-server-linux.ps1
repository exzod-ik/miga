param(
    [string]$Image = 'debian:12-slim',
    [string]$Output = 'Build/miga_server-linux'
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Docker is required to build the Linux server.' }
if (-not (& docker version --format '{{.Server.Version}}' 2>$null)) { throw 'Docker daemon is not reachable.' }

$script = @'
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential libssl-dev python3 ca-certificates curl xz-utils
if [ ! -f Build/protocol-v2/linux/lib/libsodium.a ]; then
    python3 dependencies/build-linux.py
fi
g++ -std=c++17 -O2 -w -o OUTPUTFILE \
    -I miga_server/include -I Shared -I Build/protocol-v2/linux/include \
    miga_server/src/*.cpp Shared/*.cpp \
    Build/protocol-v2/linux/lib/libnoiseprotocol.a \
    Build/protocol-v2/linux/lib/libsodium.a \
    Build/protocol-v2/linux/lib/libsqlite3.a \
    -lssl -lcrypto -lpthread
'@
$script = $script.Replace('OUTPUTFILE', $Output)

& docker run --rm -v "${root}:/src" -w /src $Image bash -c $script
if ($LASTEXITCODE -ne 0) { throw 'Linux server build failed.' }
Write-Host "Built $Output"
