"""Build the x86-64 Linux release on Debian 11, using the same static libraries as MSBuild."""
import argparse
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent.parent
args = argparse.ArgumentParser()
args.add_argument("output", type=Path)
args.add_argument("--openssl-prefix", type=Path, required=True, help="static OpenSSL 3.5.9 LTS installation (see DIAGNOSTICS.md)")
args = args.parse_args()
if platform.system() != "Linux" or platform.machine() != "x86_64":
    sys.exit("Run this release build on x86-64 Linux.")
subprocess.run([sys.executable, str(root / "dependencies/build-linux.py")], check=True)
libs = root / "Build/protocol-v2/linux"
cc = os.environ.get("CXX", "g++")
output = args.output.resolve()
output.parent.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
    binary = Path(temporary) / "miga_server"
    native = ["DiagnosticLoad", "ProtocolV2", "ProtocolV3", "ProtocolV2Packets", "InternetChecksum", "Logger", "LogFormat", "LogTime"]
    cmd = [cc, "-std=c++17", "-O2", "-pthread", "-static-libstdc++", "-static-libgcc",
           "-I" + str(root / "Shared"), "-I" + str(root / "miga_server/include"), "-I" + str(libs / "include")]
    header = (args.openssl_prefix / "include/openssl/opensslv.h").read_text()
    if not re.search(r'^#\s*define\s+OPENSSL_VERSION_STR\s+"3\.5\.9"', header, re.MULTILINE):
        sys.exit("Build the approved static OpenSSL 3.5.9 LTS before linking a release.")
    cmd += ["-I" + str(args.openssl_prefix / "include")]
    cmd += sorted((root / "miga_server/src").glob("*.cpp"))
    cmd += [root / "Shared" / (name + ".cpp") for name in native]
    cmd += [libs / "lib" / name for name in ("libnoiseprotocol.a", "libsodium.a", "libsqlite3.a")]
    cmd += [args.openssl_prefix / "lib/libssl.a", args.openssl_prefix / "lib/libcrypto.a", "-ldl", "-lm", "-o", binary]
    subprocess.run(cmd, check=True)
    dynamic = subprocess.check_output(["readelf", "-d", binary], text=True)
    if re.search(r"NEEDED.*lib(?:ssl|crypto|stdc\+\+|gcc_s)", dynamic):
        sys.exit("Release contains an unexpected dynamic TLS or C++ runtime dependency.")
    versions = subprocess.check_output(["readelf", "--version-info", binary], text=True)
    if any((int(major), int(minor)) > (2, 31) for major, minor in re.findall(r"GLIBC_(\d+)\.(\d+)", versions)):
        sys.exit("Release requires a newer glibc than Debian 11.")
    subprocess.run([binary, "--version"], check=True)
    binary.replace(output)
