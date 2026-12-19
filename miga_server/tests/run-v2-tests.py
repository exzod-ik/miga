import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


root = Path(__file__).resolve().parents[2]
server = "miga_server/src/"
server_tests = "miga_server/tests/"
shared = ["Shared/DiagnosticLoad.cpp", "Shared/ProtocolV2.cpp", "Shared/ProtocolV2Packets.cpp", "Shared/InternetChecksum.cpp"]
session = "miga_client/src/ProtocolV2Session.cpp"
store = server + "ClientStore.cpp"
diagnostic_load = server + "DiagnosticLoadSocket.cpp"
diagnostics = [diagnostic_load, server + "DiagnosticControl.cpp", server + "DiagnosticNetworkStats.cpp"]
runtime = [server + "V2Server.cpp", server + "V3Admission.cpp", server + "V3Channel.cpp", "Shared/ProtocolV3.cpp", server + "V2ServerAdmin.cpp", server + "V2ServerData.cpp", server + "ServerCommands.cpp", store, *diagnostics, server + "InterfaceIpCache.cpp", *shared,
           "Shared/Logger.cpp", "Shared/LogFormat.cpp", "Shared/LogTime.cpp"]
tests = {
    "server-protocol": ([server_tests + "ServerProtocolTests.cpp"], (), []),
    "store": ([server_tests + "ClientStoreTests.cpp", store], ("sqlite",), []),
    "client-session": (["miga_client/tests/ProtocolV2SessionTests.cpp", session, *shared], ("crypto",), []),
    "shared-review": (["Shared/tests/ProtocolV2ReviewTests.cpp", *shared], ("crypto",), []),
    "data-records": ([server_tests + "V2DataRecordsTests.cpp", *shared], ("crypto",), []),
    "runtime": ([server_tests + "V2ServerTests.cpp", *runtime], ("crypto", "sqlite", "tls"), []),
    "v3-shared": (["Shared/tests/ProtocolV3Tests.cpp", "Shared/ProtocolV3.cpp", *shared], ("crypto",), []),
    "v3-channel": ([server_tests + "V3ChannelTests.cpp", "miga_client/src/ProtocolV3Session.cpp", *runtime], ("crypto", "sqlite", "tls"), []),
    "v3-benchmark": ([server_tests + "V3ServerBenchmark.cpp", "miga_client/src/ProtocolV3Session.cpp", *runtime], ("crypto", "sqlite", "tls"), []),
    "v3-admission": ([server_tests + "V3AdmissionTests.cpp", *runtime], ("crypto", "sqlite", "tls"), []),
    "clock-admission": ([server_tests + "ClockAdmissionTests.cpp", session, *runtime],
                        ("crypto", "sqlite", "tls"), ["-Wl,--wrap=time"]),
    "protocol-negotiation": ([server_tests + "ProtocolNegotiationTests.cpp", session, *runtime],
                             ("crypto", "sqlite", "tls"), []),
    "diagnostic-control": ([server_tests + "DiagnosticControlTests.cpp", *diagnostics, *shared], ("crypto", "tls"), []),
    "packet-timings": ([server_tests + "PacketTimingsTests.cpp"], (), []),
    "diagnostic-load": ([server_tests + "DiagnosticLoadTests.cpp", diagnostic_load, "Shared/DiagnosticLoad.cpp"], (), []),
}

parser = argparse.ArgumentParser(description="Build and run the Linux protocol v2 test suite.")
parser.add_argument("tests", nargs="*", metavar="TEST", help="Available tests: " + ", ".join(tests))
requested = set(parser.parse_args().tests)
unknown = requested - tests.keys()
if unknown:
    parser.error("unknown test name(s): " + ", ".join(sorted(unknown)) + ". Available tests: " + ", ".join(tests))

subprocess.run([sys.executable, str(root / "dependencies" / "build-linux.py")], check=True)
prefix = root / "Build" / "protocol-v2" / "linux"
output = root / "Build" / "protocol-v2" / "linux-tests"
output.mkdir(parents=True, exist_ok=True)
compiler = os.environ.get("CXX", "g++")
common = [compiler, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
          "-I" + str(root / "miga_server" / "include"), "-I" + str(root / "Shared"), "-I" + str(prefix / "include")]
libraries = {
    "crypto": [str(prefix / "lib" / name) for name in ("libnoiseprotocol.a", "libsodium.a")],
    "sqlite": [str(prefix / "lib" / "libsqlite3.a")],
    "tls": ["-lssl", "-lcrypto"],
}
openssl = Path(os.environ.get("MIGA_OPENSSL_PREFIX", str(root / "miga_server" / "Build" / "openssl-lts" / "install")))
if (openssl / "lib" / "libssl.a").exists():
    common += ["-I" + str(openssl / "include")]
    libraries["tls"] = [str(openssl / "lib" / "libssl.a"), str(openssl / "lib" / "libcrypto.a")]

with tempfile.TemporaryDirectory(prefix="v2-objects-", dir=output) as scratch:
    for name, (sources, dependencies, flags) in tests.items():
        if name == "v3-benchmark" and name not in requested:
            continue
        if requested and name not in requested:
            continue
        binary = output / name
        link = [library for dependency in dependencies for library in libraries[dependency]]
        objects = []
        for source in sources:
            obj = Path(scratch, source).with_suffix(".o")
            if not obj.exists():
                obj.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(common + ["-c", str(root / source), "-o", str(obj)], cwd=root, check=True)
            objects.append(str(obj))
        command = common + objects + link + flags + ["-ldl", "-lm", "-o", str(binary)]
        subprocess.run(command, cwd=root, check=True)
        arguments = [str(root / "Shared/tests/ProtocolV3Vectors.txt")] if name == "v3-shared" else []
        subprocess.run([str(binary), *arguments], cwd=root, timeout=90, check=True)
print("protocol_v2_linux_tests_passed")
