import argparse
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]


def batch(path, *arguments):
    return ["cmd.exe", "/d", "/c", path, *arguments]


def dotnet(path, *arguments):
    return ["dotnet", "run", "--project", path, "-c", "Release", *arguments]


def suites():
    python = [sys.executable, "-B"]
    android = r"miga_android\gradlew.bat" if os.name == "nt" else "miga_android/gradlew"
    gradle = batch(android, "-p", "miga_android", ":core:test", ":app:testDebugUnitTest", "--offline") if os.name == "nt" else [
        android, "-p", "miga_android", ":core:test", ":app:testDebugUnitTest", "--offline"
    ]
    return {
        "android": [("Android profiles, packages, routes, DNS and runtime", gradle)],
        "linux": [
            ("Linux installer, migration, rollback and admin settings",
             [*python, "-m", "unittest", "discover", "-s", "miga_server/tests", "-p", "Server*Tests.py"]),
            ("Linux installer legacy ICMP cleanup", [*python, "miga_server/tests/InstallerIcmpCleanupTests.py"]),
            ("Linux production v2 wire, session store and diagnostic integration",
             [*python, "miga_server/tests/run-v2-tests.py"])
        ],
        "windows": [
            ("Windows client runtime, TCP/UDP, DNS and routing", batch(r"miga_client\tests\run-tests.cmd")),
            ("Windows v2 negotiation, reconnect and diagnostics", batch(r"miga_client\tests\run-v2-session-tests.cmd")),
            ("Windows profile named pipe", batch(r"miga_client\tests\run-v2-profile-pipe-tests.cmd")),
            ("Windows profile ownership", batch(r"miga_client\tests\run-v2-profile-owner-tests.cmd")),
            ("Agent invitation and configuration migration", dotnet("MIGA Agent/tests/InvitationTests.csproj")),
            ("Agent desktop administration and routing", dotnet("MIGA Agent/tests/ClientUi/ClientUiTests.csproj")),
            ("Agent real WPF file activation", dotnet("MIGA Agent/tests/ClientUi/ClientUiTests.csproj", "--", "--miga-file-activation")),
            ("Agent server lifecycle and control ports",
             [*python, "-m", "unittest", "discover", "-s", "MIGA Agent/Administration/tests", "-p", "test_*.py"]),
            ("Windows local diagnostics", dotnet("miga_diagnostics/tests/LocalDiagnosticsTests.csproj")),
            ("Windows server network report", dotnet("miga_diagnostics/tests/ServerNetworkReportTests.csproj")),
            ("Windows load measurement", dotnet("miga_diagnostics/tests/LoadMeasurementTests.csproj"))
        ],
        "loadlab": [
            ("LoadLab TCP and UDP", dotnet("MigaLoadLab/Tests/LoadTests.csproj"))
        ]
    }


def main():
    cases = suites()
    parser = argparse.ArgumentParser(description="Run supporting regression suites on their native platform.")
    parser.add_argument("platforms", nargs="+", choices=cases)
    args = parser.parse_args()
    if ("windows" in args.platforms and os.name != "nt") or (
            "linux" in args.platforms and not sys.platform.startswith("linux")):
        parser.error("Windows and Linux suites require their native hosts")
    if "loadlab" in args.platforms and not (ROOT / "MigaLoadLab/Tests/LoadTests.csproj").is_file():
        parser.error("The optional LoadLab checkout is required at MigaLoadLab/Tests/LoadTests.csproj")
    failed = []
    for platform in dict.fromkeys(args.platforms):
        for name, command in cases[platform]:
            print(f"RUN {name}", flush=True)
            try:
                result = subprocess.run(command, cwd=ROOT, timeout=1800)
                passed = result.returncode == 0
            except (OSError, subprocess.TimeoutExpired) as error:
                print(error, file=sys.stderr)
                passed = False
            print(f"{'PASS' if passed else 'FAIL'} {name}", flush=True)
            if not passed:
                failed.append(name)
    if failed:
        print("Failed suites: " + ", ".join(failed), file=sys.stderr)
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
