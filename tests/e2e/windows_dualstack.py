"""Exercise the installed MIGA service inside an isolated VirtualBox Windows guest."""
import argparse
import base64
from collections import Counter
from pathlib import Path
import re
import secrets
import subprocess
import tempfile

from dualstack import EXPECTED, lab, verify_protocol

EXPECTED = EXPECTED | {"v4-tcp-48", "v6-tcp-48"}
PHASES = ("split", "full", "restart")
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def guest(args, operation, *values):
    command = (f"& {quote(args.guest_control)} -Vm {quote(args.vm)} -Operation {operation} "
               + "-GuestArguments @(" + ",".join(map(quote, values)) + "); exit $LASTEXITCODE")
    result = subprocess.run(["pwsh", "-NoProfile", "-Command", command], stdout=subprocess.PIPE, timeout=245)
    lines = result.stdout.decode(errors="replace").splitlines()
    for line in lines:
        if line.startswith(("PASS ", "STAGE ", "FAIL ")):
            print(line, flush=True)
    if result.returncode:
        raise RuntimeError(f"Guest {operation} failed ({result.returncode})")
    return lines


def powershell(args, command):
    command = "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; " + command
    return guest(args, "run", "--exe", POWERSHELL, "--wait-stdout", "--wait-stderr",
                 "--", "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-EncodedCommand", base64.b64encode(command.encode("utf-16-le")).decode())


def verify(lines, server):
    sent = {}
    for line in lines:
        if line.startswith("PROBE "):
            _, phase, name, digest = line.split()
            if (phase, name) in sent or not re.fullmatch("[0-9a-f]{64}", digest):
                raise RuntimeError("Duplicate or malformed guest result")
            sent[phase, name] = digest
    expected = {(phase, name) for phase in PHASES for name in EXPECTED}
    if set(sent) != expected or lines.count("CLEAN") != 1:
        raise RuntimeError(f"Missing or unexpected guest checks or cleanup: {expected ^ set(sent)}")
    if lines.count("PASS no direct IPv4/IPv6 TCP or UDP") != 2:
        raise RuntimeError("Missing isolation checks before or after VPN")
    received = Counter()
    for line in server:
        if line.startswith("WRONG_SOURCE "):
            raise RuntimeError("Unexpected address after NAT: " + line.split()[1])
        if line.startswith("NAT "):
            _, name, digest = line.split()
            received[name, digest] += 1
    if any(count != 1 for count in received.values()) or received != Counter(
            (name, digest) for (_, name), digest in sent.items()):
        raise RuntimeError("Missing, duplicate or changed payloads at the Linux peer")
    for phase in PHASES:
        print(f"PASS {phase}: {len(EXPECTED)} matching responses and NAT44/NAT66")


def run(args):
    prefix = "miga-dualstack-" + secrets.token_hex(12)
    remote = "C:\\Program Files\\" + prefix
    with tempfile.TemporaryDirectory() as temp:
        ticket = Path(temp) / (prefix + ".ticket")
        script = Path(__file__).with_name("windows-dualstack.ps1")
        with lab(args, interface=args.interface) as (invitation, stop):
            ticket.write_text(invitation, encoding="ascii")
            try:
                guest(args, "copyto", script.resolve(), remote + ".ps1")
                guest(args, "copyto", ticket, remote + ".ticket")
                flags = " -ExpectUnavailable" if args.transport == "3.0" and not args.v3 else ""
                if args.measure_stream:
                    flags += " -MeasureStream"
                lines = powershell(args, f"& '{remote}.ps1' -InterfaceIndex {args.index} -Transport '{args.transport}'{flags}")
            except Exception:
                for line in stop():
                    if line.startswith("ACTIVE "):
                        print("Linux", line)
                    if line.startswith(("NAT ", "WRONG_SOURCE ")):
                        print("Linux received", line.split()[1])
                raise
            finally:
                powershell(args, f"[IO.File]::Delete('{remote}.ticket'); [IO.File]::Delete('{remote}.ps1')")
            server = stop()
            if args.transport == "3.0" and not args.v3:
                if ("PASS no transport fallback" not in lines or "CLEAN" not in lines or
                        any(line.startswith(("ACTIVE ", "NAT ", "WRONG_SOURCE ")) for line in server)):
                    raise RuntimeError("Unexpected transport fallback or incomplete cleanup")
            else:
                verify_protocol(server, args.v3 and args.transport != "v2" and not args.legacy_client)
                verify(lines, server)
    print("PASS Windows dual-stack tunnel and clean shutdown")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--host", required=True, help="SSH target on a disposable Linux VM, root required")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--identity", type=Path)
    parser.add_argument("--known-hosts", type=Path)
    parser.add_argument("--v3", action="store_true")
    parser.add_argument("--transport", choices=["auto", "v2", "3.0"], default="auto")
    parser.add_argument("--legacy-client", action="store_true")
    parser.add_argument("--measure-stream", action="store_true")
    parser.add_argument("--interface", required=True, help="Linux interface on the private VirtualBox network")
    parser.add_argument("--guest-control", type=Path, required=True, help="Invoke-MigaGuest.ps1")
    parser.add_argument("--vm", required=True, help="Isolated Windows test VM")
    parser.add_argument("--index", type=int, required=True, help="Windows internal interface index")
    run(parser.parse_args())
