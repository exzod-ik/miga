"""Run Android dual-stack checks through USB or an opt-in public IPv4 fixture."""
import argparse
import ipaddress
from contextlib import contextmanager
from pathlib import Path
import queue
import re
import socket
import subprocess
import threading
import time

APP = "org.miga.android.selfhosted.e2e"
TUNNEL = APP + ".test/org.miga.android.EndToEndInstrumentation"
PEER = "org.miga.android.devicechecks/.DualStackProbe"
EXPECTED = {"dns-A", "dns-AAAA"} | {
    family + "-" + probe for family in ("v4", "v6") for probe in ("tcp-4096", "udp-48", "udp-1200")
}


class Output:
    def __init__(self, process):
        self.process = process
        self.lines = queue.Queue()
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.process.stdout:
            self.lines.put(line.decode(errors="replace").strip())
        self.lines.put(None)

    def until(self, prefix, timeout):
        deadline = time.monotonic() + timeout
        lines = []
        while True:
            try:
                line = self.lines.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                raise TimeoutError(f"Waiting for {prefix}") from None
            if line is None:
                raise RuntimeError(f"Missing {prefix}")
            if line.startswith("INSTRUMENTATION_RESULT: failed="):
                raise RuntimeError(line)
            lines.append(line)
            if line.startswith(prefix):
                return lines


@contextmanager
def background(command):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            yield proc, Output(proc)
        finally:
            try:
                proc.stdin.close()
            except BrokenPipeError:
                pass
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


@contextmanager
def lab(args, port=None, interface=None):
    if interface is not None and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", interface):
        raise ValueError("Invalid Linux interface")
    script = Path(__file__).with_name("dualstack_lab.py").read_bytes()
    public = getattr(args, "public_ip", None)
    extra = Path(__file__).with_name("public_dualstack.py").read_bytes() if public else b""
    runner = "nice -n -5 python3 -Bu public_dualstack.py " + str(ipaddress.IPv4Address(public)) if public else (
        "python3 -Bu dualstack_lab.py " + (interface or ""))
    binary = args.server.read_bytes()
    command = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=10", "-p", str(args.ssh_port)]
    if interface is None and not public:
        command.extend(["-L", f"127.0.0.1:{port}:127.0.0.1:42618"])
    if args.identity:
        command.extend(["-i", str(args.identity)])
    if args.known_hosts:
        command.extend(["-o", f"UserKnownHostsFile={args.known_hosts}"])
    server_v3 = "default" if getattr(args, "server_defaults", False) else int(args.v3)
    remote = f"""set -eu
test "$(id -u)" = 0
umask 077
mkdir -p "$HOME/Build"
work=$(mktemp -d "$HOME/Build/dualstack.XXXXXXXX")
cd "$work"
trap 'rm -f ./miga_server ./dualstack_lab.py ./public_dualstack.py && rmdir "$work"' EXIT
head -c {len(script)} > dualstack_lab.py
head -c {len(extra)} > public_dualstack.py
head -c {len(binary)} > miga_server
chmod 700 miga_server
MIGA_TEST_TCP={int(getattr(args, "tcp_continuity", False))} MIGA_TEST_V3={server_v3} MIGA_HANDOVER={int(getattr(args, "handover", False))} {runner}"""
    with background(command + ["--", args.host, remote]) as (proc, output):
        proc.stdin.write(script)
        proc.stdin.write(extra)
        proc.stdin.write(binary)
        proc.stdin.flush()
        ready = output.until("READY ", 40)[-1]
        ticket = ready.removeprefix("READY ")
        if public and not ticket.startswith("miga2:"):
            raise RuntimeError("Invalid public fixture invitation")
        if not public and interface is None and not re.fullmatch("[0-9a-f]{48}", ticket):
            raise RuntimeError("Invalid lab ticket")
        if interface is not None:
            def stop():
                proc.stdin.write(b"STOP\n")
                proc.stdin.flush()
                return output.until("STOPPED", 20)

            yield ticket, stop
        else:
            yield ticket, output
        if proc.wait(timeout=15):
            raise RuntimeError("Lab failed to clean up")


def check_instrumentation(lines):
    for line in lines:
        if line.startswith("INSTRUMENTATION_RESULT: failed="):
            raise RuntimeError(line)
    if [line for line in lines if line.startswith("INSTRUMENTATION_CODE:")] != ["INSTRUMENTATION_CODE: -1"]:
        raise RuntimeError("Android instrumentation did not succeed: " + " ".join(lines[-6:]))


def verify_protocol(lines, v3, maximum="auto"):
    active = [line.split(" ", 1)[1] for line in lines if line.startswith("ACTIVE ")]
    expected = "2.0" if maximum == "2.0" else "3.0" if v3 and maximum != "2.1" else "2.1"
    if not active or any(protocol != expected for protocol in active):
        raise RuntimeError(f"Expected {expected}, observed active transports {active}")
    print(f"PASS Linux confirmed active transport {expected}")


def compare(peer, server):
    check_instrumentation(peer)
    sent = {}
    received = {}
    for line in peer:
        field = re.fullmatch(r"INSTRUMENTATION_RESULT: ([\w-]+)=([0-9a-f]{64})", line)
        if field:
            name, digest = field.groups()
            if name in sent:
                raise RuntimeError(f"Duplicate client result {name}")
            sent[name] = digest
    for line in server:
        if line.startswith("WRONG_SOURCE "):
            raise RuntimeError("Unexpected NAT address for " + line.split()[1])
        if line.startswith("NAT "):
            _, name, digest = line.split()
            if name in received:
                raise RuntimeError(f"Duplicate delivery {name}")
            received[name] = digest
    if set(sent) != EXPECTED or set(received) != EXPECTED:
        raise RuntimeError(f"Incomplete or unexpected checks: phone {set(sent) ^ EXPECTED}, Linux {set(received) ^ EXPECTED}")
    for name in sorted(EXPECTED):
        if sent[name] != received[name]:
            raise RuntimeError(f"Digest mismatch: {name}")
        print(f"PASS {name} response and NAT")


def await_path(vpn, network, previous, timeout):
    deadline = time.monotonic() + timeout
    while True:
        line = vpn.until("INSTRUMENTATION_STATUS: path=", max(0, deadline - time.monotonic()))[-1]
        path = line.split("=", 1)[1]
        print("Android validated network / ready generation", path, flush=True)
        actual, generation = path.split("/")
        if actual == network:
            if previous is not None and int(generation) != previous + 1:
                raise RuntimeError(f"Unexpected Resume generation {previous} -> {generation}")
            return int(generation)


def stream_handover(adb, user, shell, instrument, vpn):
    def signal(command):
        shell(f"run-as org.miga.android.devicechecks --user {user} sh -c '{command}'")

    if shell("settings", "get", "global", "wifi_on") != ["1"]:
        raise RuntimeError("Start with Wi-Fi enabled")
    previous = await_path(vpn, "wifi", None, 42)
    cleanup = "rm -f files/stream.1 files/stream.2 files/stream.stop"
    signal("mkdir -p files && " + cleanup)
    command = adb + ["shell", *instrument(PEER, "-e", "continuity", "true")]
    reports = {}
    try:
        with background(command) as (proc, stream):
            try:
                for phase, network in enumerate(("wifi", "cellular", "wifi")):
                    if phase:
                        shell("svc", "wifi", "disable" if network == "cellular" else "enable")
                        previous = await_path(vpn, network, previous, 25)
                        signal(f"touch files/stream.{phase}")
                    deadline = time.monotonic() + 30
                    waiting = {"v4", "v6"}
                    while waiting:
                        line = stream.until("INSTRUMENTATION_STATUS: tcp=", max(0, deadline - time.monotonic()))[-1]
                        family, marker, count, gap = line.split("=", 1)[1].split("/")
                        if int(marker) != phase or family not in waiting:
                            raise RuntimeError("Unexpected TCP checkpoint")
                        waiting.remove(family)
                        reports[family, phase] = int(count)
                        print(f"{network} {family}: {count} frames, maximum reply gap {gap} ms", flush=True)
            finally:
                signal("touch files/stream.stop")
            lines = stream.until("INSTRUMENTATION_CODE:", 32)
            check_instrumentation(lines)
            if proc.wait(timeout=5):
                raise RuntimeError("TCP probe did not finish")
            return reports, lines
    finally:
        try:
            shell("svc", "wifi", "enable")
        finally:
            signal(cleanup)


def verify_streams(result, server):
    reports, lines = result
    sessions = [line for line in server if line.startswith("SESSION ")]
    if set(sessions) != {"SESSION 1"} or len(sessions) < 3:
        raise RuntimeError("Linux could not confirm one session")
    for family in ("v4", "v6"):
        pattern = rf"INSTRUMENTATION_RESULT: stream{family[1]}=([0-9]+)/([0-9a-f]{{64}})/([0-9]+)"
        matches = [m.groups() for line in lines if (m := re.fullmatch(pattern, line))]
        if len(matches) != 1:
            raise RuntimeError(f"Missing or duplicate {family} TCP result")
        count, digest, gap = matches[0]
        expected = [f"STREAM OPEN {family}"]
        expected.extend(f"STREAM PHASE {family} {phase} {reports[family, phase]}" for phase in range(3))
        expected.append(f"STREAM DONE {family} {count} {digest}")
        actual = [line for line in server if line.startswith("STREAM ") and line.split()[2] == family]
        if actual != expected:
            raise RuntimeError(f"{family} TCP reconnect, sequence or digest mismatch")
        print(f"PASS {family}: one TCP connection, {count} frames, maximum gap {gap} ms, SHA-256 matched")


def run(args):
    adb = [args.adb, "-s", args.serial]
    user = str(args.user)

    def shell(*command, data=None, timeout=15):
        return subprocess.check_output(adb + ["shell", "-T", *command], input=data, timeout=timeout).decode().splitlines()

    def private(command, data=None):
        shell(f"run-as {APP} --user {user} sh -c '{command}'", data=data)

    def instrument(component, *options):
        return ["am", "instrument", "--user", user, "-w", "-r", *options, component]

    def handover(vpn, output, server):
        if shell("settings", "get", "global", "wifi_on") != ["1"]:
            raise RuntimeError("Start with Wi-Fi enabled")
        results = []
        previous = None
        try:
            for network in ("wifi", "cellular", "wifi"):
                if previous is not None:
                    shell("svc", "wifi", "disable" if network == "cellular" else "enable")
                previous = await_path(vpn, network, previous, 42 if args.public_ip and previous is None else 22)
                result = shell(*instrument(PEER), timeout=25 if args.public_ip else 15)
                check_instrumentation(result)
                for _ in EXPECTED:
                    server.extend(output.until("NAT ", 3))
                server.extend(output.until("SESSION ", 3))
                results.append(result)
        finally:
            shell("svc", "wifi", "enable")
        return results

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    for package in [APP, APP + ".test", "org.miga.android.devicechecks"]:
        if not shell("pm", "path", "--user", user, package):
            raise RuntimeError("Missing APK: " + package)
    with lab(args, port) as (ticket, output):
        if not args.public_ip:
            subprocess.run(adb + ["reverse", "--no-rebind", "tcp:42618", f"tcp:{port}"], check=True, timeout=10,
                           stdout=subprocess.DEVNULL)
        try:
            private("umask 077; mkdir -p files && rm -f files/dualstack.stop && cat > files/dualstack.ticket",
                    data=ticket.encode("ascii"))
            if args.socket_only:
                recover = args.v3 and args.transport != "v2"
                options = ["-e", "suite", "socket", "-e", "port", "42618", "-e", "transport", args.transport,
                           "-e", "recover", str(recover).lower()]
                result = shell(*instrument(TUNNEL, *options), timeout=100)
                if args.transport == "3.0" and not args.v3:
                    server = output.until("STOPPED", 15)
                    counts = [line.split()[1:] for line in server if line.startswith("REQUESTS ")]
                    errors = [line for line in result if line.startswith("INSTRUMENTATION_RESULT: failed=")]
                    if (errors != ["INSTRUMENTATION_RESULT: failed=session (SocketException)"] or
                            len(counts) != 1 or int(counts[0][0]) < 2 or counts[0][1] != "0" or
                            any(line.startswith(("ACTIVE ", "NAT ", "WRONG_SOURCE ")) for line in server)):
                        raise RuntimeError(f"Expected a 3.0 timeout with Allocate retries only, counts={counts}, errors={errors}")
                    print("PASS Android 3.0 refused without fallback, Allocate requests", counts[0][0])
                    return
                check_instrumentation(result)
                server = output.until("STOPPED", 15)
                verify_protocol(server, recover)
                payloads = [line.split()[1] for line in server if line.startswith("NAT ")]
                if (payloads != ["v4-udp-48", "v6-udp-48"] * (2 if recover else 1) or
                        any(line.startswith("WRONG_SOURCE ") for line in server)):
                    raise RuntimeError("Incorrect UDP response count or NAT source")
                print("PASS Android socket, UDP IPv4/IPv6, NAT44/NAT66" + (", Resume" if recover else ""))
                return
            options = ["-e", "suite", "dualstack", "-e", "port", "42618", "-e", "maxProtocolVersion", args.maximum]
            if args.public_ip:
                options.extend(["-e", "directServer", "true"])
            with background(adb + ["shell", *instrument(TUNNEL, *options)]) as (proc, vpn):
                try:
                    vpn.until("INSTRUMENTATION_STATUS: dualstack=ready", 60)
                    print("VPN ready for Device Checks", flush=True)
                    server = []
                    if args.tcp_continuity:
                        stream_result = stream_handover(adb, user, shell, instrument, vpn)
                    elif args.handover:
                        peers = handover(vpn, output, server)
                    else:
                        server.extend(output.until("ACTIVE ", 35))
                        peers = [shell(*instrument(PEER), timeout=60)]
                finally:
                    private("touch files/dualstack.stop")
                lines = vpn.until("INSTRUMENTATION_CODE:", 25)
                check_instrumentation(lines)
                if "INSTRUMENTATION_RESULT: passed=dualstack" not in lines or proc.wait(timeout=5):
                    raise RuntimeError("Tunnel shutdown did not complete")
            if args.public_ip:
                output.process.stdin.write(b"STOP\n")
                output.process.stdin.flush()
            server.extend(output.until("STOPPED", 15))
            verify_protocol(server, args.v3, args.maximum)
            if args.tcp_continuity:
                verify_streams(stream_result, server)
                return
            deliveries = [line for line in server if line.startswith(("NAT ", "WRONG_SOURCE "))]
            if len(deliveries) != len(peers) * len(EXPECTED):
                raise RuntimeError(f"Unexpected delivery count: {len(deliveries)}")
            for index, peer in enumerate(peers):
                start = index * len(EXPECTED)
                compare(peer, deliveries[start:start + len(EXPECTED)])
            if args.handover:
                sessions = [line for line in server if line.startswith("SESSION ")]
                if set(sessions) != {"SESSION 1"} or len(sessions) < 3 or any(line.startswith("TCP_ERROR ") for line in server):
                    raise RuntimeError("Linux could not confirm a single active session")
                print("PASS Wi-Fi -> cellular -> Wi-Fi in one Linux session")
        finally:
            try:
                private("rm -f files/dualstack.ticket files/dualstack.stop")
            finally:
                if not args.public_ip:
                    subprocess.run(adb + ["reverse", "--remove", "tcp:42618"], check=True, timeout=10)
    print(f"PASS Android dual-stack tunnel, {len(peers) * len(EXPECTED)} checks, clean shutdown")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--host", required=True, help="SSH target on a disposable Linux VM, root required")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--identity", type=Path)
    parser.add_argument("--known-hosts", type=Path)
    parser.add_argument("--public-ip", type=ipaddress.IPv4Address,
                        help="Expose the isolated fixture on this server IPv4 using temporary UDP DNAT 26010-26019")
    parser.add_argument("--v3", action="store_true")
    parser.add_argument("--server-defaults", action="store_true",
                        help="Omit enable_transport_3 in the fixture. Use --v3 to expect a 3.0 session.")
    parser.add_argument("--maximum", choices=["auto", "2.0", "2.1", "3.0"], default="auto")
    parser.add_argument("--socket-only", action="store_true")
    parser.add_argument("--tcp-continuity", action="store_true", help="Keep IPv4 and IPv6 TCP streams open across both switches")
    parser.add_argument("--handover", action="store_true", help="Toggle phone Wi-Fi off and on during the v3 VPN test")
    parser.add_argument("--transport", choices=["auto", "v2", "3.0"], default="auto")
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", required=True)
    parser.add_argument("--user", type=int, default=0)
    args = parser.parse_args()
    if args.socket_only and args.maximum != "auto":
        parser.error("--maximum requires the VPN test")
    if args.handover and args.maximum in ("2.0", "2.1"):
        parser.error("--handover requires transport 3.0")
    if not args.socket_only and args.transport != "auto":
        parser.error("--transport requires --socket-only")
    if args.handover and (not args.v3 or args.socket_only):
        parser.error("--handover requires --v3 and the VPN test")
    if args.tcp_continuity and not args.handover:
        parser.error("--tcp-continuity requires --v3 --handover")
    if args.public_ip and not args.handover:
        parser.error("--public-ip requires --v3 --handover")
    run(args)
