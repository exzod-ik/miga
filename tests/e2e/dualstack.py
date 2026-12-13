"""Run the USB dual-stack test with the three test APKs already installed."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import queue
import re
import socket
import subprocess
import threading
import time

APP = "org.miga.android.e2e"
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
    binary = args.server.read_bytes()
    command = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=10", "-p", str(args.ssh_port)]
    if interface is None:
        command.extend(["-L", f"127.0.0.1:{port}:127.0.0.1:42618"])
    if args.identity:
        command.extend(["-i", str(args.identity)])
    if args.known_hosts:
        command.extend(["-o", f"UserKnownHostsFile={args.known_hosts}"])
    remote = f"""set -eu
test "$(id -u)" = 0
umask 077
mkdir -p "$HOME/Build"
work=$(mktemp -d "$HOME/Build/dualstack.XXXXXXXX")
cd "$work"
trap 'rm -f ./miga_server ./lab.py && rmdir "$work"' EXIT
head -c {len(script)} > lab.py
head -c {len(binary)} > miga_server
chmod 700 miga_server
python3 -Bu lab.py {interface or ""}"""
    with background(command + ["--", args.host, remote]) as (proc, output):
        proc.stdin.write(script)
        proc.stdin.write(binary)
        proc.stdin.flush()
        ready = output.until("READY ", 40)[-1]
        ticket = ready.removeprefix("READY ")
        if interface is None and not re.fullmatch("[0-9a-f]{48}", ticket):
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


def run(args):
    adb = [args.adb, "-s", args.serial]
    user = str(args.user)

    def shell(*command, data=None, timeout=15):
        return subprocess.check_output(adb + ["shell", "-T", *command], input=data, timeout=timeout).decode().splitlines()

    def private(command, data=None):
        shell(f"run-as {APP} --user {user} sh -c '{command}'", data=data)

    def instrument(component, *options):
        return ["am", "instrument", "--user", user, "-w", "-r", *options, component]

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    for package in [APP, APP + ".test", "org.miga.android.devicechecks"]:
        if not shell("pm", "path", "--user", user, package):
            raise RuntimeError("Missing APK: " + package)
    with lab(args, port) as (ticket, output):
        subprocess.run(adb + ["reverse", "--no-rebind", "tcp:42618", f"tcp:{port}"], check=True, timeout=10,
                       stdout=subprocess.DEVNULL)
        try:
            private("umask 077; mkdir -p files && rm -f files/dualstack.stop && cat > files/dualstack.ticket",
                    data=ticket.encode("ascii"))
            options = ["-e", "suite", "dualstack", "-e", "port", "42618"]
            with background(adb + ["shell", *instrument(TUNNEL, *options)]) as (proc, vpn):
                try:
                    vpn.until("INSTRUMENTATION_STATUS: dualstack=ready", 60)
                    print("VPN ready for Device Checks", flush=True)
                    peer = shell(*instrument(PEER), timeout=60)
                finally:
                    private("touch files/dualstack.stop")
                lines = vpn.until("INSTRUMENTATION_CODE:", 25)
                check_instrumentation(lines)
                if "INSTRUMENTATION_RESULT: passed=dualstack" not in lines or proc.wait(timeout=5):
                    raise RuntimeError("Tunnel shutdown did not complete")
            compare(peer, output.until("STOPPED", 15))
        finally:
            try:
                private("rm -f files/dualstack.ticket files/dualstack.stop")
            finally:
                subprocess.run(adb + ["reverse", "--remove", "tcp:42618"], check=True, timeout=10)
    print("PASS Android dual-stack tunnel, 8 checks, clean shutdown")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--host", required=True, help="SSH target on a disposable Linux VM, root required")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--identity", type=Path)
    parser.add_argument("--known-hosts", type=Path)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", required=True)
    parser.add_argument("--user", type=int, default=0)
    run(parser.parse_args())
