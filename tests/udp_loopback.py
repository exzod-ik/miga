import os
import re
import select
import socket
import subprocess
import time
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path


REPORTS = Path(__file__).resolve().parents[1] / "Artifacts" / "udp-loopback"
FAMILIES = ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"))
DEADLINES = (0.1, 0.2, 0.4, 0.7, 1.1, 2.3)
COUNT = 10


def snapshot():
    command = r"""
    foreach ($name in 'MigaClient','Adguard Service','WinDivert','adgnetworkwfpdrv','adgnetworksockdrv') {
        $service = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($service) { "$name=$($service.Status)" }
    }
    $t = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\MIGA\Tunnel' -Name Mode,Status -ErrorAction SilentlyContinue
    "Mode=$($t.Mode)"
    "Status=$($t.Status)"
    "ClientPID=$((Get-Process -Name miga_client -ErrorAction SilentlyContinue).Id)"
    """
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, timeout=12, check=True,
        )
        fields = dict(line.split("=", 1) for line in result.stdout.decode("ascii").splitlines() if "=" in line)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return "unknown", {}
    state = "unknown"
    match = re.fullmatch(r"(\d+):\d+:([14]):0", fields.get("Status", ""))
    if fields.get("MigaClient") == "Stopped" and not fields.get("ClientPID"):
        state = "off"
    elif match and fields.get("MigaClient") == "Running" and match[1] == fields.get("ClientPID"):
        if match[2] == "1" and fields.get("Mode") == "stopped":
            state = "off"
        elif match[2] == "4" and fields.get("Mode") == "running":
            state = "on"
    return state, fields


def last_localhost_setting():
    logs = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Adguard" / "Logs" / "service"
    try:
        for path in sorted(logs.glob("service_*.log"), reverse=True)[:8]:
            saved = None
            with path.open(encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    if "Windows advanced settings have been saved" not in line:
                        continue
                    flag = re.search(r'"filterLocalhost"\s*:\s*\{([^}]*)\}', line)
                    stamp = re.search(r"\d+\.\d+\.\d+ \d+:\d+:\d+", line)
                    value = re.search(r'"value"\s*:\s*(true|false)', flag[1]) if flag else None
                    saved = f"{stamp[0] if stamp else '?'} value={value[1] if value else 'unspecified'}"
            if saved:
                return saved
    except OSError:
        pass
    return "unknown"


def probe(stack, family, host, mode):
    def endpoint():
        sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((host, 0))
        return sock

    sender = endpoint() if mode == "one-sender" else None
    receiver = endpoint() if mode == "one-receiver" else None
    pairs = [(sender or endpoint(), receiver or endpoint()) for _ in range(COUNT)]
    received = {(r, s.getsockname()): set() for s, r in pairs}
    readers = list({r for _, r in pairs})
    unexpected = 0
    start = time.monotonic()
    for seq, deadline in enumerate(DEADLINES, 1):
        for s, r in pairs:
            s.sendto(bytes([seq]), r.getsockname())
        while (left := start + deadline - time.monotonic()) > 0:
            for r in select.select(readers, [], [], left)[0]:
                data, source = r.recvfrom(65535)
                seen = received.get((r, source))
                if seen is None or len(data) != 1 or not 1 <= data[0] <= seq:
                    unexpected += 1
                else:
                    seen.add(data[0])
    counts = [sum(n in seen for seen in received.values()) for n in range(1, len(DEADLINES) + 1)]
    first = "".join("+" if 1 in seen else "-" for seen in received.values())
    return f"first={counts[0]}/{COUNT} ({first}) by_sequence={counts} total={sum(counts)}/{COUNT * len(counts)} unexpected={unexpected}"


def main():
    REPORTS.mkdir(parents=True, exist_ok=True)
    started = datetime.now().astimezone()
    before = snapshot()
    path = REPORTS / f"{started:%Y%m%d-%H%M%S-%f}-miga-{before[0]}.txt"
    print(f"Report: {path}", flush=True)
    with path.open("x", encoding="utf-8") as report:
        def record(message):
            print(message, file=report, flush=True)
            print(message, flush=True)

        record(f"Started: {started.isoformat()}")
        record(f"Before: tunnel={before[0]} {before[1]}")
        record(f"AdGuard filterLocalhost (last logged save only): {last_localhost_setting()}")
        errors = 0
        with ExitStack() as stack:
            for mode in ("independent", "one-sender", "one-receiver"):
                for family, host in FAMILIES:
                    try:
                        result = probe(stack, family, host, mode)
                    except OSError as exc:
                        result = f"ERROR {exc}"
                        errors += 1
                    record(f"{host} {mode}: {result}")
        after = snapshot()
        record(f"After: tunnel={after[0]} {after[1]}")
        if before != after or before[0] == "unknown":
            record("WARNING: system state changed or tunnel state unknown.")
        record(f"Finished: {datetime.now().astimezone().isoformat()} errors={errors}")
        return int(errors != 0)


if __name__ == "__main__":
    raise SystemExit(main())
