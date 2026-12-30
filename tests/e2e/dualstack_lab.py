"""Ephemeral Linux side of the Android and Windows dual-stack tests, run by dualstack.py."""
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager

ECHO4 = "192.88.99.9"
ECHO6 = "2001:db8:18:2::9"
DNS = "192.0.0.9"
FRAME = struct.Struct("!HHH")
BINARY = Path.cwd() / "miga_server"


output_lock = threading.Lock()


def emit(*fields):
    with output_lock:
        print(*fields, flush=True)


def run(*args):
    return subprocess.check_output(args, text=True, timeout=12)


@contextmanager
def namespace():
    name = "miga-" + secrets.token_hex(5)
    run("ip", "netns", "add", name)
    try:
        run("ip", "-n", name, "link", "set", "lo", "up")
        yield name
    finally:
        run("ip", "netns", "del", name)


def configure(server, peer):
    run("ip", "link", "add", "wan", "netns", server, "type", "veth", "peer", "name", "peer", "netns", peer)
    for ns, dev, end in [(server, "wan", 1), (peer, "peer", 2)]:
        run("ip", "-n", ns, "link", "set", dev, "up")
        run("ip", "-n", ns, "addr", "add", f"192.0.2.{end}/30", "dev", dev)
        run("ip", "-n", ns, "addr", "add", f"2001:db8:18:1::{end}/64", "dev", dev, "nodad")
    for address in [ECHO4, DNS]:
        run("ip", "-n", peer, "addr", "add", address + "/32", "dev", "lo")
    run("ip", "-n", peer, "addr", "add", ECHO6 + "/128", "dev", "lo", "nodad")
    run("ip", "netns", "exec", server, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    run("ip", "-n", server, "route", "add", "default", "via", "192.0.2.2")
    run("ip", "-n", server, "-6", "route", "add", "default", "via", "2001:db8:18:1::2", "dev", "wan")


@contextmanager
def start_server(ns, root, host, *, local_observer=False, require_ipv6=True, control_ports=(26010, 26019)):
    config = root / "fixture.json"
    settings = dict(protocol=2, host=host, interface="wan", virtual_subnet="10.82.0.0/16",
                    control_ports=list(control_ports), max_sessions=4, dns_server=DNS,
                    state_directory=str(root / "state"))
    if os.getenv("MIGA_TEST_V3") != "default":
        settings["enable_transport_3"] = os.getenv("MIGA_TEST_V3") == "1"
    config.write_text(json.dumps(settings))
    server = subprocess.Popen(["ip", "netns", "exec", ns, BINARY, "--config", config], cwd=root,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 15
        while not (root / "state/admin.sock").is_socket():
            if server.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("MIGA did not start")
            time.sleep(0.1)
        if require_ipv6 and "fd53:4d49:4741::/96" not in run("ip", "-n", ns, "-6", "route", "show", "dev", "tun_miga"):
            raise RuntimeError("Missing tunnel IPv6 route")
        for tool in (["iptables", "ip6tables"] if require_ipv6 else ["iptables"]):
            rules = run("ip", "netns", "exec", ns, tool, "-t", "nat", "-S", "MIGA_V2_NAT")
            if "MASQUERADE" not in rules:
                raise RuntimeError(f"Missing {tool} NAT")
        reply = run(BINARY, "client", "add", "--name", "dualstack", "--limit", "1", "--request-id",
                    secrets.token_hex(16), "--config", config, "--json")
        stopped = threading.Event()

        def sessions_snapshot():
            if not local_observer:
                return json.loads(run(BINARY, "session", "list", "--config", config, "--json"))["sessions"]
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.settimeout(3)
                client.connect(str(root / "state/admin.sock"))
                credentials = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                if struct.unpack("3i", credentials)[1] != os.geteuid():
                    raise PermissionError("Unexpected administrator socket owner")
                client.sendall(b'{"scope":"session","operation":"list"}')
                return json.loads(client.recv(65536))["sessions"]

        def observe():
            last = None
            sessions = {}
            failures = 0
            while not stopped.wait(0.5 if local_observer else 0.3):
                try:
                    rows = sessions_snapshot()
                except (subprocess.CalledProcessError, OSError, KeyError, ValueError):
                    failures += 1
                    if failures >= 3:
                        emit("ACTIVE unavailable")
                        return
                    continue
                failures = 0
                active = [row["protocol"] for row in rows if row["state"] == "active"]
                if os.environ.get("MIGA_HANDOVER") == "1":
                    ids = [sessions.setdefault(row["id"], len(sessions) + 1)
                           for row in rows if row["state"] == "active"]
                    if ids:
                        emit("SESSION " + " ".join(map(str, ids)))
                if active != last and active:
                    emit("ACTIVE " + ",".join(active))
                last = active

        observer = threading.Thread(target=observe, daemon=True)
        observer.start()
        try:
            yield json.loads(reply)["versioned_invitation"].encode("ascii")
        finally:
            stopped.set()
            observer.join(13)
    finally:
        server.terminate()
        try:
            server.wait(timeout=8)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


def enter_namespace(ns):
    libc = ctypes.CDLL(None, use_errno=True)
    with open("/run/netns/" + ns, "rb") as handle:
        if libc.setns(handle.fileno(), 0) != 0:
            raise OSError(ctypes.get_errno(), "setns")


def dns_reply(query):
    if not re.fullmatch(rb"\x10[0-9a-f]{16}\x07issue18\x04test\x00", query[12:-4]) or query[-2:] != b"\0\1":
        return None
    kind = int.from_bytes(query[-4:-2], "big")
    if kind not in (1, 28):
        return None
    address = socket.inet_aton(ECHO4) if kind == 1 else socket.inet_pton(socket.AF_INET6, ECHO6)
    answer = struct.pack("!HHHIH", 0xc00c, kind, 1, 10, len(address)) + address
    return query[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + query[12:] + answer


def record(label, request, source):
    expected = "2001:db8:18:1::1" if label.startswith("v6") else "192.0.2.1"
    outcome = "NAT" if source == expected else "WRONG_SOURCE"
    emit(f"{outcome} {label} {hashlib.sha256(request).hexdigest()}")


def responder(sock, family, protocol):
    while True:
        if protocol == "stream":
            client, peer = sock.accept()
            with client:
                client.settimeout(12)
                if peer[0] != "192.0.2.1":
                    raise RuntimeError("Wrong TCP stream source")
                for _ in range(33):
                    client.sendall(receive(client, 32))
                client.sendall(hashlib.sha256(receive(client, 1048576)).digest())
        elif protocol == "tcp":
            client, peer = sock.accept()
            with client:
                client.settimeout(6)
                try:
                    data = receive(client, 48 if sock.getsockname()[1] == 42021 else 4096)
                    client.sendall(data)
                except (OSError, EOFError):
                    emit(f"TCP_ERROR {family}")
                    continue
                record(f"{family}-tcp-{len(data)}", data, peer[0])
        else:
            data, peer = sock.recvfrom(4096)
            if protocol == "dns":
                reply = dns_reply(data)
                if reply is None:
                    continue
                label = "dns-A" if data[-3] == 1 else "dns-AAAA"
                request = data[2:]
            else:
                reply = request = data
                label = f"{family}-udp-{len(data)}"
            sock.sendto(reply, peer)
            record(label, request, peer[0])


def tcp_continuity(listener, family):
    expected = "192.0.2.1" if family == "v4" else "2001:db8:18:1::1"
    while True:
        client, peer = listener.accept()
        with client:
            emit(f"STREAM OPEN {family}")
            client.settimeout(35)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            digest = hashlib.sha256()
            count = 0
            phase = 0
            seen = [0, 0, 0]
            try:
                if peer[0] != expected:
                    raise ValueError("Unexpected NAT source")
                while True:
                    first = client.recv(256)
                    if not first:
                        break
                    frame = first + receive(client, 256 - len(first))
                    sequence, marker = struct.unpack_from("!II", frame)
                    if sequence != count or marker > 2 or marker not in (phase, phase + 1) or count >= 600:
                        raise ValueError("Invalid stream sequence")
                    client.sendall(frame)
                    digest.update(frame)
                    count += 1
                    phase = marker
                    seen[phase] += 1
                    if seen[phase] == 5:
                        emit(f"STREAM PHASE {family} {phase} {count}")
                if min(seen) < 5:
                    raise ValueError("Incomplete stream")
                emit(f"STREAM DONE {family} {count} {digest.hexdigest()}")
            except (OSError, EOFError, ValueError) as error:
                emit(f"STREAM ERROR {family} {type(error).__name__}")


def start_responders(peer):
    enter_namespace(peer)
    stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stream.bind((ECHO4, 42019))
    stream.listen()
    threading.Thread(target=responder, args=(stream, "v4", "stream"), daemon=True).start()
    for host in [ECHO4, ECHO6, DNS]:
        ipv6 = host == ECHO6
        if host != DNS and os.environ.get("MIGA_TEST_TCP") == "1":
            listener = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_STREAM)
            listener.bind((host, 42020))
            listener.listen()
            threading.Thread(target=tcp_continuity, args=(listener, "v6" if ipv6 else "v4"), daemon=True).start()
        for protocol, port in ([("dns", 53)] if host == DNS else [("tcp", 42018), ("udp", 42018), ("tcp", 42021)]):
            sock = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET,
                                 socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM)
            sock.bind((host, port))
            if protocol == "tcp":
                sock.listen()
            threading.Thread(target=responder, args=(sock, "v6" if ipv6 else "v4", protocol), daemon=True).start()


def receive(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError("Incomplete TCP message")
        data.extend(chunk)
    return bytes(data)


def relay(conn, invitation, deadline):
    clients = {}
    ports = set()
    attempts = other = 0

    def announce():
        for row in Path("/proc/net/udp").read_text().splitlines()[1:]:
            address, port = row.split()[1].split(":")
            number = int(port, 16)
            if address == "0100007F" and number not in ports:
                ports.add(number)
                conn.sendall(FRAME.pack(number, 0, 0))

    conn.sendall(struct.pack("!H", len(invitation)) + invitation)
    announce()
    with ExitStack() as stack:
        while time.monotonic() < deadline:
            reverse = {sock: port for port, sock in clients.items()}
            ready, _, _ = select.select([conn, sys.stdin, *reverse], [], [], 1)
            if sys.stdin in ready:
                raise RuntimeError("Test runner disconnected")
            for sock in ready:
                if sock == conn:
                    if not conn.recv(1, socket.MSG_PEEK):
                        emit("REQUESTS", attempts, other)
                        return
                    target, client, size = FRAME.unpack(receive(conn, FRAME.size))
                    if target not in ports or not 0 < size <= 4096:
                        raise ValueError("Invalid UDP frame")
                    if client not in clients:
                        if len(clients) >= 16:
                            raise RuntimeError("Too many test sockets")
                        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                        udp.bind(("127.0.0.2", 0))
                        clients[client] = udp
                    request = receive(conn, size)
                    if request[:2] == b"\0\x03" and request[4:8] == b"\x21\x12\xa4\x42":
                        attempts += 1
                    else:
                        other += 1
                    clients[client].sendto(request, ("127.0.0.1", target))
                else:
                    data, (source, port) = sock.recvfrom(4096)
                    if source != "127.0.0.1":
                        raise ValueError("Unexpected server address")
                    if 26010 <= port <= 26019:
                        announce()
                    conn.sendall(FRAME.pack(port, reverse[sock], len(data)) + data)
    raise TimeoutError("VPN session timed out")


def attach_windows(ns, interface):
    run("ip", "link", "add", "link", interface, "name", "uplink", "netns", ns, "type", "ipvlan", "mode", "l2")
    for tool in ("iptables", "ip6tables"):
        run("ip", "netns", "exec", ns, tool, "-I", "FORWARD", "-i", "uplink", "-j", "DROP")
    run("ip", "-n", ns, "addr", "add", "192.0.2.129/30", "dev", "uplink")
    run("ip", "-n", ns, "addr", "add", "2001:db8:18:3::1/64", "dev", "uplink", "nodad")
    run("ip", "-n", ns, "link", "set", "uplink", "up")


def main():
    os.umask(0o077)
    with socket.socket() as listener, namespace() as server, namespace() as peer, \
            tempfile.TemporaryDirectory(dir="/run", prefix="miga-e2e-") as directory:
        configure(server, peer)
        windows = len(sys.argv) == 2
        if windows:
            attach_windows(server, sys.argv[1])
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 42618))
            listener.listen(1)
        host = "192.0.2.129" if windows else "127.0.0.1"
        with start_server(server, Path(directory), host) as invitation:
            start_responders(peer)
            if windows:
                emit("READY", invitation.decode("ascii"))
                if not select.select([sys.stdin], [], [], 300)[0] or sys.stdin.readline().strip() != "STOP":
                    raise RuntimeError("Windows runner disconnected")
            else:
                enter_namespace(server)
                ticket = secrets.token_hex(24)
                emit("READY", ticket)
                ready, _, _ = select.select([listener, sys.stdin], [], [], 75)
                if listener not in ready:
                    raise TimeoutError("No USB client")
                with listener.accept()[0] as conn:
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    conn.settimeout(8)
                    if not hmac.compare_digest(receive(conn, 48), ticket.encode("ascii")):
                        raise ValueError("Wrong test ticket")
                    relay(conn, invitation, time.monotonic() + 140)
    emit("STOPPED")


if __name__ == "__main__":
    main()
