import os
import select
import socket
import struct
import sys
import threading
from contextlib import ExitStack
from pathlib import Path

import dualstack_lab as lab


def attach(ns, address):
    lab.run("ip", "link", "add", "link", "enp0s3", "name", "uplink", "netns", ns, "type", "ipvlan", "mode", "l2")
    lab.run("ip", "-n", ns, "addr", "add", address + "/29", "dev", "uplink")
    lab.run("ip", "-n", ns, "link", "set", "uplink", "up")


dropped_queries = []
bypass = threading.Event()


def monitor(action):
    if action == "dns-check":
        if len(dropped_queries) != 2 or dropped_queries[0] != dropped_queries[1]:
            return "unexpected-retry"
        return "bypass" if bypass.is_set() else "no-bypass"
    if action == "offline":
        lab.run("ip", "netns", "exec", first, "iptables", "-I", "INPUT", "-i", "uplink", "-p", "udp", "-j", "DROP")
        for protocol in ("tcp", "udp"):
            lab.run("ip", "netns", "exec", router, "iptables", "-I", "INPUT", "-d", lab.ECHO4, "-p", protocol,
                    "--dport", "39011", *(["--syn"] if protocol == "tcp" else []), "-j", "ACCEPT")
        return "offline"
    if action == "verify":
        counters = lab.run("ip", "netns", "exec", router, "iptables", "-nvxL", "INPUT")
        rows = [int(line.split()[0]) for line in counters.splitlines() if "dpt:39011" in line]
        if rows != [0, 0]:
            return "bypass"
        return "verified"
    return "local"


def serve(ns, label, address, expected, started):
    lab.enter_namespace(ns)
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        for sock in (tcp, udp):
            sock.bind((address, 39011))
        tcp.listen()
        started.set()
        while True:
            for listener in select.select([tcp, udp], [], [])[0]:
                if listener is udp:
                    message, source = udp.recvfrom(128)
                    if message == b"timeout":
                        bypass.set()
                    if source[0] != expected:
                        raise RuntimeError("wrong UDP source")
                    reply = monitor(message.decode()) if label == "local" else label
                    udp.sendto(reply.encode(), source)
                else:
                    conn, source = tcp.accept()
                    with conn:
                        if source[0] != expected:
                            raise RuntimeError("wrong TCP source")
                        conn.settimeout(5)
                        conn.recv(4096)
                        conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n" + label.encode())


def dns(ns, address, expected, target, started):
    lab.enter_namespace(ns)
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((address, 53))
        started.set()
        while True:
            data, source = sock.recvfrom(1232)
            if source[0] != expected:
                raise RuntimeError("wrong DNS source")
            end = data.find(b"\x00", 12)
            if end < 0 or not data[12:end].endswith(b"\x05route\x04test"):
                continue
            kind = int.from_bytes(data[end + 1:end + 3], "big")
            if kind not in (1, 28):
                continue
            if target == "192.88.99.11" and data[12:end] == b"\x07timeout\x05route\x04test":
                dropped_queries.append(data[:2])
                continue
            value = socket.inet_aton(target) if kind == 1 else socket.inet_pton(socket.AF_INET6, lab.ECHO6)
            answer = struct.pack("!HHHIH", 0xc00c, kind, 1, 30, len(value)) + value
            sock.sendto(data[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + data[12:end + 5] + answer, source)


def responder(*args, handler=serve):
    started = threading.Event()
    threading.Thread(target=handler, args=(*args, started), daemon=True).start()
    if not started.wait(5):
        raise RuntimeError("responder startup")


os.umask(0o077)
os.environ["MIGA_TEST_V3"] = "1"
with ExitStack() as stack:
    invites = []
    for label, address in (("A", "192.0.2.129"), ("B", "192.0.2.131")):
        vps, peer = (stack.enter_context(lab.namespace()) for _ in range(2))
        if label == "A":
            first = vps
        lab.configure(vps, peer)
        attach(vps, address)
        root = Path.cwd() / label
        root.mkdir()
        invites.append(stack.enter_context(lab.start_server(vps, root, address)).decode("ascii"))
        responder(peer, label, lab.ECHO4, "192.0.2.1")
        target = "192.88.99.10" if label == "A" else "192.88.99.11"
        lab.run("ip", "-n", peer, "addr", "add", target + "/32", "dev", "lo")
        responder(peer, label + "-dns", target, "192.0.2.1")
        responder(peer, lab.DNS, "192.0.2.1", target, handler=dns)
    router = stack.enter_context(lab.namespace())
    attach(router, "192.0.2.132")
    for name, ip in (("direct", lab.ECHO4), ("local", "10.201.0.1")):
        lab.run("ip", "-n", router, "addr", "add", ip + "/32", "dev", "uplink")
        responder(router, name, ip, "192.0.2.130")
    responder(router, "10.201.0.1", "192.0.2.130", lab.ECHO4, handler=dns)
    print("READY", *invites, flush=True)
    sys.stdin.readline()
print("STOPPED", flush=True)
