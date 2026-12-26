import os
import select
import socket
import sys
import threading
from contextlib import ExitStack
from pathlib import Path

import dualstack_lab as lab


def attach(ns, address):
    lab.run("ip", "link", "add", "link", "enp0s3", "name", "uplink", "netns", ns, "type", "ipvlan", "mode", "l2")
    lab.run("ip", "-n", ns, "addr", "add", address + "/29", "dev", "uplink")
    lab.run("ip", "-n", ns, "link", "set", "uplink", "up")


def monitor(action):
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


def responder(*args):
    started = threading.Event()
    threading.Thread(target=serve, args=(*args, started), daemon=True).start()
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
    router = stack.enter_context(lab.namespace())
    attach(router, "192.0.2.132")
    for name, ip in (("direct", lab.ECHO4), ("local", "10.201.0.1")):
        lab.run("ip", "-n", router, "addr", "add", ip + "/32", "dev", "uplink")
        responder(router, name, ip, "192.0.2.130")
    print("READY", *invites, flush=True)
    sys.stdin.readline()
print("STOPPED", flush=True)
