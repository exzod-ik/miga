"""Opt-in public UDP ingress for the isolated Android dual-stack fixture."""
from contextlib import ExitStack, contextmanager
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import sys
import tempfile
import time

import dualstack_lab as lab


@contextmanager
def public_ingress(ns, host):
    address = ipaddress.IPv4Address(host)
    if not address.is_global or address.is_multicast:
        raise ValueError("A public IPv4 address is required")
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        raise RuntimeError("Host forwarding is disabled")
    interfaces = [link["ifname"] for link in json.loads(lab.run("ip", "-j", "-4", "addr", "show"))
                  if any(item["local"] == host for item in link["addr_info"])]
    if len(interfaces) != 1:
        raise RuntimeError("Expected one public interface")
    subnet = ipaddress.ip_network("192.0.2.244/30")
    gateway, endpoint = map(str, subnet.hosts())
    for row in json.loads(lab.run("ip", "-j", "-4", "route", "show", "table", "all")):
        dest = row.get("dst", "default")
        if dest != "default" and subnet.overlaps(ipaddress.ip_network(dest, strict=False)):
            raise RuntimeError("Fixture subnet already in use")
    name = "mg" + secrets.token_hex(5)
    ip = ("ip", "-n", ns)
    inside = ("ip", "netns", "exec", ns)
    with ExitStack() as cleanup:
        for port in range(26010, 26020):
            guard = cleanup.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            guard.bind((host, port))
        lab.run("ip", "link", "add", name, "type", "veth", "peer", "name", "uplink", "netns", ns)
        cleanup.callback(lab.run, "ip", "link", "del", name)
        lab.run("ip", "addr", "add", gateway + "/30", "dev", name)
        lab.run(*ip, "addr", "add", endpoint + "/30", "dev", "uplink")
        lab.run(*ip, "addr", "add", host + "/32", "dev", "lo")
        for tool in ("iptables", "ip6tables"):
            for direction in ("-i", "-o"):
                lab.run(*inside, tool, "-I", "FORWARD", direction, "uplink", "-j", "DROP")
        lab.run(*inside, "sysctl", "-qw", "net.ipv4.conf.uplink.rp_filter=2")
        lab.run("ip", "link", "set", name, "up")
        lab.run(*ip, "link", "set", "uplink", "up")
        lab.run(*ip, "route", "add", "default", "via", gateway, "dev", "uplink", "table", "211")
        lab.run(*ip, "rule", "add", "from", host + "/32", "table", "211", "priority", "100")
        ports = ("-p", "udp", "--dport", "26010:26019")
        lab.run(*inside, "iptables", "-t", "nat", "-I", "PREROUTING", "-i", "uplink", "-d", endpoint,
                *ports, "-j", "DNAT", "--to-destination", host)
        table = ("iptables", "-w", "3", "-t", "nat")
        rule = ("PREROUTING", "-i", interfaces[0], "-d", host, *ports, "-m", "comment", "--comment", name,
                "-j", "DNAT", "--to-destination", endpoint)
        lab.run(*table, "-I", *rule)
        cleanup.callback(lab.run, *table, "-D", *rule)
        yield


def serve(host, ready, finished, trace=None):
    os.umask(0o077)
    os.environ["MIGA_HANDOVER"] = "1"
    if os.getenv("MIGA_TEST_V3") != "default":
        os.environ["MIGA_TEST_V3"] = "1"
    with ExitStack() as stack:
        server = stack.enter_context(lab.namespace())
        peer = stack.enter_context(lab.namespace())
        lab.configure(server, peer)
        stack.enter_context(public_ingress(server, host))
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/run", prefix="miga-e2e-")))
        invitation = stack.enter_context(lab.start_server(server, root, host, local_observer=True))
        with open("/proc/self/ns/net", "rb") as original:
            try:
                lab.start_responders(peer)
                if trace is not None:
                    lab.enter_namespace(server)
                    trace()
            finally:
                if ctypes.CDLL(None, use_errno=True).setns(original.fileno(), 0) != 0:
                    raise OSError(ctypes.get_errno(), "restore host network")
        ready(invitation)
        deadline = time.monotonic() + 160
        while time.monotonic() < deadline and not finished():
            time.sleep(0.2)
    lab.emit("STOPPED")


if __name__ == "__main__":
    def publish(invitation):
        lab.emit("READY", invitation.decode("ascii"))

    def request_stop(signum, frame):
        global stopping
        stopping = True

    stopping = False
    signal.signal(signal.SIGHUP, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    serve(sys.argv[1], publish, lambda: stopping or bool(select.select([sys.stdin], [], [], 0)[0]))
