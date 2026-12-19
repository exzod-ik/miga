from contextlib import closing
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys


BINARY = "/usr/local/miga_server"
CLI = "/usr/local/bin/miga-server"
CONFIG = "/etc/miga/config.json"
STATE = "/var/lib/miga"
LOCK = "/run/miga-update.lock"
UNIT = "miga_server.service"
RX = "miga-rx-ring.service"
RX_HELPER = "/usr/local/libexec/miga-rx-ring"
SYSCTL = "/etc/sysctl.d/90-miga-v2.conf"
JOURNAL = "/etc/miga/.miga-control-ports.journal"
RECEIPT = "/etc/miga/.miga-control-ports.last"
SYSTEMD = "/etc/systemd/system"
CORE_UNIT = """[Unit]
Description=MIGA protocol v2 server
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/miga_server --config /etc/miga/config.json
Restart=on-failure
RestartSec=10
User=root
Group=root
UMask=0077
LimitNOFILE=40960

[Install]
WantedBy=multi-user.target"""
CORE_UNIT_MIXED = CORE_UNIT.replace("\nRestart=on-failure", "\nKillMode=mixed\nRestart=on-failure", 1)
RX_UNIT = """[Unit]
Description=MIGA VMXNET3 receive ring configuration
Wants=network-online.target
After=network-online.target
Before=miga_server.service

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/miga-rx-ring
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target"""

class Rejected(Exception):
    pass


def path(name):
    return Path(name)


def present(name):
    return os.path.lexists(path(name))


def regular(name, private=False):
    info = path(name).lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022):
        raise Rejected("private_state" if private else "foreign_files")
    return path(name)


def safe_directory(name):
    info = path(name).lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise Rejected("foreign_files")


def command(*argv, checked=True):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    if checked and result.returncode:
        raise Rejected("command_failed")
    return result


def unit_details(name):
    result = command("systemctl", "show",
                     "--property=LoadState,ActiveState,MainPID,FragmentPath,DropInPaths,NeedDaemonReload,UnitFileState",
                     name, checked=False)
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if (result.returncode and fields.get("LoadState") != "not-found") or not fields.get("ActiveState"):
        raise Rejected("service_query")
    return fields


def require_unit(name, *expected):
    details = unit_details(name)
    if (details.get("LoadState") != "loaded" or details.get("FragmentPath") != f"{SYSTEMD}/{name}"
            or details.get("DropInPaths") or details.get("NeedDaemonReload") != "no"
            or regular(f"{SYSTEMD}/{name}").read_text().strip() not in expected):
        raise Rejected("foreign_unit")
    if details["ActiveState"] not in ("active", "inactive", "failed"):
        raise Rejected("service_transition")
    return details


def installation(restore=False):
    details = unit_details(UNIT)
    artifacts = (BINARY, CLI, CONFIG, f"{SYSTEMD}/{UNIT}", f"{STATE}/identity", f"{STATE}/clients.sqlite3",
                 f"{SYSTEMD}/{RX}", RX_HELPER, SYSCTL, JOURNAL, RECEIPT)
    if details.get("LoadState") == "not-found" and details["ActiveState"] == "inactive":
        if any(map(present, artifacts)):
            raise Rejected("incomplete")
        return {"status": "clean"}, None
    if not all(map(present, (BINARY, CONFIG, f"{SYSTEMD}/{UNIT}", f"{STATE}/identity", f"{STATE}/clients.sqlite3"))):
        raise Rejected("incomplete")
    safe_directory("/etc/miga")
    safe_directory(STATE)
    config = json.loads(regular(CONFIG).read_text())
    if config.get("protocol") != 2 or config.get("state_directory", STATE) != STATE:
        raise Rejected("unsupported")
    host = config.get("host")
    ports = config.get("control_ports", [10000, 15000])
    maximum = config.get("max_sessions", 64)
    if (not isinstance(host, str) or not 1 <= len(host) <= 253 or any(c.isspace() or ord(c) < 32 for c in host)
            or not isinstance(ports, list) or len(ports) != 2 or any(type(p) is not int for p in ports)
            or not 1024 <= ports[0] <= ports[1] <= 65535 or type(maximum) is not int or not 1 <= maximum <= 512):
        raise Rejected("invalid_config")
    details = require_unit(UNIT, CORE_UNIT, CORE_UNIT_MIXED)
    regular(BINARY)
    if details["ActiveState"] == "active":
        pid = details.get("MainPID", "0")
        if not pid.isdecimal() or int(pid) <= 0 or os.readlink(path(f"/proc/{pid}/exe")) != BINARY:
            raise Rejected("foreign_process")
    identity = regular(f"{STATE}/identity", private=True)
    database = regular(f"{STATE}/clients.sqlite3", private=True)
    if identity.stat().st_size != 96:
        raise Rejected("private_state")
    with os.fdopen(os.open(identity, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size != 96:
            raise Rejected("private_state")
        stream.seek(32)
        public_key = stream.read(32)
    if len(public_key) != 32:
        raise Rejected("private_state")
    version = command(BINARY, "--version").stdout.strip()
    if not version or len(version) > 64 or any(c not in "0123456789." for c in version):
        raise Rejected("unsupported")
    reply = {"status": "installed", "host": host, "version": version, "active": details["ActiveState"] == "active",
             "server_fingerprint": hashlib.sha256(public_key).hexdigest(),
             "ports": ports, "max_sessions": maximum, "pending_ports": present(JOURNAL),
             "dns": config.get("dns_server", ""), "log": config.get("log_level", "none")}
    if restore:
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
            reply["invitations"] = db.execute("SELECT count(*) FROM clients WHERE revoked=0").fetchone()[0]
    return reply, config


def normalized(rule):
    for protocol in ("udp", "tcp"):
        if "-p" in rule and rule[rule.index("-p") + 1] == protocol:
            for index in range(len(rule) - 1):
                if rule[index:index + 2] == ["-m", protocol]:
                    return rule[:index] + rule[index + 2:]
    return rule


def matches(rule, expected):
    if len(rule) != len(expected) or len(rule) % 2:
        return False

    def pairs(value):
        return sorted((key, ",".join(sorted(argument.split(","))) if key == "--ctstate" else argument)
                      for key, argument in zip(value[::2], value[1::2]))

    return pairs(rule) == pairs(expected)


def firewall_plan(config):
    diagnostic = str(config.get("diagnostics", {}).get("port", 47900))
    external = config["interface"]
    subnet = str(ipaddress.IPv4Network(config["virtual_subnet"]))
    hooks = {
        "filter": {"MIGA_V2_UDP": [["INPUT", "-p", "udp"], ["INPUT", "-p", "tcp", "--dport", diagnostic]],
                   "MIGA_V2_FORWARD": [["FORWARD"]]},
        "nat": {"MIGA_V2_NAT": [["POSTROUTING"]], "MIGA_V2_DNS": [["PREROUTING"]]},
    }
    tcp = ["-p", "tcp", "--dport", diagnostic, "-j", "ACCEPT"]
    forward = [["-i", "tun_miga", "-s", subnet, "-o", external, "-j", "ACCEPT"],
               ["-i", external, "-d", subnet, "-o", "tun_miga", "-m", "conntrack", "--ctstate",
                "RELATED,ESTABLISHED", "-j", "ACCEPT"]]
    dns = ["-i", "tun_miga", "-s", subnet]
    dns_port = ["-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination"]
    dns_default = [dns + ["-d", network] + dns_port + ["8.8.8.8"]
                   for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    nat = ["-s", subnet, "-o", external, "-j"]
    if config.get("snat_to_host") is True:
        nat.extend(["SNAT", "--to-source", str(ipaddress.IPv4Address(config["host"]))])
        forward.append(["-i", "tun_miga", "-s", subnet, "-j", "DROP"])
    else:
        nat.append("MASQUERADE")
    content = {"MIGA_V2_NAT": [nat],
               "MIGA_V2_FORWARD": forward,
               "MIGA_V2_DNS": dns_default + [dns + dns_port + [config.get("dns_server", "")]]}
    port_start, port_end = config.get("control_ports", [10000, 15000])
    planned = []
    for table, targets in hooks.items():
        before, rules, chains = [], [], []
        for line in command("iptables", "-w", "5", "-t", table, "-S").stdout.splitlines():
            rule = shlex.split(line)
            if len(rule) == 2 and rule[0] == "-N" and rule[1] in targets:
                chains.append(rule[1])
            if len(rule) < 2 or rule[0] != "-A":
                continue
            canonical = normalized(rule[1:])
            target = canonical[-1]
            if target in targets or any(word in targets for word in canonical[2:]):
                if target not in targets or canonical[-2] != "-j" or canonical[:-2] not in targets[target]:
                    raise Rejected("foreign_firewall")
                if rule[1] not in targets:
                    before.append(rule[1:])
                    continue
            if rule[1] not in targets:
                continue
            entry = canonical[1:]
            if rule[1] == "MIGA_V2_UDP":
                udp = (len(entry) == 6 and entry[:3] == ["-p", "udp", "--dport"] and entry[4] == "-j"
                       and entry[5] in ("ACCEPT", "DROP") and entry[3].isascii() and entry[3].isdecimal()
                       and 1024 <= int(entry[3]) <= 65535)
                control = entry == ["-p", "udp", "--dport", f"{port_start}:{port_end}", "-j", "DROP"]
                if entry != tcp and not udp and not control:
                    raise Rejected("foreign_firewall")
            elif not any(matches(entry, expected) for expected in content[rule[1]]):
                raise Rejected("foreign_firewall")
            rules.append(rule[1:])
        if any(rule[0] not in chains for rule in rules):
            raise Rejected("foreign_firewall")
        planned.append((table, before, rules, chains))
    return planned


def full_removal_directories():
    names = ["/etc/miga", STATE]
    if present("/var/backups"):
        safe_directory("/var/backups")
        names.extend(str(item) for item in path("/var/backups").iterdir()
                     if re.fullmatch(r"miga-update-[a-z0-9_]{8}", item.name))
    names.extend(str(item) for item in path("/usr/local").iterdir()
                 if re.fullmatch(r"\.miga-(?:install|update)-[a-f0-9]{32}", item.name))
    return sorted(name for name in names if present(name))


def checked_directories(directories):
    mounts = [line.split()[4] for line in path("/proc/self/mountinfo").read_text().splitlines()]
    for name in directories:
        safe_directory(name)
        if (str(path(name).resolve(strict=True)) != name
                or any(mount == name or mount.startswith(name + "/") for mount in mounts)):
            raise Rejected("foreign_files")
    return directories


def removal_plan(reply, config, full=False):
    if reply["status"] != "installed":
        raise Rejected("incomplete")
    if present(JOURNAL):
        raise Rejected("pending_ports")
    hashed_files = [BINARY, CONFIG, f"{SYSTEMD}/{UNIT}", f"{STATE}/identity"]
    files = [*hashed_files, f"{STATE}/clients.sqlite3"]
    if present(CLI):
        if not path(CLI).is_symlink() or os.readlink(path(CLI)) != BINARY:
            raise Rejected("foreign_files")
        files.append(CLI)
    if present(SYSCTL):
        if regular(SYSCTL).read_text().strip() != "net.ipv4.ip_forward=1":
            raise Rejected("foreign_files")
        files.append(SYSCTL)
    units = [UNIT]
    if present(RX_HELPER) or present(f"{SYSTEMD}/{RX}"):
        require_unit(RX, RX_UNIT)
        regular(RX_HELPER)
        units.append(RX)
        files.extend([f"{SYSTEMD}/{RX}", RX_HELPER])
    for name in (RECEIPT, f"{STATE}/clients.sqlite3-journal", f"{STATE}/clients.sqlite3-wal", f"{STATE}/clients.sqlite3-shm"):
        if present(name):
            regular(name)
            files.append(name)
    socket = f"{STATE}/admin.sock"
    if present(socket):
        info = path(socket).lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0:
            raise Rejected("foreign_files")
        files.append(socket)
    for name in ("/etc/iptables/rules.v4", "/etc/sysconfig/iptables"):
        if present(name) and "MIGA_V2_" in path(name).read_text():
            raise Rejected("persistent_firewall")
    plan = firewall_plan(config)
    directories = checked_directories(full_removal_directories()) if full else []
    digest = hashlib.sha256()
    for name in hashed_files:
        with path(name).open("rb") as file:
            for chunk in iter(lambda: file.read(65536), b""):
                digest.update(chunk)
        digest.update(b"\0")
    stable_files = [name for name in files if not name.startswith(f"{STATE}/clients.sqlite3-") and name != socket]
    chains = [f"{table}: {chain}" for table, _, _, names in plan for chain in names]
    hooks = sorted({f"{table}: {' '.join(normalized(rule))}" for table, before, _, _ in plan for rule in before})
    digest.update(json.dumps([stable_files, units, sorted(chains), hooks]).encode())
    digest.update(json.dumps([full, [(name, path(name).lstat().st_dev, path(name).lstat().st_ino)
                                                 for name in directories]]).encode())
    return files, units, chains, hooks, directories, digest.hexdigest()


def remove(reply, config, expected, full=False):
    files, units, _, _, directories, token = removal_plan(reply, config, full)
    if token != expected:
        raise Rejected("changed")
    stage = "stop"
    try:
        for unit in units:
            command("systemctl", "stop", unit)
        for unit in units:
            if unit_details(unit)["ActiveState"] not in ("inactive", "failed"):
                raise Rejected("service_transition")
        stage = "firewall"
        for table, before, rules, chains in firewall_plan(config):
            for rule in before + rules:
                command("iptables", "-w", "5", "-t", table, "-D", *rule)
            for chain in chains:
                command("iptables", "-w", "5", "-t", table, "-X", chain)
        stage = "disable"
        for unit in units:
            command("systemctl", "disable", unit)
        stage = "files"
        for name in files:
            path(name).unlink(missing_ok=True)
        for name in directories:
            shutil.rmtree(name)
        stage = "verify"
        command("systemctl", "daemon-reload")
        if (any(map(present, files + directories)) or any(unit_details(unit).get("LoadState") != "not-found" for unit in units)
                or (full and full_removal_directories())
                or any(before or rules or chains for _, before, rules, chains in firewall_plan(config))):
            raise Rejected("verification")
        return {"status": "removed"}
    except (OSError, Rejected, ValueError, IndexError, subprocess.SubprocessError):
        return {"status": "partial", "reason": stage}


def run(operation, expected=None):
    if os.geteuid() != 0:
        raise Rejected("root_required")
    reply, config = installation(operation == "recover")
    if operation in ("inspect", "recover"):
        return reply
    if operation in ("preview", "preview-full"):
        files, units, chains, hooks, directories, token = removal_plan(reply, config, operation == "preview-full")
        return dict(reply, status="preview", files=files, units=units, chains=chains, hooks=hooks,
                    directories=directories, token=token)
    if operation in ("remove", "remove-full"):
        return remove(reply, config, expected, operation == "remove-full")
    raise Rejected("invalid_request")


def main():
    try:
        import fcntl
        mode = sys.argv[1]
        if mode in ("preview", "remove", "recover", "preview-full", "remove-full"):
            if os.geteuid() != 0:
                raise Rejected("root_required")
            with os.fdopen(os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "rb") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise Rejected("busy")
                result = run(mode, sys.argv[2] if mode in ("remove", "remove-full") else None)
        else:
            result = run(mode)
    except Rejected as error:
        result = {"status": "error", "reason": str(error)}
    except (OSError, sqlite3.Error, ValueError, TypeError, IndexError, KeyError, subprocess.SubprocessError):
        result = {"status": "error", "reason": "read_failed"}
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
