import base64
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import time

CONFIG = Path("/etc/miga/config.json")
BINARY = Path("/usr/local/miga_server")
PROC = Path("/proc")
LOCK = Path("/run/miga-update.lock")
UNIT = "miga_server.service"
MIN_PORT, MAX_PORT = 1024, 65535
DEFAULT_PORTS = (10000, 15000)


class Rejected(Exception):
    def __init__(self, reason, **details):
        super().__init__(reason)
        self.reason = reason
        self.details = details


def load_config():
    metadata = CONFIG.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise Rejected("config")
    raw = CONFIG.read_bytes()
    try:
        config = json.loads(raw)
        if type(config) is not dict or type(config.get("protocol")) is not int or config["protocol"] != 2:
            raise Rejected("protocol")
        ports = tuple(config.get("control_ports", DEFAULT_PORTS))
        maximum = config.get("max_sessions", 64)
        validate(ports, maximum)
    except (ValueError, TypeError) as error:
        raise Rejected("config") from error
    return raw, metadata, config, ports, maximum


def validate(ports, maximum):
    if len(ports) != 2 or any(type(value) is not int for value in ports) or not MIN_PORT <= ports[0] <= ports[1] <= MAX_PORT:
        raise Rejected("range")
    if type(maximum) is not int or not 1 <= maximum <= 512:
        raise Rejected("config")
    free = MAX_PORT - MIN_PORT + 1 - (ports[1] - ports[0] + 1)
    if free < maximum * 8:
        raise Rejected("reserve", free=free, required=maximum * 8)
    return free


def service():
    result = subprocess.run(
        ["systemctl", "show", "--property=LoadState,ActiveState,MainPID", UNIT],
        check=True, capture_output=True, text=True, timeout=8)
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if values.get("LoadState") != "loaded" or values.get("ActiveState") not in ("active", "inactive"):
        raise Rejected("service")
    pid = int(values.get("MainPID", "0"))
    active = values["ActiveState"] == "active"
    if active and (pid <= 0 or (PROC / str(pid) / "exe").resolve(strict=True) != BINARY):
        raise Rejected("service")
    return active, pid


def daemon_sockets(pid):
    inodes = set()
    if pid:
        for entry in (PROC / str(pid) / "fd").iterdir():
            try:
                target = os.readlink(entry)
            except FileNotFoundError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                inodes.add(target[8:-1])
    return inodes


def occupied_udp(pid, current):
    owned = daemon_sockets(pid)
    occupied = set()
    for name in ("udp", "udp6"):
        for line in (PROC / "net" / name).read_text().splitlines()[1:]:
            fields = line.split()
            port = int(fields[1].rsplit(":", 1)[1], 16)
            if not (current[0] <= port <= current[1] and fields[9] in owned):
                occupied.add(port)
    return occupied


def reserved_ports(config):
    state = Path(config.get("state_directory", "/var/lib/miga"))
    if not state.is_absolute():
        raise Rejected("config")
    database = state / "clients.sqlite3"
    try:
        database.stat()
    except FileNotFoundError:
        return set()
    with contextlib.closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=3)) as connection:
        return {port for (port,) in connection.execute("SELECT value FROM ports")}


def check(config, current, proposed, maximum, pid):
    free = validate(proposed, maximum)
    unavailable = occupied_udp(pid, current) | reserved_ports(config)
    conflicts = sorted(port for port in unavailable if proposed[0] <= port <= proposed[1])
    if conflicts:
        raise Rejected("conflict", ports=conflicts[:20], count=len(conflicts))
    free -= sum(MIN_PORT <= port <= MAX_PORT and not proposed[0] <= port <= proposed[1] for port in unavailable)
    required = maximum * 8
    if free < required:
        raise Rejected("reserve", free=free, required=required)
    return free, required


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(path, raw, metadata):
    with tempfile.NamedTemporaryFile(prefix=".admin-ports-", dir=path.parent, delete=False) as target:
        temporary = Path(target.name)
        try:
            target.write(raw)
            target.flush()
            os.fchown(target.fileno(), metadata.st_uid, metadata.st_gid)
            os.fchmod(target.fileno(), stat.S_IMODE(metadata.st_mode))
            os.fsync(target.fileno())
            target.close()
            os.replace(temporary, path)
            sync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def decode_probe_value(value, size):
    data = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if len(data) != size or base64.urlsafe_b64encode(data).decode("ascii").rstrip("=") != value:
        raise Rejected("probe_unavailable")
    return data


def prepare_probe(config, port, pid):
    state = Path(config.get("state_directory", "/var/lib/miga"))
    if not state.is_absolute():
        raise Rejected("config")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as admin:
            admin.settimeout(4)
            admin.connect(str(state / "admin.sock"))
            peer_pid, peer_uid, _ = struct.unpack("3i", admin.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if peer_pid != pid or peer_uid != os.geteuid():
                raise Rejected("service_changed")
            admin.sendall(b'{"scope":"udp_probe","operation":"prepare"}')
            reply = json.loads(admin.recv(4096))
    except (OSError, ValueError) as error:
        raise Rejected("probe_unavailable") from error
    if not isinstance(reply, dict):
        raise Rejected("probe_unavailable")
    if reply.get("error") in ("unknown_scope", "unknown_operation"):
        raise Rejected("probe_upgrade_required")
    if reply.get("error") == "probe_busy":
        raise Rejected("probe_busy")
    if reply.get("port") != port or "id" not in reply or "key" not in reply:
        raise Rejected("probe_unavailable")
    decode_probe_value(reply["id"], 16)
    decode_probe_value(reply["key"], 32)
    if service() != (True, pid):
        raise Rejected("service_changed")
    return {"status": "probe_ready", "start": port, "probeid": reply["id"], "probekey": reply["key"]}


def local_probe(config, ports, pid):
    address = socket.getaddrinfo(config["host"], ports[0], socket.AF_INET, socket.SOCK_DGRAM)[0][4]
    if address[0] == "0.0.0.0":
        address = ("127.0.0.1", ports[0])
    ticket = prepare_probe(config, ports[0], pid)
    key = decode_probe_value(ticket["probekey"], 32)
    size = 384 + secrets.randbelow(385)
    body = decode_probe_value(ticket["probeid"], 16) + os.urandom(size - 48)
    tag = hmac.digest(key, b"\x00" + body, "sha256")
    deadline = time.monotonic() + 4
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.connect(address)
        try:
            udp.send(body + tag)
            while (remaining := deadline - time.monotonic()) > 0:
                udp.settimeout(remaining)
                reply = udp.recv(size + 1)
                if len(reply) == size and hmac.compare_digest(
                    reply[-32:], hmac.digest(key, b"\x01" + tag + reply[:-32], "sha256")
                ):
                    if service() != (True, pid):
                        raise Rejected("service_changed")
                    return
        except (TimeoutError, ConnectionRefusedError) as error:
            raise Rejected("udp") from error
    raise Rejected("udp")


def journal_path():
    return CONFIG.parent / ".miga-control-ports.journal"


def receipt_path():
    return CONFIG.parent / ".miga-control-ports.last"


def marker_exists(path):
    return path.exists() or path.is_symlink()


def private_marker(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise Rejected("journal")
    return json.loads(path.read_bytes())


def blob(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def digest_of(raw):
    return hashlib.sha256(raw).hexdigest()


def require_stopped():
    if service() != (False, 0):
        raise Rejected("stop_required")


def supports_port_changes():
    try:
        result = subprocess.run([str(BINARY), "--admin-capabilities"], capture_output=True, text=True, timeout=5)
        return result.returncode == 0 and "control-ports-v2-lock" in result.stdout.splitlines()
    except (OSError, subprocess.SubprocessError):
        return False


def require_port_changes():
    if not supports_port_changes():
        raise Rejected("upgrade_required")
    retired_binary = str(BINARY) + " (deleted)"
    for process in PROC.iterdir():
        if not process.name.isdecimal():
            continue
        try:
            if os.readlink(process / "exe") == retired_binary:
                raise Rejected("retired_binary")
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue


def server_identity(config):
    host = config["host"]
    if not isinstance(host, str) or not host or len(host) > 253 or any(c.isspace() or ord(c) < 32 for c in host):
        raise Rejected("identity")
    identity = Path(config.get("state_directory", "/var/lib/miga")) / "identity"
    with os.fdopen(os.open(identity, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size != 96:
            raise Rejected("identity")
        stream.seek(32)
        public = stream.read(32)
    if len(public) != 32:
        raise Rejected("identity")
    return host, base64.urlsafe_b64encode(public).decode("ascii").rstrip("=")


def sign_package(message):
    result = subprocess.run([str(BINARY), "--sign-control-ports", "--config", str(CONFIG), message],
                            capture_output=True, text=True, timeout=8)
    proof = result.stdout.strip()
    if result.returncode or len(proof) != 128 or len(base64.b64decode(proof, altchars=b"-_", validate=True)) != 96:
        raise Rejected("identity")
    return proof


def package(config, current, proposed):
    host, key = server_identity(config)
    message = f"MIGA-CONTROL-PORTS-UPDATE-2\n{host}\n{key}\n{current[0]}:{current[1]}\n{proposed[0]}:{proposed[1]}"
    return {"version": 2, "host": host, "server_key": key, "old_ports": current, "new_ports": proposed,
            "proof": sign_package(message)}


class FileMetadata:
    def __init__(self, uid, gid, mode):
        if any(type(value) is not int or value < 0 for value in (uid, gid, mode)) or mode > 0o777:
            raise Rejected("journal")
        self.st_uid, self.st_gid, self.st_mode = uid, gid, mode


def save_marker(path, value):
    atomic_write(path, blob(value), FileMetadata(os.geteuid(), os.getegid(), 0o600))


def recover():
    require_stopped()
    path = journal_path()
    if not marker_exists(path):
        return {"status": "nothing_to_recover"}
    entry = private_marker(path)
    original = base64.b64decode(entry["original"], validate=True)
    original_digest = digest_of(original)
    current_digest = digest_of(CONFIG.read_bytes())
    if current_digest not in (original_digest, entry["candidate"]):
        raise Rejected("recovery_changed", backup=str(path))
    if current_digest != original_digest:
        atomic_write(CONFIG, original, FileMetadata(entry["uid"], entry["gid"], entry["mode"]))
    if CONFIG.read_bytes() != original:
        raise Rejected("journal")
    if "previous_receipt" in entry:
        receipt = receipt_path()
        if entry["previous_receipt"] is None:
            receipt.unlink(missing_ok=True)
        else:
            previous = base64.b64decode(entry["previous_receipt"], validate=True)
            atomic_write(receipt, previous, FileMetadata(os.geteuid(), os.getegid(), 0o600))
    require_stopped()
    path.unlink()
    sync_directory(CONFIG.parent)
    return {"status": "rolled_back"}


def apply(original, metadata, config, current, proposed):
    update = package(config, current, proposed)
    candidate = blob(dict(config, control_ports=proposed))
    candidate_digest = digest_of(candidate)
    require_stopped()
    if CONFIG.read_bytes() != original:
        raise Rejected("stale")
    path = journal_path()
    receipt = receipt_path()
    previous_receipt = private_marker(receipt) if marker_exists(receipt) else None
    save_marker(path, {"original": base64.b64encode(original).decode("ascii"), "candidate": candidate_digest,
                       "uid": metadata.st_uid, "gid": metadata.st_gid, "mode": stat.S_IMODE(metadata.st_mode),
                       "previous_receipt": base64.b64encode(blob(previous_receipt)).decode("ascii") if previous_receipt is not None else None})
    try:
        require_stopped()
        if CONFIG.read_bytes() != original:
            raise Rejected("stale")
        atomic_write(CONFIG, candidate, metadata)
        require_stopped()
        if CONFIG.read_bytes() != candidate:
            raise Rejected("changed")
        save_marker(receipt_path(), {"digest": candidate_digest, "update": update})
        require_stopped()
        path.unlink()
        sync_directory(CONFIG.parent)
        return {"status": "applied", "update": update}
    except (OSError, ValueError, subprocess.SubprocessError, Rejected) as error:
        if not marker_exists(path):
            raise
        for signum in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            signal.signal(signum, signal.SIG_IGN)
        try:
            recover()
            return {"status": "rolled_back", "reason": error.reason if isinstance(error, Rejected) else "write"}
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, Rejected):
            return {"status": "rollback_failed", "reason": "journal", "backup": str(path)}


def run(operation, expected, proposed):
    if operation == "recover":
        require_port_changes()
        return recover()
    if marker_exists(journal_path()):
        if operation == "read":
            return {"status": "pending", "active": service()[0], "backup": str(journal_path())}
        raise Rejected("journal", backup=str(journal_path()))
    if operation == "apply":
        require_stopped()
        require_port_changes()
    raw, metadata, config, current, maximum = load_config()
    digest = digest_of(raw)
    active, pid = service()
    if operation == "read":
        update = None
        if marker_exists(receipt_path()):
            receipt = private_marker(receipt_path())
            saved = receipt["update"]
            if saved.get("version") == 2 and tuple(saved["new_ports"]) == current:
                host, key = server_identity(config)
                if saved["host"] == host and saved["server_key"] == key:
                    update = saved
        return {"status": "loaded", "start": current[0], "end": current[1], "digest": digest,
                "host": config["host"], "active": active, "required": maximum * 8, "update": update,
                "canchange": supports_port_changes()}
    if operation in ("probe", "prepare-probe"):
        if not active:
            raise Rejected("service")
        if operation == "prepare-probe":
            return prepare_probe(config, current[0], pid)
        local_probe(config, current, pid)
        return {"status": "verified_local"}
    if expected != digest:
        raise Rejected("stale")
    if operation == "apply" and active:
        raise Rejected("stop_required")
    available, required = check(config, current, proposed, maximum, pid)
    if operation == "check":
        return {"status": "checked", "active": active, "free": available, "required": required}
    if proposed == current:
        return {"status": "unchanged", "active": active}
    return apply(raw, metadata, config, current, proposed)


def main():
    import fcntl

    def interrupt(_signum, _frame):
        raise Rejected("interrupted")

    for signum in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, interrupt)
    try:
        operation = sys.argv[1]
        if operation in ("read", "probe", "prepare-probe"):
            result = run(operation, None, None)
        else:
            with os.fdopen(os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "rb") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise Rejected("lock") from error
                if operation == "recover":
                    result = run(operation, None, None)
                elif operation in ("check", "apply"):
                    result = run(operation, sys.argv[2], (int(sys.argv[3]), int(sys.argv[4])))
                else:
                    raise Rejected("preflight")
    except Rejected as error:
        result = {"status": "error", "reason": error.reason, **error.details}
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError):
        result = {"status": "error", "reason": "preflight"}
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
