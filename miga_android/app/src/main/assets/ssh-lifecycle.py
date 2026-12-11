import base64
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import tempfile
from pathlib import Path


VPN_CONFIG = Path("/etc/miga/config.json")
VPN_UPDATE_LOCK = Path("/run/miga-update.lock")


def issue_bound_invitation(host, key, operation, admin):
    if type(admin) is not bool or not re.fullmatch(r"[0-9a-f]{32}", operation):
        raise ValueError("invalid_operation")
    with os.fdopen(os.open(VPN_UPDATE_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"error": "busy"}
        if os.path.lexists(VPN_CONFIG.with_name(".miga-control-ports.journal")):
            return {"error": "pending_ports"}
        if os.geteuid() != 0:
            return {"error": "root_required"}

        try:
            with VPN_CONFIG.open() as source:
                config = json.load(source)
            if config.get("host") != host:
                return {"error": "identity_changed"}
            identity = Path(config.get("state_directory", "/var/lib/miga")) / "identity"
            with os.fdopen(os.open(identity, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size != 96:
                    return {"error": "identity_unavailable"}
                source.seek(32)
                public = source.read(32)
            if len(public) != 32:
                return {"error": "identity_unavailable"}
        except (OSError, ValueError, TypeError):
            return {"error": "identity_unavailable"}

        observed = (hashlib.sha256(public).hexdigest() if len(key) == 64
                    else base64.urlsafe_b64encode(public).decode("ascii").rstrip("="))
        if observed != key:
            return {"error": "identity_changed"}
        if subprocess.run(["systemctl", "is-active", "--quiet", "miga_server.service"]).returncode != 0:
            return {"error": "server_not_running"}

        cli = "/usr/local/miga_server"
        capability = json.loads(subprocess.check_output([cli, "client", "capabilities", "--json"]))
        if capability.get("add_request_id") is not True or admin and capability.get("client_roles") is not True:
            return {"error": "issuance_unavailable"}
        rights = ["admin", "--limit", "0", "--role", "admin"] if admin else ["Android", "--limit", "1"]
        result = subprocess.run([cli, "client", "add", "--name", *rights, "--request-id", operation, "--json"],
                                stdout=subprocess.PIPE)
        return json.loads(result.stdout)


def lifecycle(mode, operation, payload, directory=Path("/var/lib/miga-android-lifecycle")):
    if mode not in ("run", "recover") or not re.fullmatch(r"[0-9a-f]{32}", operation):
        raise ValueError("invalid_operation")
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    directory.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        owner = os.fstat(fd)
        if owner.st_uid != os.geteuid() or owner.st_mode & 0o077:
            raise PermissionError("invalid_receipt_directory")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"receipt": "busy"}
        path = directory / operation

        def record(result):
            with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as output:
                try:
                    json.dump(result, output, separators=(",", ":"))
                    output.flush()
                    os.fsync(output.fileno())
                    os.replace(output.name, path)
                    os.fsync(fd)
                finally:
                    Path(output.name).unlink(missing_ok=True)

        try:
            with os.fdopen(os.open(operation, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)) as previous:
                if not stat.S_ISREG(os.fstat(previous.fileno()).st_mode):
                    raise ValueError("invalid_receipt")
                value = previous.read(1025)
            if len(value) > 1024:
                return {"receipt": "unknown"}
            try:
                result = json.loads(value)
            except ValueError:
                result = {"receipt": value}
            if isinstance(result, dict) and result.get("receipt") in ("succeeded", "failed", "not_started"):
                return result
            return {"receipt": "unknown"}
        except FileNotFoundError:
            pass
        if mode == "recover":
            result = {"receipt": "not_started"}
            record(result)
            return result

        record({"receipt": "running"})
        reply = subprocess.run(["/usr/bin/python3", "-"], input=base64.b64decode(payload, validate=True),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if reply.returncode < 0:
            return {"receipt": "unknown"}
        try:
            body = json.loads(reply.stdout) if reply.returncode == 0 else {}
        except ValueError:
            return {"receipt": "unknown"}
        if not isinstance(body, dict):
            return {"receipt": "unknown"}
        succeeded = body.get("ok") is True or body.get("state") == "installed" or body.get("status") == "removed"
        result = {"receipt": "succeeded" if succeeded else "failed"}
        identity = body.get("vpn_identity")
        if succeeded and isinstance(identity, dict):
            host, key = identity.get("host"), identity.get("key")
            if (isinstance(host, str) and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host)
                    and isinstance(key, str) and re.fullmatch(r"(?:[A-Za-z0-9_-]{43}|[0-9a-f]{64})", key)):
                result["vpn_identity"] = {"host": host, "key": key}
        record(result)
        return {**body, **result}
    finally:
        os.close(fd)
