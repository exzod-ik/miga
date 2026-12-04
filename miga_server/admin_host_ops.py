"""Operations over the installed MIGA service, shared maintenance scripts and port manager."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import time

from admin_rpc import RequestError, identifier, parse_fields

FIELDS = {
    "server_inspect": {"actor"}, "server_recover": {"actor"},
    "server_start": {"actor"}, "server_stop": {"actor"}, "server_restart": {"actor"},
    "server_update": {"actor"}, "server_remove_preview": {"actor"},
    "server_remove": {"actor", "token"}, "server_remove_receipt": {"actor", "operation_id"},
    "ports_read": {"actor"}, "ports_probe": {"actor"}, "ports_recover": {"actor"},
    "ports_check": {"actor", "digest", "start", "end"},
    "ports_apply": {"actor", "digest", "start", "end"},
}
DIGEST = re.compile(r"[a-fA-F0-9]{64}")


SERVICE_ACTIONS = {"server_start": "start", "server_stop": "stop", "server_restart": "restart"}
UPDATE_LOCK = "/run/miga-update.lock"
UNIT = "miga_server.service"
TUN_PATH = Path("/sys/class/net/tun_miga")
UNIT_PROPERTIES = ("ActiveState", "SubState", "Result", "ExecMainStatus", "MainPID")

class InstalledIdentity:
    def __init__(self, config):
        self.config = Path(config)

    @staticmethod
    def _private_file(file):
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                raise ValueError("unsafe_private_file")
            return stream.read(65537)

    def _configuration(self):
        config = json.loads(self._private_file(self.config))
        if config.get("protocol") != 2:
            raise ValueError("unsupported_installation")
        state = Path(config.get("state_directory", "/var/lib/miga"))
        if not state.is_absolute():
            raise ValueError("invalid_state_directory")
        return config, state

    def admin_socket(self):
        _, state = self._configuration()
        return state / "admin.sock"

    def current(self):
        try:
            config, state = self._configuration()
            identity = self._private_file(state / "identity")
            if len(identity) != 96:
                raise ValueError("invalid_identity")
            host = config.get("host")
            if not isinstance(host, str) or not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host):
                raise ValueError("invalid_host")
            public = base64.urlsafe_b64encode(identity[32:64]).decode("ascii").rstrip("=")
            return public, host
        except (OSError, ValueError, AttributeError, TypeError, RecursionError) as err:
            raise RequestError("installation_unavailable") from err

    def require(self, expected):
        public, host = self.current()
        if public != expected:
            raise RequestError("installation_changed")
        return host


class HostOperations:
    def __init__(self, identity, package):
        self.identity = identity
        self.package = Path(package)
        if not self.package.is_absolute():
            raise ValueError("absolute_package_required")

    def _spec(self, operation, body, host):
        if operation.startswith("ports_"):
            action = operation[6:]
            command = [sys.executable, self.package / "control-ports.py", action]
            if action in ("apply", "check"):
                first, last, digest = body["start"], body["end"], body["digest"]
                if (type(first) is not int or type(last) is not int or not 1024 <= first <= last <= 65535
                        or not isinstance(digest, str) or not DIGEST.fullmatch(digest)):
                    raise RequestError("invalid_ports")
                command += [digest, str(first), str(last)]
            return command, 120 if action == "apply" else 35, True
        if operation == "server_update":
            return [sys.executable, self.package / "update-v2.py", host], 900, False
        action = {"server_inspect": "inspect", "server_recover": "recover",
                  "server_remove_preview": "preview", "server_remove": "remove"}[operation]
        command = [sys.executable, self.package / "server-lifecycle.py", action]
        if action == "remove":
            token = body["token"]
            if not isinstance(token, str) or not DIGEST.fullmatch(token):
                raise RequestError("invalid_removal_preview")
            command.append(token)
        return command, 120, True

    @staticmethod
    def _run(command, timeout, structured):
        try:
            process = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, timeout=timeout, check=False)
            if len(process.stdout) > 65536:
                return "unknown", None
            if structured:
                reply = json.loads(process.stdout)
                if not isinstance(reply, dict):
                    return "unknown", None
                state = "failed" if process.returncode or reply.get("status") in ("partial", "error", "rollback_failed") else "succeeded"
                return state, reply
            return ("succeeded" if process.returncode == 0 else "unknown"), None
        except (OSError, subprocess.TimeoutExpired, ValueError, RecursionError):
            return "unknown", None

    @staticmethod
    def _unit_state():
        result = subprocess.run(["/usr/bin/systemctl", "show", UNIT, *(
            f"--property={name}" for name in UNIT_PROPERTIES)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=5, check=True, text=True, encoding="ascii")
        details = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if not all(name in details for name in UNIT_PROPERTIES):
            raise ValueError("incomplete_systemd_state")
        return details

    def _admin_ready(self, pid):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as probe:
                probe.settimeout(0.5)
                probe.connect(str(self.identity.admin_socket()))
                peer_pid, peer_uid, _ = struct.unpack("3i", probe.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
                if peer_pid != pid or peer_uid != 0:
                    return False
                probe.sendall(b'{"scope":"settings","operation":"get"}')
                reply = json.loads(probe.recv(65536))
                return isinstance(reply, dict) and type(reply.get("max_sessions")) is int
        except (OSError, ValueError, AttributeError, TypeError, RecursionError):
            return False

    def _service_transition(self, operation, host):
        action = SERVICE_ACTIONS[operation]
        try:
            lock_fd = os.open(UPDATE_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            with os.fdopen(lock_fd, "rb") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return "failed", {"status": "error", "reason": "busy"}
                outcome, _ = self._run(["/usr/bin/systemctl", action, UNIT], 60, False)
                deadline = time.monotonic() + 15
                last_ready_pid = None
                while True:
                    unit = self._unit_state()
                    details = {
                        "active_state": unit["ActiveState"], "sub_state": unit["SubState"],
                        "service_result": unit["Result"], "exit_status": unit["ExecMainStatus"],
                    }
                    if unit["ActiveState"] == "failed" or int(unit["ExecMainStatus"]) != 0:
                        return "failed", {"status": "error", "reason": "service_failed", **details}
                    if outcome != "succeeded":
                        return "unknown", {"status": "error", "reason": "systemctl_unconfirmed", **details}
                    pid = int(unit["MainPID"])
                    is_running = (unit["ActiveState"] == "active" and unit["SubState"] == "running"
                                  and pid > 0 and TUN_PATH.exists() and self._admin_ready(pid))
                    is_stopped = (unit["ActiveState"] == "inactive" and unit["SubState"] == "dead"
                                  and pid == 0 and not TUN_PATH.exists())
                    ready = unit["Result"] == "success" and (is_stopped if action == "stop" else is_running)
                    if ready and (action == "stop" or pid == last_ready_pid):
                        state, reply = self._run(*self._spec("server_inspect", {}, host))
                        if (state == "succeeded" and reply and reply.get("status") == "installed"
                                and reply.get("active") is (action != "stop") and self._unit_state() == unit):
                            return "succeeded", reply
                        if reply is not None:
                            return "unknown", {"status": "error", "reason": "service_state_unconfirmed", **details}
                    if time.monotonic() >= deadline:
                        return "unknown", {"status": "error", "reason": "service_readiness_timeout", **details}
                    last_ready_pid = pid if ready else None
                    time.sleep(0.2)
        except (OSError, ValueError, subprocess.SubprocessError):
            return "unknown", {"status": "error", "reason": "service_state_unavailable"}

    def execute(self, store, req):
        body = parse_fields(req.body, FIELDS[req.operation])
        actor = identifier(body["actor"])
        if req.operation == "server_remove_receipt":
            operation_id = identifier(body["operation_id"])
            receipt = store.operation_receipt(actor, req.device, operation_id, expected_operation="server_remove")
            return {"state": receipt["state"], "reply": json.loads(receipt["body"]) if receipt["body"] else None}
        host = self.identity.require(store.installation)
        service_action = req.operation in SERVICE_ACTIONS
        spec = None if service_action else self._spec(req.operation, body, host)
        accepted, _ = store.accept_operation(actor, req.device, req.request_id, req.operation,
                                             hashlib.sha256(req.body).hexdigest())
        if accepted:
            try:
                self.identity.require(store.installation)
                state, reply = self._service_transition(req.operation, host) if service_action else self._run(*spec)
                if req.operation == "server_remove" and reply and reply.get("status") == "error":
                    # The lifecycle command reserves "partial" for failures after the first mutation.
                    state = "rolled_back"
                if state == "succeeded" and req.operation == "server_update":
                    state, reply = self._run(*self._spec("server_inspect", {}, host))
                    if not reply or reply.get("status") != "installed":
                        state = "unknown"
            except RequestError:
                state, reply = "failed", {"error": "installation_changed"}
            store.complete_operation(actor, req.request_id, state, json.dumps(reply))
        expected = "server_remove" if req.operation == "server_remove" else None
        receipt = store.operation_receipt(actor, req.device, req.request_id, expected_operation=expected)
        return {"state": receipt["state"], "reply": json.loads(receipt["body"]) if receipt["body"] else None}
