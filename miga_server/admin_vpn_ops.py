"""Typed adapter for the existing MIGA VPN client and settings CLI."""
import hashlib
import json
from pathlib import Path
import subprocess

from admin_rpc import RequestError, identifier, parse_fields
from admin_proof import ProofError, decode_fixed

FIELDS = {
    "client_list": {"actor", "after"},
    "client_add": {"actor", "name", "limit"},
    "client_update": {"actor", "client", "name", "limit"},
    "client_disconnect": {"actor", "client"},
    "client_revoke": {"actor", "client"},
    "settings_get": {"actor"},
    "settings_set": {"actor", "max_sessions"},
}
SAFE_ERRORS = {"client_not_found", "client_revoked", "request_conflict", "invalid_limit",
               "client_update_failed", "client_revoke_failed", "settings_write_failed",
               "invalid_cursor", "admin_state_unavailable", "unsafe_offline"}


class VpnOperations:
    def __init__(self, binary, config):
        self.binary = Path(binary)
        self.config = Path(config)
        if not self.binary.is_absolute() or not self.config.is_absolute():
            raise ValueError("Absolute server CLI and configuration paths required")

    def _arguments(self, operation, body, operation_id):
        actor = identifier(body["actor"])
        if operation.startswith("settings_"):
            if operation == "settings_get":
                return ["settings", "get"]
            count = body["max_sessions"]
            if type(count) is not int or not 1 <= count <= 512:
                raise RequestError("invalid_max_sessions")
            return ["settings", "set", "--max-sessions", str(count)]
        command = ["client", operation.removeprefix("client_")]
        if "client" in body:
            try:
                decode_fixed(body["client"], 16)
            except ProofError as err:
                raise RequestError("invalid_client") from err
            command += ["--id", body["client"]]
        if "name" in body:
            name, limit = body["name"], body["limit"]
            if not isinstance(name, str) or not name.strip() or not name.isprintable() or len(name) > 256:
                raise RequestError("invalid_client_name")
            if type(limit) is not int or not 0 <= limit <= 2147483647:
                raise RequestError("invalid_client_limit")
            command += ["--name", name, "--limit", str(limit)]
        if operation == "client_add":
            stable = hashlib.sha256(("MIGA-ADMIN-CLIENT-ADD-1:" + actor + operation_id).encode("ascii")).hexdigest()
            command += ["--request-id", stable[:32]]
        if operation == "client_list":
            command += ["--page"]
            if body["after"] is not None:
                try:
                    decode_fixed(body["after"], 16)
                except ProofError as err:
                    raise RequestError("invalid_cursor") from err
                command += ["--after", body["after"]]
        return command

    def execute(self, store, req):
        body = parse_fields(req.body, FIELDS[req.operation])
        arguments = self._arguments(req.operation, body, req.request_id)
        actor = body["actor"]
        accepted, _state = store.accept_operation(actor, req.device, req.request_id, req.operation,
                                                  hashlib.sha256(req.body).hexdigest())
        if accepted:
            state, result = self._run(arguments)
            store.complete_operation(actor, req.request_id, state, json.dumps(result))
        receipt = store.operation_receipt(actor, req.device, req.request_id)
        return {"state": receipt["state"],
                "reply": json.loads(receipt["body"]) if receipt["body"] is not None else None}

    def _run(self, arguments):
        try:
            result = subprocess.run([self.binary, *arguments, "--config", self.config, "--json"],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    timeout=15, check=False)
            if len(result.stdout) > 65536:
                return "unknown", {"error": "unexpected_cli_result"}
            reply = json.loads(result.stdout)
        except (OSError, subprocess.TimeoutExpired, ValueError, RecursionError):
            return "unknown", {"error": "unknown_cli_result"}
        if not isinstance(reply, dict):
            return "unknown", {"error": "unexpected_cli_result"}
        if result.returncode == 0 and "error" not in reply:
            return "succeeded", reply
        reason = reply.get("error")
        return "failed", {"error": reason if isinstance(reason, str) and reason in SAFE_ERRORS else "cli_failed"}
