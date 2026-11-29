"""Administrative grant HTTPS transport. Run separately from the VPN service."""
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import ssl
from socketserver import ThreadingMixIn
import threading

from admin_grants import GrantError
from admin_proof import DeviceRequest, ProofError, MAX_BODY
from admin_rpc import RequestError, parse_fields

MAX_HTTP_BODY = 24576


class GrantHandler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        # URLs and exceptions are intentionally excluded from process logs.
        pass

    def _reply(self, status, value):
        output = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(output)))
        self.end_headers()
        self.wfile.write(output)

    def do_POST(self):
        try:
            paths = ("/v1/challenge", "/v1/execute")
            if self.path not in paths or self.headers.get("Transfer-Encoding"):
                raise RequestError("unsupported_endpoint")
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 6:
                raise RequestError("invalid_content_length")
            length = int(lengths[0])
            if not 0 < length <= MAX_HTTP_BODY:
                raise RequestError("invalid_content_length")
            fields = {"installation", "device", "operation", "request_id", "body"}
            executing = self.path == paths[1]
            if executing:
                fields |= {"challenge", "signature"}
            raw = self.rfile.read(length)
            body = parse_fields(raw, fields)
            if not all(isinstance(value, str) and value.isascii() for value in body.values()):
                raise RequestError("invalid_wire_value")
            try:
                payload = base64.b64decode(body["body"], validate=True)
            except ValueError as err:
                raise RequestError("invalid_body_encoding") from err
            if len(payload) > MAX_BODY or base64.b64encode(payload).decode("ascii") != body["body"]:
                raise RequestError("invalid_body_encoding")
            request = DeviceRequest(body["installation"], body["device"], body["operation"],
                                    body["request_id"], payload)
            rpc = self.server.rpc
            result = rpc.execute(request, body["challenge"], body["signature"]) if executing else rpc.challenge(request)
        except (RequestError, ProofError, GrantError) as err:
            self._reply(400, {"error": str(err)})
        else:
            self._reply(200, {"result": result})


class GrantHTTPS(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, address, rpc, certificate, private_key):
        self.rpc = rpc
        self.slots = threading.BoundedSemaphore(16)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(certificate, private_key)
        super().__init__(address, GrantHandler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(5)
            with self.context.wrap_socket(request, server_side=True) as secured:
                self.finish_request(secured, address)
        except (OSError, ValueError):
            pass
        finally:
            self.shutdown_request(request)
            self.slots.release()

    def handle_error(self, _request, _client_address):
        # A higher-level, structured error logger must not serialize request bodies.
        pass


def main():
    import argparse
    import fcntl
    import os
    from pathlib import Path
    import stat

    from admin_grants import GrantStore
    from admin_host_ops import HostOperations, InstalledIdentity
    from admin_proof import decode_fixed
    from admin_rpc import AdminRPC
    from admin_vpn_ops import VpnOperations

    parser = argparse.ArgumentParser(description="MIGA administrative grant service")
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--installation")
    parser.add_argument("--identity-config", type=Path)
    modes = parser.add_subparsers(required=True, dest="mode")
    initialize = modes.add_parser("initialize-first-device")
    initialize.add_argument("--device", required=True)
    initialize.add_argument("--label", required=True)
    serve = modes.add_parser("serve")
    serve.add_argument("--listen", default="127.0.0.1")
    serve.add_argument("--port", required=True, type=int)
    serve.add_argument("--certificate", required=True, type=Path)
    serve.add_argument("--private-key", required=True, type=Path)
    serve.add_argument("--server-cli", type=Path)
    serve.add_argument("--server-config", type=Path)
    serve.add_argument("--server-package", type=Path)
    args = parser.parse_args()

    try:
        if bool(args.installation) == bool(args.identity_config):
            raise ValueError("installation_source_required")
        identity = InstalledIdentity(args.identity_config) if args.identity_config else None
        if identity:
            binding = args.state / "installation"
            with binding.open(encoding="ascii") as file:
                installation = file.read(129).strip()
        else:
            installation = args.installation
        if not 1 <= len(installation) <= 128 or not installation.isascii():
            raise ValueError("invalid_installation")
        store = GrantStore(args.state, installation)
        if args.mode == "initialize-first-device":
            if identity:
                identity.require(installation)
            decode_fixed(args.device, 32)
            if not 1 <= len(args.label) <= 80 or not args.label.isprintable():
                raise ValueError("invalid_label")
            print(json.dumps({"grant": store.initialize_first_device(args.device, args.label)}))
        else:
            key = args.private_key.lstat()
            if not stat.S_ISREG(key.st_mode) or key.st_mode & 0o077:
                raise ValueError("unsafe_tls_private_key")
            if bool(args.server_cli) != bool(args.server_config):
                raise ValueError("server_cli_and_config_required")
            vpn = VpnOperations(args.server_cli, args.server_config) if args.server_cli else None
            if identity and (args.identity_config != args.server_config or not args.server_package):
                raise ValueError("production_paths_required")
            host = HostOperations(identity, args.server_package) if identity else None
            lock_fd = os.open(args.state / "executor.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            with os.fdopen(lock_fd, "rb") as lock:
                locked = os.fstat(lock.fileno())
                if not stat.S_ISREG(locked.st_mode) or locked.st_uid != os.geteuid() or locked.st_mode & 0o077:
                    raise ValueError("unsafe_executor_lock")
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with GrantHTTPS((args.listen, args.port), AdminRPC.create(store, vpn, host),
                                args.certificate, args.private_key) as server:
                    store.recover_interrupted_operations()
                    server.serve_forever()
    except (OSError, ValueError, ProofError, GrantError, RequestError) as err:
        parser.exit(1, "Administrative service startup failed: " + type(err).__name__ + "\n")


if __name__ == "__main__":
    main()
