from contextlib import closing, ExitStack
import base64
import hmac
import importlib.util
import json
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).parents[1] / "control-ports.py"
spec = importlib.util.spec_from_file_location("control_ports", SCRIPT)
ports = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ports)
NEXT = (16000, 16001)


def configure_isolation(stack, root):
    stack.enter_context(patch.object(ports, "CONFIG", root / "config.json"))
    stack.enter_context(patch.object(ports, "PROC", root / "proc"))
    stack.enter_context(patch.object(ports, "service", return_value=(False, 0)))
    stack.enter_context(patch.object(ports, "sync_directory"))
    stack.enter_context(patch.object(ports, "supports_port_changes", return_value=True))
    stack.enter_context(patch.object(ports, "sign_package", return_value="A" * 128))
    stack.enter_context(patch.object(ports.os, "O_NOFOLLOW", 0, create=True))
    stack.enter_context(patch.object(ports.os, "geteuid", return_value=0, create=True))
    stack.enter_context(patch.object(ports.os, "getegid", return_value=0, create=True))
    stack.enter_context(patch.object(ports.os, "fchown", create=True))
    stack.enter_context(patch.object(ports.os, "fchmod", create=True))
    stack.enter_context(patch.object(signal, "SIGHUP", 1, create=True))
    stack.enter_context(patch.object(signal, "signal"))
    identity_stat = (root / "identity").stat()
    original_fstat = ports.os.fstat

    def fstat(fd):
        result = original_fstat(fd)
        if result.st_ino == identity_stat.st_ino:
            return SimpleNamespace(st_uid=0, st_mode=0o100600, st_size=96)
        return result

    stack.enter_context(patch.object(ports.os, "fstat", side_effect=fstat))


def kill_child(root):
    with ExitStack() as stack:
        configure_isolation(stack, root)
        write = ports.atomic_write

        def pause(path, raw, metadata):
            write(path, raw, metadata)
            if path == ports.CONFIG:
                (root / "point-of-interruption").touch()
                time.sleep(30)

        with patch.object(ports, "atomic_write", side_effect=pause):
            ports.run("apply", ports.digest_of(ports.CONFIG.read_bytes()), NEXT)


class ControlPortTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "identity").write_bytes(bytes([10]) * 32 + bytes([49]) * 32 + bytes([57]) * 32)
        self.database = self.root / "clients.sqlite3"
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("CREATE TABLE ports (value INTEGER PRIMARY KEY)")
        (self.root / "proc" / "net").mkdir(parents=True)
        self.udp("udp")
        self.udp("udp6")
        self.original = ports.blob({"protocol": 2, "host": "192.0.2.10", "state_directory": str(self.root),
                                    "max_sessions": 64, "dns_server": "8.8.8.8"})
        configure_isolation(self.enterContext(ExitStack()), self.root)
        ports.CONFIG.write_bytes(self.original)

    def udp(self, protocol, port=None):
        rows = ["header"]
        if port:
            rows.append(f"0: 00000000:{port:04X} 00000000:0000 07 0:0 0:0 0 0 0 173")
        (self.root / "proc" / "net" / protocol).write_text("\n".join(rows) + "\n")

    def apply(self, proposed=NEXT):
        return ports.run("apply", ports.digest_of(ports.CONFIG.read_bytes()), proposed)

    def rejected(self, reason, work):
        with self.assertRaises(ports.Rejected) as caught:
            work()
        self.assertEqual(caught.exception.reason, reason)
        return caught.exception.details

    def test_live_old_settings_writer_cannot_race_an_apply(self):
        ready, written = threading.Event(), threading.Event()
        old_read = ports.digest_of(self.original)
        settings = json.loads(self.original)
        settings["max_sessions"] = 35

        def old_daemon():
            ready.wait(5)
            ports.CONFIG.write_bytes(ports.blob(settings))
            written.set()

        writer = threading.Thread(target=old_daemon)
        writer.start()
        try:
            def status():
                ready.set()
                self.assertTrue(written.wait(5))
                return True, 123

            ports.service.side_effect = status
            self.rejected("stop_required", lambda: ports.run("apply", old_read, NEXT))
        finally:
            ready.set()
            writer.join()
        self.assertEqual(json.loads(ports.CONFIG.read_bytes()), settings)
        self.assertFalse(ports.journal_path().exists())
        ports.service.side_effect = None
        self.rejected("stale", lambda: ports.run("apply", old_read, NEXT))
        result = self.apply()
        self.assertEqual(result["status"], "applied")
        self.assertEqual(json.loads(ports.CONFIG.read_bytes()), dict(settings, control_ports=list(NEXT)))

    def test_stopped_legacy_server_rejects_change_before_starting_transaction(self):
        ports.supports_port_changes.return_value = False
        self.assertFalse(ports.run("read", None, None)["canchange"])
        self.rejected("upgrade_required", self.apply)
        self.assertFalse(ports.journal_path().exists())
        self.assertEqual(ports.CONFIG.read_bytes(), self.original)
        ports.sign_package.assert_not_called()

    def test_killed_after_config_write_next_connection_recovers(self):
        child = subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--kill-child", str(self.root)])
        try:
            deadline = time.monotonic() + 8
            marker = self.root / "point-of-interruption"
            while not marker.exists() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(.02)
            self.assertTrue(marker.exists())
            self.assertTrue(ports.journal_path().exists())
            self.assertEqual(json.loads(ports.CONFIG.read_bytes())["control_ports"], list(NEXT))
        finally:
            child.kill()
            child.wait(5)
        self.assertEqual(ports.run("read", None, None)["status"], "pending")
        self.rejected("journal", self.apply)
        self.assertEqual(ports.run("recover", None, None)["status"], "rolled_back")
        self.assertEqual(ports.CONFIG.read_bytes(), self.original)
        self.assertFalse(ports.journal_path().exists())

    def test_foreign_udp_and_quarantined_session_ports(self):
        self.udp("udp6", NEXT[0])
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO ports VALUES (?)", (NEXT[1],))
        details = self.rejected("conflict", self.apply)
        self.assertEqual(details["ports"], list(NEXT))
        self.assertEqual(ports.CONFIG.read_bytes(), self.original)

    def test_session_reserve_and_invalid_range(self):
        self.rejected("range", lambda: self.apply((1023, 1023)))
        self.rejected("reserve", lambda: self.apply((1024, 65535)))
        self.assertEqual(ports.validate((1024, 65023), 64), 512)

    def test_recovery_preserves_unrelated_external_config(self):
        candidate = ports.blob(dict(json.loads(self.original), control_ports=list(NEXT)))
        ports.save_marker(ports.journal_path(), {
            "original": ports.base64.b64encode(self.original).decode(), "candidate": ports.digest_of(candidate),
            "uid": 0, "gid": 0, "mode": 0o600})
        external = self.original.replace(b"8.8.8.8", b"1.1.1.1")
        ports.CONFIG.write_bytes(external)
        self.rejected("recovery_changed", ports.recover)
        self.assertEqual(ports.CONFIG.read_bytes(), external)
        self.assertTrue(ports.journal_path().exists())

    def test_after_write_verification_failure_rolls_back(self):
        write = ports.atomic_write

        def fail_once(path, raw, metadata):
            write(path, raw, metadata)
            if path == ports.receipt_path():
                raise OSError("injected receipt failure")

        with patch.object(ports, "atomic_write", side_effect=fail_once):
            self.assertEqual(self.apply()["status"], "rolled_back")
        self.assertEqual(ports.CONFIG.read_bytes(), self.original)
        self.assertFalse(ports.journal_path().exists())
        self.assertIsNone(ports.run("read", None, None)["update"])

    def test_rollback_restores_previous_export(self):
        first = self.apply()["update"]
        write = ports.atomic_write
        remaining_failures = 1

        def fail_once(path, raw, metadata):
            nonlocal remaining_failures
            write(path, raw, metadata)
            if path == ports.receipt_path() and remaining_failures:
                remaining_failures -= 1
                raise OSError("interrupted receipt")

        with patch.object(ports, "atomic_write", side_effect=fail_once):
            self.assertEqual(self.apply((17000, 17001))["status"], "rolled_back")
        exported = ports.run("read", None, None)["update"]
        self.assertEqual(exported, json.loads(json.dumps(first)))

    def test_public_package_invokes_server_signer_and_remains_exportable(self):
        result = self.apply()
        public = result["update"]
        self.assertEqual(set(public), {"version", "host", "server_key", "old_ports", "new_ports", "proof"})
        self.assertEqual(public["proof"], "A" * 128)
        ports.sign_package.assert_called_once_with(
            "MIGA-CONTROL-PORTS-UPDATE-2\n192.0.2.10\nMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTE\n10000:15000\n16000:16001")
        self.assertEqual(ports.run("read", None, None)["update"]["proof"], public["proof"])

    def test_local_udp_probe_authenticates_response(self):
        key, probe_id = bytes(range(32)), bytes(range(16))
        endpoint = 12345
        requests, replies = [], []
        ticket = {"probeid": base64.urlsafe_b64encode(probe_id).decode().rstrip("="),
                  "probekey": base64.urlsafe_b64encode(key).decode().rstrip("=")}

        def send(packet):
            requests.append(packet)
            body = bytes(len(packet) - 32)
            tag = hmac.digest(key, b"\x01" + packet[-32:] + body, "sha256")
            replies.extend((packet, body + tag))

        ports.service.return_value = (True, 123)
        with (patch.object(ports, "prepare_probe", return_value=ticket) as prepare,
              patch.object(ports.socket, "socket") as udp):
            connection = udp.return_value.__enter__.return_value
            connection.send.side_effect = send
            connection.recv.side_effect = lambda _: replies.pop(0)
            ports.local_probe({"host": "127.0.0.1"}, (endpoint, endpoint), 123)
            prepare.assert_called_once_with({"host": "127.0.0.1"}, endpoint, 123)
            connection.connect.assert_called_once_with(("127.0.0.1", endpoint))
        self.assertFalse(replies)
        self.assertTrue(384 <= len(requests[0]) <= 768)
        self.assertEqual(requests[0][:16], probe_id)
        self.assertEqual(requests[0][-32:], hmac.digest(key, b"\x00" + requests[0][:-32], "sha256"))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--kill-child":
        kill_child(Path(sys.argv[2]))
    else:
        unittest.main()
