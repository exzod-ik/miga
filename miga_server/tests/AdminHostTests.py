import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

from AdminProofTests import encode
from admin_grants import GrantError, GrantStore, REMOVAL_RECEIPT_SECONDS
from admin_host_ops import HostOperations, InstalledIdentity
from admin_proof import DeviceRequest
from admin_rpc import RequestError


class HostOperationTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        installed = self.root / "vpn"
        state = self.root / "admin"
        installed.mkdir(mode=0o700)
        state.mkdir(mode=0o700)
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps(dict(protocol=2, host="192.88.99.8", state_directory=str(installed))))
        self.config.chmod(0o600)
        self.key = bytes(range(32))
        identity = installed / "identity"
        identity.write_bytes(bytes(32) + self.key + bytes(32))
        identity.chmod(0o600)
        self.store = GrantStore(state, encode(self.key))
        self.owner = self.store.initialize_first_device("device", "fixture")
        self.ops = HostOperations(InstalledIdentity(self.config), self.root)

    def request(self, operation, id=None, **body):
        payload = json.dumps({"actor":self.owner,**body}).encode()
        return DeviceRequest(self.store.installation, "device", operation, id or "a1" * 16, payload)

    def test_identity_change_stops_command(self):
        self.assertEqual(self.ops.identity.require(encode(self.key)), "192.88.99.8")
        self.config.unlink()
        with patch.object(self.ops, "_run") as runner:
            with self.assertRaisesRegex(RequestError, "installation_unavailable"):
                self.ops.execute(self.store, self.request("server_start"))
        runner.assert_not_called()

    def test_removal_without_identity_only_returns_its_receipt(self):
        read = self.request("server_inspect", "33" * 16)
        remove = self.request("server_remove", "55" * 16, token="01" * 32)
        with patch.object(self.ops,"_run",return_value=("succeeded",{"status":"installed"})):
            self.ops.execute(self.store, read)
        def remove_fixture(*args):
            self.config.unlink()
            return "succeeded", {"status":"removed"}
        with patch.object(self.ops,"_run",side_effect=remove_fixture) as run:
            self.assertEqual(self.ops.execute(self.store, remove)["reply"]["status"], "removed")
            self.assertEqual(self.ops.execute(self.store, self.request("server_remove_receipt", operation_id=remove.request_id))["reply"]["status"],"removed")
            with self.assertRaisesRegex(GrantError, "operation_not_found"):
                self.ops.execute(self.store, self.request("server_remove_receipt", operation_id=read.request_id))
            with self.assertRaisesRegex(RequestError, "installation_unavailable"):
                self.ops.execute(self.store, self.request("server_start"))
            run.assert_called_once()

    def test_removed_installation_cannot_restore_grants_by_restoring_config(self):
        original = self.config.read_bytes()
        remove = self.request("server_remove", "55" * 16, token="01" * 32)
        with patch.object(self.ops, "_run", return_value=("succeeded", {"status":"removed"})):
            self.assertEqual(self.ops.execute(self.store, remove)["state"], "succeeded")
        self.config.unlink()
        self.config.write_bytes(original)
        self.config.chmod(0o600)
        restart_time = self.store.clock()
        restarted = GrantStore(self.store.directory, self.store.installation, lambda: restart_time)
        self.assertEqual(self.ops.identity.require(restarted.installation), "192.88.99.8")
        with self.assertRaisesRegex(GrantError, "installation_removed"):
            restarted.list_grants(self.owner, "device")
        with self.assertRaisesRegex(GrantError, "installation_removed"):
            restarted.initialize_first_device("device", "same key")
        with patch.object(self.ops, "_run") as runner:
            with self.assertRaisesRegex(GrantError, "installation_removed"):
                self.ops.execute(restarted, self.request("server_start"))
            runner.assert_not_called()
        receipt = self.request("server_remove_receipt", operation_id=remove.request_id)
        self.assertEqual(self.ops.execute(restarted, receipt)["state"], "succeeded")
        expired = GrantStore(self.store.directory, self.store.installation,
                             lambda: restart_time + REMOVAL_RECEIPT_SECONDS + 1)
        with self.assertRaisesRegex(GrantError, "operation_not_found"):
            self.ops.execute(expired, receipt)
        with self.assertRaisesRegex(GrantError, "installation_removed"):
            expired.list_grants(self.owner, "device")

    def test_stale_preview_preserves_administrative_access(self):
        remove = self.request("server_remove", "55" * 16, token="01" * 32)
        with patch.object(self.ops, "_run", return_value=("failed", {"status":"error", "reason":"changed"})):
            self.assertEqual(self.ops.execute(self.store, remove)["state"], "rolled_back")
        self.assertEqual(self.store.list_grants(self.owner, "device")[0]["id"], self.owner)

    def test_stop_distinguishes_systemd_failed_from_inactive(self):
        failed = dict(ActiveState="failed", SubState="failed", Result="exit-code", ExecMainStatus="1", MainPID="0")
        with patch("admin_host_ops.UPDATE_LOCK", str(self.root / "update.lock")), (
                patch.object(self.ops, "_unit_state", return_value=failed)), (
                patch.object(self.ops, "_run", return_value=("succeeded", None))) as command:
            state, reply = self.ops._service_transition("server_stop", "192.88.99.8")
        self.assertEqual((state, reply["reason"], reply["exit_status"]), ("failed", "service_failed", "1"))
        command.assert_called_once()

    def test_start_waits_for_live_admin_response_from_the_stable_main_pid(self):
        running = dict(ActiveState="active", SubState="running", Result="success", ExecMainStatus="0", MainPID="42")
        unready_pid = dict(running, MainPID="41")
        with patch("admin_host_ops.UPDATE_LOCK", str(self.root / "update.lock")), (
                patch("admin_host_ops.TUN_PATH")) as tun, (
                patch.object(self.ops, "_unit_state", side_effect=[unready_pid, running, running, running, running])), (
                patch.object(self.ops, "_admin_ready", side_effect=[False, True, True])) as probe, (
                patch.object(self.ops, "_run", side_effect=[("succeeded", None),
                                                            ("succeeded", {"status":"installed", "active":True})])):
            tun.exists.side_effect = [False, True, True, True]
            state, reply = self.ops._service_transition("server_start", "192.88.99.8")
        self.assertEqual((state, reply["active"]), ("succeeded", True))
        self.assertEqual(tun.exists.call_count, 4)
        self.assertEqual([args for args, _ in probe.call_args_list], [(42,), (42,), (42,)])

    def test_readiness_socket_rejects_a_live_peer_with_the_wrong_pid(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind(str(self.ops.identity.admin_socket()))
            listener.listen()
            listener.settimeout(2)
            def reply():
                with listener.accept()[0] as connected:
                    if connected.recv(65536) == b'{"scope":"settings","operation":"get"}':
                        connected.sendall(b'{"max_sessions":7}')
            thread = threading.Thread(target=reply)
            thread.start()
            try:
                self.assertTrue(self.ops._admin_ready(os.getpid()))
                self.assertFalse(self.ops._admin_ready(os.getpid() + 1))
            finally:
                thread.join(2)
            self.assertFalse(thread.is_alive())

    def test_executor_restart_finishes_pending_ids_without_reexecution(self):
        pending = self.request("server_update", "11" * 16)
        digest = hashlib.sha256(pending.body).hexdigest()
        self.assertEqual(self.store.accept_operation(self.owner, "device", pending.request_id,
                                                     pending.operation, digest), (True, "accepted"))
        restarted = GrantStore(self.store.directory, self.store.installation)
        self.assertEqual(restarted.recover_interrupted_operations(), 1)
        self.assertEqual(restarted.recover_interrupted_operations(), 0)
        with patch.object(self.ops, "_run") as runner:
            result = self.ops.execute(restarted, pending)
            runner.assert_not_called()
        self.assertEqual(result, {"state":"unknown", "reply":{"status":"unknown", "reason":"executor_restarted"}})
        with self.assertRaisesRegex(GrantError, "operation_conflict"):
            restarted.accept_operation(self.owner, "device", pending.request_id, pending.operation, "ff" * 32)

    def test_checked_ports_argv_and_rejection(self):
        args, _, structured = self.ops._spec("ports_apply", {"digest":"a"*64,"start":1024,"end":2000},"192.88.99.8")
        self.assertEqual(args[-4:], ["apply","a"*64,"1024","2000"])
        self.assertTrue(structured)
        with self.assertRaisesRegex(RequestError, "invalid_ports"):
            self.ops._spec("ports_apply", {"digest":"b"*64,"start":1023,"end":1024},"192.88.99.8")


if __name__=="__main__":
    unittest.main()
