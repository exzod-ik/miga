import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[2] / "miga_android/app/src/main/assets/ssh-lifecycle.py"


class VpsAdminIssueLockTests(unittest.TestCase):
    def setUp(self):
        lock = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(lock)
        self.flock = Mock()
        self.scope = {}
        with patch.dict("sys.modules", {"fcntl": SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=self.flock)}):
            exec(compile(SCRIPT.read_text(encoding="utf-8"), str(SCRIPT), "exec"), self.scope)
        self.host = "server.example"
        self.original = bytes(range(32))
        self.replacement = bytes(reversed(range(32)))
        self.request = "a" * 32
        self.identity = self.root / "identity"
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps({"host": self.host, "state_directory": str(self.root)}))
        self.scope.update(VPN_CONFIG=self.config, VPN_UPDATE_LOCK=self.root / "miga-update.lock")
        self.identity.write_bytes(bytes(32) + self.original + bytes(32))
        native_fstat = os.fstat

        def fstat(fd):
            native = native_fstat(fd)
            return SimpleNamespace(st_mode=native.st_mode & ~0o077, st_size=native.st_size, st_uid=0)

        self.enterContext(patch.object(os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), create=True))
        self.enterContext(patch.object(os, "geteuid", return_value=0, create=True))
        self.enterContext(patch.object(os, "fstat", fstat))
        self.run = Mock()
        self.capabilities = Mock()
        self.scope["subprocess"] = SimpleNamespace(run=self.run, check_output=self.capabilities, PIPE=-1)

    def keys(self):
        return (base64.urlsafe_b64encode(self.original).decode().rstrip("="), hashlib.sha256(self.original).hexdigest())

    def test_replacement_while_lock_is_acquired_rejects_both_clients_before_mutation(self):
        def replace(_file, _flags):
            self.identity.write_bytes(bytes(32) + self.replacement + bytes(32))

        self.flock.side_effect = replace
        for key in self.keys():
            self.identity.write_bytes(bytes(32) + self.original + bytes(32))
            self.assertEqual(self.scope["issue_bound_invitation"](self.host, key, self.request, True),
                             {"error": "identity_changed"})
        self.run.assert_not_called()
        self.capabilities.assert_not_called()

    def test_admin_retry_keeps_original_request_under_the_installation_lock(self):
        lock = None
        requests = []

        def acquire(file, flags):
            nonlocal lock
            self.assertEqual(flags, 6)
            lock = file

        def run(args, **_kwargs):
            self.assertIsNotNone(lock)
            self.assertFalse(lock.closed)
            if args[0] == "systemctl":
                return SimpleNamespace(returncode=0)
            self.assertEqual(args[1:], ["client", "add", "--name", "admin", "--limit", "0", "--role",
                                        "admin", "--request-id", self.request, "--json"])
            requests.append(args[args.index("--request-id") + 1])
            return SimpleNamespace(stdout=b'{"id":"original"}')

        self.flock.side_effect = acquire
        self.run.side_effect = run
        self.capabilities.return_value = b'{"add_request_id":true,"client_roles":true}'
        for key in self.keys():
            self.assertEqual(self.scope["issue_bound_invitation"](self.host, key, self.request, True),
                             {"id": "original"})
            self.assertTrue(lock.closed)
        self.assertEqual(requests, [self.request, self.request])


if __name__ == "__main__":
    unittest.main()
