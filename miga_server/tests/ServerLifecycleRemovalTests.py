from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = spec_from_file_location("server_lifecycle", Path(__file__).resolve().parents[2] / "MIGA Agent" / "Administration" / "server-lifecycle.py")
lifecycle = module_from_spec(spec)
spec.loader.exec_module(lifecycle)


class ServerLifecycleRemovalTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.base / "state"
        self.systemd = self.base / "systemd"
        self.config = self.base / "config"
        self.backup = self.base / "backup"
        self.sentinel = self.base / "unrelated"
        self.sentinel.write_text("keep")
        for directory in (self.state, self.systemd, self.config, self.backup):
            directory.mkdir()
        for name in (self.config / "config.json", self.state / "identity", self.state / "clients.sqlite3",
                     self.base / "miga_server", self.systemd / lifecycle.UNIT,
                     self.backup / "server"):
            name.write_text("fixture")
        self.enterContext(patch.multiple(lifecycle,
            BINARY=str(self.base / "miga_server"), CLI=str(self.base / "cli"),
            CONFIG=str(self.config / "config.json"), STATE=str(self.state), SYSTEMD=str(self.systemd),
            SYSCTL=str(self.base / "sysctl"), JOURNAL=str(self.config / "journal"), RECEIPT=str(self.config / "receipt"),
            RX_HELPER=str(self.base / "rx"), present=lambda name: Path(name).is_relative_to(self.base) and Path(name).exists(),
            regular=lambda name, **_: Path(name), firewall_plan=lambda _: [], checked_directories=lambda names: names,
            full_removal_directories=lambda: [str(name) for name in
                (self.config, self.state, self.backup) if name.exists()],
            unit_details=lambda unit: {"ActiveState": "inactive",
                "LoadState": "loaded" if (self.systemd / unit).exists() else "not-found"},
            command=lambda *args: self.commands.append(args)))
        self.commands = []
        self.reply = {"status": "installed"}

    def test_standard_removal_keeps_backup(self):
        *_, directories, token = lifecycle.removal_plan(self.reply, {})
        self.assertEqual(directories, [])
        self.assertEqual(lifecycle.remove(self.reply, {}, token), {"status": "removed"})
        self.assertTrue((self.backup / "server").is_file())
        self.assertTrue(self.sentinel.is_file())

    def test_full_removal_requires_its_plan_and_removes_only_miga_files(self):
        standard_token = lifecycle.removal_plan(self.reply, {})[-1]
        files, units, _, _, directories, full_token = lifecycle.removal_plan(self.reply, {}, full=True)
        self.assertIn(Path(lifecycle.CONFIG), [Path(name) for name in files])
        self.assertIn(lifecycle.UNIT, units)
        self.assertIn(str(self.backup), directories)
        with self.assertRaisesRegex(lifecycle.Rejected, "changed"):
            lifecycle.remove(self.reply, {}, standard_token, full=True)
        self.assertEqual(self.commands, [])
        self.assertEqual(lifecycle.remove(self.reply, {}, full_token, full=True), {"status": "removed"})
        self.assertFalse(any(Path(name).exists() for name in directories))
        self.assertIn(("systemctl", "stop", lifecycle.UNIT), self.commands)
        self.assertEqual(self.sentinel.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
