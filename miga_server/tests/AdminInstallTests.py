"""Run the installer with temporary paths and substitute only host-facing commands."""
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SERVER = Path(__file__).resolve().parents[1]


class AdminInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        (self.base / "etc/systemd/system").mkdir(parents=True)
        (self.base / "etc/miga").mkdir()
        (self.base / "run").mkdir()
        tools = self.base / "bin"
        tools.mkdir()
        self.env = dict(os.environ, PATH=str(tools) + ":" + os.environ["PATH"], MOCK=str(self.base),
                        REAL_MKTEMP=shutil.which("mktemp"))
        self.mock("id", 'echo 0')
        self.mock("mktemp", """case "$1" in
"$MOCK/etc/systemd/system/.miga-admin."*)
    if [ -f "$MOCK/fail-unit" ]; then exit 1; fi ;;
esac
exec "$REAL_MKTEMP" "$@" """)
        self.mock("python3", 'cat >/dev/null; if [ "$2" = "$MOCK/etc/miga/config.json" ]; then echo test-identity; fi')
        self.mock("systemctl", """case "$1" in
is-active) cat "$MOCK/active" 2>/dev/null || echo inactive ;;
is-enabled) cat "$MOCK/enabled" 2>/dev/null || echo disabled ;;
restart|start) echo active > "$MOCK/active" ;;
stop) echo inactive > "$MOCK/active" ;;
enable)
    echo enabled > "$MOCK/enabled"
    if [ -f "$MOCK/kill-enable" ]; then rm "$MOCK/kill-enable"; kill -KILL "$PPID"; fi
    if [ -f "$MOCK/term-enable" ]; then rm "$MOCK/term-enable"; kill -TERM "$PPID"; fi
    if [ -f "$MOCK/fail-enable" ]; then rm "$MOCK/fail-enable"; exit 1; fi ;;
disable)
    test -f "$MOCK/etc/systemd/system/miga-admin.service" || exit 1
    echo disabled > "$MOCK/enabled" ;;
daemon-reload)
    if [ -f "$MOCK/fail-reload" ]; then rm "$MOCK/fail-reload"; exit 1; fi ;;
*) exit 20 ;;
esac""")
        self.mock("openssl", """case "$1" in
req)
    while [ "$#" -gt 1 ]; do
        case "$1" in -keyout|-out) printf data > "$2"; shift ;; esac
        shift
    done ;;
x509) printf data ;;
*) exit 20 ;;
esac""")
        self.unit = self.base / "etc/systemd/system/miga-admin.service"
        self.root = self.base / "usr/local/lib/miga-admin"
        self.state = self.base / "var/lib/miga-admin"
        self.package = self.base / "package"
        self.package.mkdir()
        source = (SERVER / "install-admin.sh").read_text()
        for directory in ("/etc", "/var/lib", "/usr/local/lib", "/run"):
            source = source.replace(directory, str(self.base) + directory)
        self.script = self.package / "install-admin.sh"
        self.script.write_text(source)
        for name in (
                "admin_grants.py", "admin_proof.py", "admin_rpc.py", "admin_https.py",
                "admin_vpn_ops.py", "admin_host_ops.py", "server-lifecycle.py", "control-ports.py",
                "install.sh", "install-v2.sh", "update-v2.py", "prepare-dependencies.sh",
                "ServerVersion.inc", "miga_server", "ADMIN_GRANT_PROTOCOL.md",
                "OpenSSL-LICENSE.txt", "Noise-C-LICENSE.txt", "libsodium-LICENSE.txt", "LICENSE.txt"):
            (self.package / name).write_text("fixture")
        self.manifest()

    def mock(self, command, body):
        tool = self.base / "bin" / command
        tool.write_text("#!/bin/sh\n" + body + "\n")
        tool.chmod(0o755)

    def manifest(self):
        manifest = self.package / "SHA256SUMS"
        manifest.write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in sorted(self.package.iterdir()) if path != manifest))

    def run_install(self, port):
        return subprocess.run(["bash", self.script, str(port)], env=self.env, capture_output=True, text=True)

    def test_fresh_install_failure_removes_published_state(self):
        (self.base / "fail-enable").touch()
        result = self.run_install(42000)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "current").is_symlink())
        self.assertFalse(self.unit.exists())
        for name in ("installation", "tls-key.pem", "tls.pem", "port"):
            self.assertFalse((self.state / name).exists(), name)
        self.assertEqual((self.base / "enabled").read_text().strip(), "disabled")
        self.assertEqual((self.base / "active").read_text().strip(), "inactive")
        retry = self.run_install(42000)
        self.assertEqual(retry.returncode, 0, retry.stderr)

    def test_update_rollback_preserves_old_package_unit_and_port(self):
        result = self.run_install(42000)
        self.assertEqual(result.returncode, 0, result.stderr)
        old_package = (self.root / "current").readlink()
        old_unit = self.unit.read_bytes()
        self.assertIn(str(old_package).encode() + b"/admin_https.py", old_unit)
        (self.package / "miga_server").write_text("new binary")
        self.manifest()
        (self.base / "active").write_text("inactive\n")
        (self.base / "enabled").write_text("disabled\n")
        (self.base / "fail-enable").touch()
        failed = self.run_install(42001)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual((self.root / "current").readlink(), old_package)
        self.assertEqual(self.unit.read_bytes(), old_unit)
        self.assertEqual((self.state / "port").read_text(), "42000\n")
        self.assertEqual((self.base / "enabled").read_text().strip(), "disabled")
        self.assertEqual((self.base / "active").read_text().strip(), "inactive")

    def test_fresh_failure_before_unit_does_not_stop_or_disable_missing_service(self):
        (self.base / "fail-unit").touch()
        result = self.run_install(42000)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("admin_rollback_incomplete", result.stderr)
        self.assertFalse((self.root / "current").is_symlink())
        self.assertFalse(self.unit.exists())
        self.assertFalse((self.base / "active").exists())
        self.assertFalse((self.base / "enabled").exists())

    def test_term_during_update_restores_active_enabled_installation(self):
        initial = self.run_install(42000)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        old_package = (self.root / "current").readlink()
        old_unit = self.unit.read_bytes()
        (self.package / "miga_server").write_text("new binary")
        self.manifest()
        (self.base / "term-enable").touch()
        result = self.run_install(42001)
        self.assertEqual(result.returncode, 143, result.stderr)
        self.assertEqual((self.root / "current").readlink(), old_package)
        self.assertEqual(self.unit.read_bytes(), old_unit)
        self.assertEqual((self.state / "port").read_text(), "42000\n")
        self.assertEqual((self.base / "enabled").read_text().strip(), "enabled")
        self.assertEqual((self.base / "active").read_text().strip(), "active")

    def test_vpn_maintenance_lock_prevents_admin_install(self):
        with (self.base / "run/miga-update.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = self.run_install(42000)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("server_maintenance_busy", result.stderr)
        self.assertFalse((self.root / "current").is_symlink())
        self.assertFalse(self.unit.exists())
        self.assertFalse((self.base / "active").exists())

    def test_kill_then_recover_and_retry_after_recovery_failure(self):
        initial = self.run_install(42000)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        old_package = (self.root / "current").readlink()
        old_unit = self.unit.read_bytes()
        (self.package / "miga_server").write_text("new binary")
        self.manifest()
        (self.base / "kill-enable").touch()
        interrupted = self.run_install(42001)
        self.assertEqual(interrupted.returncode, -9, interrupted.stderr)
        journal = self.state / ".admin-install-transaction"
        self.assertTrue(journal.is_dir())
        self.assertNotEqual((self.root / "current").readlink(), old_package)
        (self.base / "fail-reload").touch()
        failed = self.run_install(42001)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("admin_recovery_failed", failed.stderr)
        self.assertEqual((self.root / "current").readlink(), old_package)
        self.assertEqual(self.unit.read_bytes(), old_unit)
        self.assertEqual((self.state / "port").read_text(), "42000\n")
        self.assertTrue(journal.is_dir())
        final = self.run_install(42001)
        self.assertEqual(final.returncode, 0, final.stderr)
        self.assertFalse(journal.exists())
        self.assertEqual((self.state / "port").read_text(), "42001\n")

    def test_recovery_rejects_foreign_paths(self):
        self.state.mkdir(parents=True)
        foreign = self.base / "foreign"
        foreign.mkdir()
        payload = foreign / "unit"
        payload.write_text("leave me")
        journal = self.state / ".admin-install-transaction"
        journal.symlink_to(foreign)
        failed = self.run_install(42000)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("unsafe_admin_install_transaction", failed.stderr)
        self.assertTrue(journal.is_symlink())
        self.assertEqual(payload.read_text(), "leave me")
        self.assertFalse(self.unit.exists())

    def test_preflight_preserves_symlink_target_mode(self):
        self.state.parent.mkdir(parents=True)
        foreign = self.base / "different-directory"
        foreign.mkdir(mode=0o755)
        self.state.symlink_to(foreign)
        failed = self.run_install(42000)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("unsafe_admin_install_paths", failed.stderr)
        self.assertEqual(foreign.stat().st_mode & 0o777, 0o755)
        self.assertEqual(list(foreign.iterdir()), [])

    def test_preflight_does_not_overwrite_linked_port(self):
        self.state.mkdir(parents=True, mode=0o700)
        foreign = self.base / "other-file"
        foreign.write_text("leave me")
        os.link(foreign, self.state / "port")
        failed = self.run_install(42000)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("unsafe_admin_install_paths", failed.stderr)
        self.assertEqual(foreign.read_text(), "leave me")


if __name__ == "__main__":
    unittest.main()
