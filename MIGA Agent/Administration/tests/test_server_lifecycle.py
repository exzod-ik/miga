import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).parents[1] / "server-lifecycle.py"
spec = importlib.util.spec_from_file_location("lifecycle", SCRIPT)
lifecycle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lifecycle)
CORE = lifecycle.UNIT
RX = lifecycle.RX
FOREIGN = "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"
CONFIG = {"protocol": 2, "host": "198.51.100.12", "interface": "eth0", "virtual_subnet": "172.26.0.0/16",
          "dns_server": "8.8.8.8", "control_ports": [10000, 15000], "max_sessions": 32}


def fixture_tool(state, argv):
    data = json.loads(state.read_text())
    program, *args = argv
    data["calls"].append(argv)
    status = 0
    if args and args[0] == data.get("fail"):
        status = 1
    elif program == lifecycle.BINARY and args == ["--version"]:
        print("1.3.0.1")
    elif program == "systemctl":
        if args[0] == "show":
            name = args[-1]
            service = data["units"].get(name)
            print(f"LoadState={'loaded' if service else 'not-found'}")
            print(f"ActiveState={service or 'inactive'}")
            print(f"MainPID={123 if service == 'active' else 0}")
            print(f"FragmentPath={lifecycle.SYSTEMD + '/' + name if service else ''}")
            print("DropInPaths=")
            print("NeedDaemonReload=no")
        elif args[0] == "stop":
            data["units"][args[-1]] = "inactive"
        elif args[0] == "daemon-reload":
            for unit in tuple(data["units"]):
                if not (state.parent / lifecycle.SYSTEMD.strip("/") / unit).exists():
                    del data["units"][unit]
    elif program == "iptables":
        table, operation, *rest = args[3:]
        rules = data["rules"][table]
        if operation == "-S":
            print("\n".join(rules))
        elif operation == "-D":
            rules.remove("-A " + " ".join(rest))
        elif operation == "-X":
            assert not any(rule.startswith("-A " + rest[0] + " ") or rule.endswith(" -j " + rest[0]) for rule in rules)
            rules.remove("-N " + rest[0])
        else:
            status = 1
    else:
        status = 1
    state.write_text(json.dumps(data))
    return status


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root / "fixture.json"
        self.save_state({"calls": [], "units": {CORE: "active", RX: "inactive"}, "rules": {
            "filter": ["-N MIGA_V2_UDP", "-N MIGA_V2_FORWARD", FOREIGN,
                       "-A INPUT -p udp -j MIGA_V2_UDP",
                       "-A INPUT -p tcp -m tcp --dport 47900 -j MIGA_V2_UDP",
                       "-A FORWARD -j MIGA_V2_FORWARD",
                       "-A MIGA_V2_UDP -p udp -m udp --dport 10000:15000 -j DROP",
                       "-A MIGA_V2_UDP -p udp -m udp --dport 12000 -j ACCEPT",
                       "-A MIGA_V2_FORWARD -s 172.26.0.0/16 -i tun_miga -o eth0 -j ACCEPT",
                       "-A MIGA_V2_FORWARD -d 172.26.0.0/16 -i eth0 -o tun_miga -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"],
            "nat": ["-N MIGA_V2_NAT", "-N MIGA_V2_DNS", "-A POSTROUTING -j MIGA_V2_NAT",
                    "-A MIGA_V2_NAT -s 172.26.0.0/16 -o eth0 -j MASQUERADE",
                    "-A PREROUTING -j MIGA_V2_DNS",
                    "-A MIGA_V2_DNS -s 172.26.0.0/16 -i tun_miga -p udp -m udp --dport 53 -j DNAT --to-destination 8.8.8.8"],
        }})
        self.write(lifecycle.CONFIG, json.dumps(CONFIG).encode())
        self.write(lifecycle.BINARY, b"fixture-binary")
        self.write(f"{lifecycle.STATE}/identity", b"x" * 32 + b"y" * 32 + b"z" * 32)
        self.write(f"{lifecycle.SYSTEMD}/{CORE}", lifecycle.CORE_UNIT.encode())
        self.write(f"{lifecycle.SYSTEMD}/{RX}", lifecycle.RX_UNIT.encode())
        self.write(lifecycle.RX_HELPER, b"fixture helper")
        self.write(lifecycle.SYSCTL, b"net.ipv4.ip_forward=1\n")
        self.write("/etc/iptables/rules.v4", FOREIGN.encode())
        self.write(f"{lifecycle.STATE}/external.dat", b"retain")
        self.write("/etc/systemd/system/unrelated.service", b"retain")
        with sqlite3.connect(self.redirect(f"{lifecycle.STATE}/clients.sqlite3")) as db:
            db.execute("CREATE TABLE clients(revoked INTEGER)")
            db.executemany("INSERT INTO clients VALUES (?)", [(0,), (0,), (1,)])
        db.close()
        adapter = self.redirect
        self.enterContext(patch.object(lifecycle, "path", side_effect=adapter))
        self.enterContext(patch.object(lifecycle.os, "geteuid", return_value=0, create=True))
        self.enterContext(patch.object(lifecycle.os, "O_NOFOLLOW", getattr(lifecycle.os, "O_NOFOLLOW", 0), create=True))
        identity_stat = self.redirect(f"{lifecycle.STATE}/identity").stat()
        original_fstat = lifecycle.os.fstat

        def fstat(fd):
            result = original_fstat(fd)
            if (result.st_dev, result.st_ino) == (identity_stat.st_dev, identity_stat.st_ino):
                return SimpleNamespace(st_uid=0, st_mode=0o100600, st_size=result.st_size)
            return result

        self.enterContext(patch.object(lifecycle.os, "fstat", side_effect=fstat))
        self.enterContext(patch.object(lifecycle.os, "readlink", return_value=lifecycle.BINARY))
        self.enterContext(patch.object(lifecycle, "regular", side_effect=self.regular))
        self.enterContext(patch.object(lifecycle, "safe_directory", side_effect=self.safe_directory))
        self.enterContext(patch.object(lifecycle, "command", side_effect=self.command))

    def redirect(self, name):
        return self.root / name.strip("/")

    def write(self, name, data):
        path = self.redirect(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def regular(self, name, private=False):
        path = self.redirect(name)
        if not path.is_file() or path.is_symlink():
            raise lifecycle.Rejected("foreign_files")
        return path

    def safe_directory(self, name):
        if not self.redirect(name).is_dir():
            raise lifecycle.Rejected("foreign_files")

    def save_state(self, data):
        self.state.write_text(json.dumps(data))

    def read_state(self):
        return json.loads(self.state.read_text())

    def command(self, *argv, checked=True):
        child = subprocess.run([sys.executable, "-B", str(Path(__file__)), "--tool", str(self.state), *argv],
                               capture_output=True, text=True, timeout=10)
        if child.returncode and checked:
            raise lifecycle.Rejected("command_failed")
        return child

    def test_active_recovery_preserves_database_and_service(self):
        database = self.redirect(f"{lifecycle.STATE}/clients.sqlite3")
        before = database.read_bytes()
        detected = lifecycle.run("inspect")
        self.assertEqual(detected["status"], "installed")
        self.assertTrue(detected["active"])
        self.assertEqual(detected["server_fingerprint"], hashlib.sha256(b"y" * 32).hexdigest())
        recovered = lifecycle.run("recover")
        self.assertEqual((recovered["invitations"], recovered["ports"], recovered["max_sessions"]), (2, [10000, 15000], 32))
        self.assertEqual(database.read_bytes(), before)
        calls = self.read_state()["calls"]
        self.assertTrue(all(args[1] in ("show", "--version") for args in calls))

    def test_snat_removal_requires_exact_service_ipv4(self):
        config = dict(CONFIG, snat_to_host=True)
        data = self.read_state()
        data["rules"]["nat"][3] = "-A MIGA_V2_NAT -s 172.26.0.0/16 -o eth0 -j SNAT --to-source 198.51.100.12"
        data["rules"]["filter"].append("-A MIGA_V2_FORWARD -s 172.26.0.0/16 -i tun_miga -j DROP")
        self.save_state(data)
        for other in (CONFIG, dict(config, host="198.51.100.13")):
            with self.assertRaisesRegex(lifecycle.Rejected, "foreign_firewall"):
                lifecycle.firewall_plan(other)
        self.write(lifecycle.CONFIG, json.dumps(config).encode())
        preview = lifecycle.run("preview")
        self.assertEqual(lifecycle.run("remove", preview["token"]), {"status": "removed"})
        self.assertEqual(self.read_state()["rules"], {"filter": [FOREIGN], "nat": []})

    def test_real_file_removal_and_scoped_firewall_deletes(self):
        preview = lifecycle.run("preview")
        self.assertIn(lifecycle.CONFIG, preview["files"])
        self.assertEqual(len(preview["chains"]), 4)
        self.assertTrue(self.redirect(lifecycle.CONFIG).exists())
        self.assertEqual(lifecycle.run("remove", preview["token"]), {"status": "removed"})
        for file in preview["files"]:
            self.assertFalse(self.redirect(file).exists(), file)
        state = self.read_state()
        self.assertEqual(state["rules"], {"filter": [FOREIGN], "nat": []})
        self.assertFalse(any("-F" in args for args in state["calls"]))
        self.assertEqual(self.redirect("/etc/iptables/rules.v4").read_text(), FOREIGN)
        self.assertEqual(self.redirect(f"{lifecycle.STATE}/external.dat").read_bytes(), b"retain")
        self.assertEqual(self.redirect("/etc/systemd/system/unrelated.service").read_bytes(), b"retain")
        self.assertEqual(lifecycle.run("inspect"), {"status": "clean"})

    def test_stale_confirmation_and_foreign_firewall_are_read_only(self):
        preview = lifecycle.run("preview")
        self.write(lifecycle.CONFIG, json.dumps(dict(CONFIG, max_sessions=33)).encode())
        with self.assertRaisesRegex(lifecycle.Rejected, "changed"):
            lifecycle.run("remove", preview["token"])
        data = self.read_state()
        data["rules"]["filter"].append("-A INPUT -s 198.51.100.7/32 -j MIGA_V2_UDP")
        self.save_state(data)
        with self.assertRaisesRegex(lifecycle.Rejected, "foreign_firewall"):
            lifecycle.run("preview")
        self.assertTrue(self.redirect(lifecycle.BINARY).exists())
        self.assertFalse(any("stop" in args for args in self.read_state()["calls"]))

    def test_persistent_firewall_and_pending_journal_prevent_removal(self):
        self.write("/etc/iptables/rules.v4", b"-A INPUT -p udp -j MIGA_V2_UDP")
        with self.assertRaisesRegex(lifecycle.Rejected, "persistent_firewall"):
            lifecycle.run("preview")
        self.write(lifecycle.JOURNAL, b"{}")
        with self.assertRaisesRegex(lifecycle.Rejected, "pending_ports"):
            lifecycle.run("preview")
        self.assertEqual(lifecycle.run("recover")["status"], "installed")
        self.assertFalse(any("stop" in args for args in self.read_state()["calls"]))

    def test_failed_disable_is_partial_and_retains_files(self):
        preview = lifecycle.run("preview")
        data = self.read_state()
        data["fail"] = "disable"
        self.save_state(data)
        self.assertEqual(lifecycle.run("remove", preview["token"]), {"status": "partial", "reason": "disable"})
        self.assertTrue(self.redirect(lifecycle.CONFIG).exists())
        self.assertEqual(self.read_state()["rules"]["filter"], [FOREIGN])


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--tool":
        sys.exit(fixture_tool(Path(sys.argv[2]), sys.argv[3:]))
    unittest.main()
