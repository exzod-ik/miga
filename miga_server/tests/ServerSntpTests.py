"""Exercise the SNTP provisioning branch without changing the host time service."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]
BASH = os.environ.get('MIGA_TEST_BASH', 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else 'bash')

HARNESS = r"""
mode=$1
installed=0
calls=0
original="$TEST_ROOT/etc/chrony/chrony.conf"
command() {
    if [ "$1" = -v ]; then
        case "$2" in
            chronyd) [ "$installed" = 1 ]; return ;;
            chronyc|apt-get|ip|ss|awk|grep|python3|systemctl) return 0 ;;
        esac
    fi
    builtin command "$@"
}
cat() {
    if [[ "$1" == */proc/1/comm ]]; then printf 'systemd\n'
    else command cat "$@"; fi
}
ss() {
    case "$mode" in
        restricted) printf 'UNCONN 0 0 192.0.2.10:123 0.0.0.0:* users:(("chronyd",pid=5,fd=7))\n' ;;
        occupied) printf 'UNCONN 0 0 192.0.2.10:123 0.0.0.0:* users:(("other",pid=5,fd=7))\n' ;;
    esac
}
python3() {
    command cat >/dev/null
    if [ "$#" = 3 ]; then printf '192.0.2.10\n'; return; fi
    calls=$((calls+1))
    [ "$mode" = existing ] || { [ "$mode" = fresh ] && [ "$calls" = 2 ]; }
}
timeout() {
    if [[ " $* " == *" -s "* ]]; then
        if [ "$mode" = apt-conflict ]; then printf 'Remv unrelated\n'
        else printf 'Remv systemd-timesyncd [1]\nInst chrony\n'; fi
    else
        printf 'package-install\n' >>"$TEST_ROOT/events"
        installed=1
    fi
}
chronyd() { command cat "$3"; }
chronyc() { [ "$mode" != bad_clock ]; }
systemctl() { printf '%s\n' "$*" >>"$TEST_ROOT/events"; }
set -- --sntp vpn.example eth0
"""


class ServerSntpTests(unittest.TestCase):
    def provision(self, mode):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            config = root / 'etc/chrony/chrony.conf'
            config.parent.mkdir(parents=True)
            config.write_text('pool test.example iburst\n', encoding='utf8', newline='\n')
            script = (SOURCE / 'prepare-dependencies.sh').read_text(encoding='utf8')
            script = script.replace('[ "$EUID" -eq 0 ]', 'true')
            for path in ('/etc/chrony/chrony.conf', '/etc/chrony.conf'):
                script = script.replace(path, root.as_posix() + path)
            launcher = root / 'test.sh'
            launcher.write_text(HARNESS + script, encoding='utf8', newline='\n')
            result = subprocess.run([BASH, launcher.as_posix(), mode], capture_output=True, text=True,
                                    timeout=20, env={**os.environ, 'TEST_ROOT': root.as_posix()})
            fragment = config.with_name(config.name + '.miga-sntp')
            events = root / 'events'
            return (result, config.read_text(), fragment.read_text() if fragment.exists() else '',
                    events.read_text() if events.exists() else '')

    def test_reuses_working_or_restricted_chrony(self):
        for mode in ('existing', 'restricted'):
            with self.subTest(mode=mode):
                result, config, fragment, events = self.provision(mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('server_sntp_ready existing=1', result.stdout)
                self.assertEqual(config, 'pool test.example iburst\n')
                self.assertEqual(fragment + events, '')

    def test_installs_rates_and_verifies_chrony(self):
        result, config, fragment, events = self.provision('fresh')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('server_sntp_ready existing=0', result.stdout)
        self.assertIn('include ', config)
        self.assertIn('bindaddress 192.0.2.10\n', fragment)
        self.assertIn('ratelimit interval -1 burst 8\n', fragment)
        self.assertEqual(events.splitlines(), ['package-install', 'restart chrony.service', 'enable chrony.service'])

    def test_does_not_take_over_unknown_udp_listener_or_remove_packages(self):
        for mode, reason in (('occupied', 'existing_listener_unverified'), ('apt-conflict', 'unexpected_package_removal')):
            with self.subTest(mode=mode):
                result, config, fragment, events = self.provision(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('reason=' + reason, result.stderr)
                self.assertEqual(config, 'pool test.example iburst\n')
                self.assertEqual(fragment + events, '')

    def test_unsynchronized_chrony_restores_configuration(self):
        result, config, fragment, events = self.provision('bad_clock')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('reason=no_synchronized_answer', result.stderr)
        self.assertEqual(config, 'pool test.example iburst\n')
        self.assertEqual(fragment, '')
        self.assertEqual(events.splitlines(), ['package-install', 'restart chrony.service', 'restart chrony.service'])


if __name__ == '__main__':
    unittest.main()
