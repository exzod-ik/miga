import base64
import copy
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import subprocess
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import ServerUpdateMigrationTests as migration


TEST_SCRIPT = Path(__file__).resolve()
SOURCE = TEST_SCRIPT.parents[1]
BASH = os.environ.get('MIGA_TEST_BASH', 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else 'bash')


def adapter(root, arguments):
    state_path = root / 'fixture-state.json'
    state = json.loads(state_path.read_text())
    state['commands'].append(arguments)
    command, *args = arguments
    output = ''
    code = 0
    failure = state.get('failure')
    if command == 'ip':
        if args == ['-j', '-4', 'addr', 'show']:
            devices = [{'ifname': 'eth1', 'addr_info': [
                {'family': 'inet', 'local': ip, 'prefixlen': 24} for ip in ('192.0.2.44', '192.0.2.45')]}]
            if failure == 'ambiguous':
                devices.append(dict(devices[0], ifname='eth2'))
            output = json.dumps(devices)
        elif args == ['-j', '-4', 'route', 'show', 'table', 'all']:
            output = json.dumps([{'dst': '10.0.0.0/8'}, {'dst': '172.16.0.0/12'}, {'dst': '192.168.0.0/16'}]) if failure == 'subnet' and 'route' in args else '[]'
        elif args == ['-o', '-4', 'route', 'get', '1.1.1.1']:
            output = '' if failure == 'route' else '1.1.1.1 via 192.0.2.1 dev ens3 src 192.0.2.2\n'
            code = int(failure == 'route')
        elif args[:3] == ['link', 'show', 'dev']:
            code = int(args[3] == 'missing0')
        else:
            raise AssertionError(arguments)
    elif command == 'systemctl':
        operation = args[0]
        service = args[-1]
        if service == 'miga-rx-ring.service':
            if operation == 'is-active':
                code = 0 if state['rx_active'] else 3
            elif operation == 'is-enabled':
                output = state['rx_enabled']
            elif operation in ('stop', 'start', 'restart'):
                state['rx_active'] = operation != 'stop'
                if operation == 'restart':
                    state['ring'] = state['secondary_ring'] = '4096'
                    code = int(failure == 'rx')
            elif operation in ('enable', 'disable'):
                state['rx_enabled'] = operation + 'd'
            else:
                raise AssertionError(arguments)
        elif operation == 'is-active':
            code = 0 if state['active'] else 3
        elif operation == 'is-enabled':
            output = state['enabled']
        elif operation == 'show':
            output = '123'
        elif operation == 'stop':
            state['active'] = False
        elif operation == 'start':
            state['active'] = True
            if service == migration.module.SERVICE:
                state['rules']['filter'] += [['-N', 'MIGA_V2_UDP'], ['-A', 'INPUT', '-j', 'MIGA_V2_UDP'], ['-A', 'MIGA_V2_UDP', '-j', 'ACCEPT']]
                (root / 'var/lib/miga/new-secret').write_text('fixture')
                if state.get('install_receipt'):
                    (root / 'var/lib/miga/identity').write_bytes(bytes(32) + bytes(range(32)) + bytes(32))
                if failure == 'start':
                    code = 1
        elif operation in ('enable', 'disable'):
            if service == migration.module.SERVICE:
                state['enabled'] = 'enabled' if operation == 'enable' else 'disabled'
        elif operation != 'daemon-reload':
            raise AssertionError(arguments)
    elif command == 'sysctl':
        if args[0] == '-n':
            output = state['forwarding']
        elif args[0] == '-p':
            state['forwarding'] = '1'
            code = int(failure == 'sysctl')
        else:
            raise AssertionError(arguments)
    elif command == 'iptables':
        if args[:4] != ['-w', '5', '-t', 'filter']:
            raise AssertionError(arguments)
        if args[4:] == ['-S', 'OUTPUT']:
            output = '\n'.join(' '.join(rule) for rule in state['rules']['filter'] if rule[1] == 'OUTPUT')
        elif args[4] == '-D':
            state['rules']['filter'].remove(['-A'] + args[5:])
            code = int(failure == 'icmp')
        else:
            raise AssertionError(arguments)
    elif command == 'ethtool' and args[:3] == ['-G', 'ens3', 'rx']:
        state['ring'] = args[3]
    elif command == 'ethtool' and args[:3] == ['-G', 'ens4', 'rx']:
        state['secondary_ring'] = args[3]
    elif command in ('conntrack', 'ethtool'):
        if args:
            raise AssertionError(arguments)
    elif command == 'install':
        destinations = args[3:] if args[0] == '-d' else args[-1:]
        for destination in destinations:
            if not Path(destination).resolve().is_relative_to(root.resolve()):
                raise AssertionError(arguments)
        if args[0] == '-d':
            for destination in destinations:
                Path(destination).mkdir(parents=True, exist_ok=True)
        elif args[:2] == ['-m', '0755']:
            if failure == 'binary':
                code = 1
            else:
                shutil.copyfile(args[-2], args[-1])
                os.chmod(args[-1], 0o755)
        else:
            raise AssertionError(arguments)
    else:
        raise AssertionError(arguments)
    state_path.write_text(json.dumps(state))
    return subprocess.CompletedProcess(arguments, code, output, '')


def embedded_python(root):
    script = sys.stdin.read()
    def execute(arguments, **kwargs):
        response = adapter(root, arguments)
        if kwargs.get('check'):
            response.check_returncode()
        if not kwargs.get('text') and not kwargs.get('universal_newlines'):
            response.stdout = response.stdout.encode()
            response.stderr = response.stderr.encode()
        return response
    def output(arguments, **kwargs):
        response = execute(arguments, check=True, **kwargs)
        return response.stdout
    if "miga_install_receipt=" in script:
        fstat = os.fstat

        def identity_stat(descriptor):
            native = fstat(descriptor)
            return SimpleNamespace(st_mode=native.st_mode & ~0o077, st_size=native.st_size, st_uid=0)

        with patch.object(os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), create=True), patch.object(os, "fstat", identity_stat):
            exec(compile(script, "actual-installer-receipt", "exec"), {"__name__": "__main__"})
        return
    admin = MagicMock()
    admin.__enter__.return_value.recv.return_value = b'{"max_sessions":64}'
    with patch.object(subprocess, 'run', side_effect=execute), patch.object(subprocess, 'check_output', side_effect=output), \
         patch.object(os, 'fchown', create=True), patch.object(socket, 'AF_UNIX', getattr(socket, 'AF_UNIX', 1), create=True), \
         patch.object(socket, 'socket', return_value=admin):
        exec(compile(script, 'actual-installer-python', 'exec'), {'__name__': '__main__'})


class IntegratedEnvironment(migration.Environment):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rules['filter'].append(migration.ICMP[:])
        self.original_rules = copy.deepcopy(self.rules)
        self.rx_active = False
        self.rx_enabled = 'disabled'

    def install(self, arguments):
        stage = self.root / 'stage'
        stage.mkdir()
        for directory in ('proc/net', 'proc/1', 'sys/class/net', 'etc/sysctl.d', 'usr/local/bin', 'run'):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        (self.root / 'proc/1/comm').write_text('systemd\n')
        for table in ('udp', 'udp6'):
            row = '0: 00000000:2710 00000000:0000 07 0 0 0 0 0 999\n' if table == 'udp' and self.failure == 'ports' else ''
            (self.root / 'proc/net' / table).write_text('header\n' + row)
        for name in ('install.sh', 'install-v2.sh', 'prepare-dependencies.sh'):
            text = (SOURCE / name).read_text()
            text = re.sub(r'/(?:usr/local|etc|var/lib|proc|sys|run)(?=/)', lambda match: self.root.as_posix() + match.group(), text)
            text = text.replace('[ "$EUID" -eq 0 ]', 'true').replace('[ "$EUID" -ne 0 ]', 'false')
            (stage / name).write_bytes(text.encode('utf-8'))
        (stage / 'update-v2.py').write_bytes((SOURCE / 'update-v2.py').read_bytes())
        (stage / 'ServerVersion.inc').write_bytes((SOURCE / 'ServerVersion.inc').read_bytes())
        version = json.loads((SOURCE / 'ServerVersion.inc').read_text())
        (stage / 'miga_server').write_bytes((
            '#!/bin/bash\n'
            f'[ "$1" = --version ] || exit 99\nprintf "{version}\\n"\n'
        ).encode('utf-8'))
        os.chmod(stage / 'miga_server', 0o755)
        state = dict(rx_active=self.rx_active, rx_enabled=self.rx_enabled, secondary_ring='1024', active=self.active, enabled=self.enabled, ring=self.ring, forwarding=self.forwarding,
                     rules=self.rules, failure=self.failure, commands=[], install_receipt='--install-receipt' in arguments)
        state_path = self.root / 'fixture-state.json'
        state_path.write_text(json.dumps(state))
        invocation = shlex.join([sys.executable.replace('\\', '/'), TEST_SCRIPT.as_posix()])
        fixture_root = shlex.quote(self.root.as_posix())
        conversion = 'local values=() value; for value in "$@"; do if [[ "$value" = /* ]]; then value=$(cygpath -m "$value"); fi; values+=("$value"); done;' if os.name == 'nt' else 'local values=("$@");'
        functions = '\n'.join(f'{name}() {{ {conversion} {invocation} --adapter {fixture_root} {name} "${{values[@]}}"; }}\nexport -f {name}' for name in ('ip', 'iptables', 'conntrack', 'sysctl', 'ethtool', 'systemctl', 'install'))
        guards = ('\napt-get() { return 99; }; dnf() { return 99; }; yum() { return 99; }; '
                  'flock() { return 0; }; export -f apt-get dnf yum flock\n')
        harness = functions + guards + f'\npython3() {{ {conversion} {invocation} --python {fixture_root} "${{values[@]}}"; }}\nexport -f python3\nbash ' + shlex.join([str(stage / 'install-v2.sh').replace('\\', '/'), *arguments[2:]]) + '\n'
        harness_path = self.root / 'harness.sh'
        harness_path.write_bytes(harness.encode('utf-8'))
        response = subprocess.run([BASH, harness_path.as_posix()], capture_output=True, text=True, timeout=40,
                                  env={**os.environ, 'MSYS_NO_PATHCONV': '1'})
        state = json.loads(state_path.read_text())
        self.active, self.enabled, self.ring, self.forwarding, self.rules = (state[key] for key in ('active', 'enabled', 'ring', 'forwarding', 'rules'))
        self.rx_active, self.rx_enabled = state['rx_active'], state['rx_enabled']
        self.secondary_ring = state['secondary_ring']
        self.installer_commands = state['commands']
        self.installer_stdout, self.installer_stderr = response.stdout, response.stderr
        response.check_returncode()
        return response

    def command(self, *args, **kwargs):
        if args[0] == 'bash' and args[1].endswith('install-v2.sh'):
            self.calls.append(args)
            return self.install(args)
        return super().command(*args, **kwargs)


class InstallerIntegrationTests(unittest.TestCase):
    def test_bind_secondary_ipv4_and_preserve_on_update(self):
        for update in (False, True):
            with self.subTest(update=update), tempfile.TemporaryDirectory() as directory:
                env = IntegratedEnvironment(Path(directory), active=False)
                for name in env.initial_files:
                    env.path(name).unlink()
                path = env.path('/etc/miga/config.json')
                if update:
                    path.write_text(json.dumps(dict(protocol=2, host='192.0.2.45', interface='eth1',
                                                    snat_to_host=True, virtual_subnet='10.64.0.0/16')))
                    env.install(('bash', 'install-v2.sh', '192.0.2.45', 'eth1', '--update-v2'))
                else:
                    response = env.install(('bash', 'install-v2.sh', '192.0.2.45', '--bind-ipv4', '--install-receipt'))
                    proof, = [json.loads(line.removeprefix('miga_install_receipt='))
                              for line in response.stdout.splitlines() if line.startswith('miga_install_receipt=')]
                    self.assertEqual(proof['host'], '192.0.2.45')
                config = json.loads(path.read_text())
                self.assertEqual((config['host'], config['interface']), ('192.0.2.45', 'eth1'))
                self.assertIs(config['snat_to_host'], True)

    def test_bind_rejects_invalid_missing_or_ambiguous_ipv4(self):
        for host, failure, reason in [('server.example', None, 'invalid_server_host'),
                                      ('127.0.0.1', None, 'invalid_server_host'),
                                      ('192.0.2.46', None, 'server_ipv4_not_assigned'),
                                      ('192.0.2.45', 'ambiguous', 'server_ipv4_ambiguous')]:
            with self.subTest(host=host), tempfile.TemporaryDirectory() as directory:
                env = IntegratedEnvironment(Path(directory), active=False, failure=failure)
                for name in env.initial_files:
                    env.path(name).unlink()
                with self.assertRaises(subprocess.CalledProcessError):
                    env.install(('bash', 'install-v2.sh', host, '--bind-ipv4'))
                self.assertIn(reason, env.installer_stderr.splitlines())
                self.assertFalse(env.path('/etc/miga/config.json').exists())
                self.assertFalse(any(command[0] == 'systemctl' for command in env.installer_commands))

    def test_fresh_install_rejects_unassigned_numeric_host(self):
        with tempfile.TemporaryDirectory() as directory:
            env = IntegratedEnvironment(Path(directory), active=False)
            for name in env.initial_files:
                env.path(name).unlink()
            with self.assertRaises(subprocess.CalledProcessError):
                env.install(('bash', 'install-v2.sh', '198.51.100.77', 'ens3'))
            self.assertIn('server_ipv4_not_assigned', env.installer_stderr)
            self.assertFalse(any(command[:2] == ['systemctl', 'start'] for command in env.installer_commands))
            self.assertFalse(env.path('/etc/miga/config.json').exists())

    def test_receipt_contains_original_public_key_after_installer_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            env = IntegratedEnvironment(Path(directory), active=False)
            for name in env.initial_files:
                env.path(name).unlink()
            response = env.install(('bash', 'install-v2.sh', 'server.example', 'ens3', '--install-receipt'))
            env.path('/var/lib/miga/identity').write_bytes(bytes([170]) * 96)
            proof, = [json.loads(line.removeprefix('miga_install_receipt='))
                      for line in response.stdout.splitlines() if line.startswith('miga_install_receipt=')]
            self.assertEqual(proof, {'host': 'server.example',
                                     'key': base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip('=')})
            self.assertNotEqual(proof['key'], base64.urlsafe_b64encode(bytes([170]) * 32).decode().rstrip('='))

    def test_fresh_install_interface_selection(self):
        for interface, failure, reason in (
            ('', None, None),
            ('', 'route', 'automatic_interface_unavailable'),
            ('missing0', None, 'invalid_outgoing_interface'),
        ):
            with self.subTest(interface=interface, failure=failure), tempfile.TemporaryDirectory() as directory:
                env = IntegratedEnvironment(Path(directory), failure=failure, active=False)
                for name in env.initial_files:
                    env.path(name).unlink()
                config = env.path('/etc/miga/config.json')
                arguments = ('bash', 'install-v2.sh', 'server.example', interface)
                if reason:
                    with self.assertRaises(subprocess.CalledProcessError):
                        env.install(arguments)
                    self.assertIn(reason, env.installer_stderr.splitlines())
                    self.assertFalse(any(command[0] == 'systemctl' for command in env.installer_commands))
                    self.assertFalse(config.exists())
                else:
                    env.install(arguments)
                    installed = json.loads(config.read_text())
                    self.assertEqual(installed['interface'], 'ens3')
                    self.assertNotIn('snat_to_host', installed)
                    self.assertEqual(installed['log_level'], 'none')
                    self.assertIn(['ip', 'link', 'show', 'dev', 'ens3'], env.installer_commands)

    def test_actual_install_retains_stopped_service(self):
        with tempfile.TemporaryDirectory() as directory:
            env = IntegratedEnvironment(Path(directory), active=False)
            env.execute()
            self.assertFalse(env.active)
            self.assertEqual(env.enabled, 'disabled')
            self.assertEqual(json.loads(env.path('/etc/miga/config.json').read_text())['protocol'], 2)

    def test_actual_install_legacy_automatic_interface(self):
        for missing in (False, True):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory:
                env = IntegratedEnvironment(Path(directory))
                original = copy.deepcopy(migration.LEGACY)
                original['interface'] = ''
                if missing:
                    del original['interface']
                env.path('/etc/miga/config.json').write_text(json.dumps(original))
                env.execute()
                config = json.loads(env.path('/etc/miga/config.json').read_text())
                self.assertEqual(config['interface'], 'ens3')
                self.assertEqual(config['dns_server'], original['dns_server'])
                self.assertNotIn('encryption', config)
                backups = list(env.path('/var/backups').glob('miga-update-*/1'))
                self.assertTrue(any(json.loads(path.read_text()) == original for path in backups))

    def test_actual_install_legacy_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            env = IntegratedEnvironment(Path(directory))
            config = {'encryption': copy.deepcopy(migration.LEGACY['encryption'])}
            env.path('/etc/miga/config.json').write_text(json.dumps(config))
            env.execute()
            migrated = json.loads(env.path('/etc/miga/config.json').read_text())
            self.assertEqual(migrated['dns_server'], '')
            self.assertEqual(migrated['log_level'], 'none')
            self.assertEqual(migrated['interface'], 'ens3')
            self.assertEqual(migrated['control_ports'], [10000, 15000])

    def test_actual_install_success(self):
        with tempfile.TemporaryDirectory() as directory:
            env = IntegratedEnvironment(Path(directory))
            try:
                env.execute()
            except subprocess.CalledProcessError as error:
                self.fail(error.stderr)
            config = json.loads(env.path('/etc/miga/config.json').read_text())
            self.assertEqual(config['protocol'], 2)
            self.assertNotIn('encryption', config)
            self.assertTrue(env.active)
            self.assertEqual(env.enabled, 'disabled')
            self.assertIn('ExecStart=' + env.root.as_posix() + '/usr/local/miga_server --config', env.path('/etc/systemd/system/miga_server.service').read_text())
            self.assertTrue(env.path('/usr/local/libexec/miga-rx-ring').is_file())
            self.assertNotIn(migration.ICMP, env.rules['filter'])
            self.assertNotIn(migration.NAT, env.rules['nat'])
            self.assertIn(migration.SHARED_NAT, env.rules['nat'])

    def test_new_install_restores_rx(self):
        for failure, existing in (('rx', False), ('binary', False), ('sysctl', True), ('start', True)):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                env = IntegratedEnvironment(Path(directory), failure=failure, active=False)
                was_active = failure == 'start'
                was_enabled = 'enabled' if was_active else 'disabled'
                env.rx_active, env.rx_enabled = was_active, was_enabled
                for name in env.initial_files:
                    if not existing or name not in migration.module.RX_FILES:
                        env.path(name).unlink()
                with self.assertRaises(subprocess.CalledProcessError):
                    env.install(('bash', 'install-v2.sh', 'server.example', 'ens3'))
                self.assertIn(['systemctl', 'restart', migration.module.RX_SERVICE], env.installer_commands, env.installer_stderr)
                self.assertIn(['ethtool', '-G', 'ens3', 'rx', '512'], env.installer_commands)
                self.assertEqual(env.ring, '512')
                self.assertEqual(env.secondary_ring, '1024')
                self.assertEqual(env.rx_active, was_active)
                self.assertEqual(env.rx_enabled, was_enabled)
                self.assertNotIn('rx_restore_incomplete', env.installer_stderr)
                for name in migration.module.RX_FILES:
                    if existing:
                        self.assertEqual(env.path(name).read_bytes(), env.initial_files[name])
                    else:
                        self.assertFalse(env.path(name).exists())

    def test_actual_install_failures_restore_snapshot(self):
        for failure in ('rx', 'binary', 'sysctl', 'start', 'icmp', 'ports', 'subnet'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                env = IntegratedEnvironment(Path(directory), failure=failure)
                with self.assertRaises(subprocess.CalledProcessError):
                    env.execute()
                self.assertTrue(env.installer_commands, env.installer_stderr)
                expected = {'rx': ['systemctl', 'restart', 'miga-rx-ring.service'],
                            'sysctl': ['sysctl', '-p', env.root.as_posix() + '/etc/sysctl.d/90-miga-v2.conf'],
                            'start': ['systemctl', 'start', migration.module.SERVICE],
                            'icmp': ['iptables', '-w', '5', '-t', 'filter', '-D', *migration.ICMP[1:]]}
                if failure in expected:
                    self.assertIn(expected[failure], env.installer_commands)
                elif failure == 'binary':
                    self.assertTrue(any(command[0] == 'install' and command[-1].endswith('/miga_server.v2.new') for command in env.installer_commands))
                else:
                    self.assertIn('control_port_conflict' if failure == 'ports' else 'virtual_subnet_conflict', env.installer_stderr)
                self.assertTrue(env.active)
                self.assertEqual(env.enabled, 'disabled')
                self.assertEqual(env.forwarding, '0')
                for name, data in env.initial_files.items():
                    self.assertEqual(env.path(name).read_bytes(), data, name)
                self.assertFalse(env.path('/var/lib/miga/new-secret').exists())
                self.assertEqual(env.rules, env.original_rules)
                self.assertIn('rollback=complete', env.stderr.getvalue())


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--adapter':
        response = adapter(Path(sys.argv[2]), sys.argv[3:])
        sys.stdout.write(response.stdout)
        raise SystemExit(response.returncode)
    if len(sys.argv) > 1 and sys.argv[1] == '--python':
        root = Path(sys.argv[2])
        sys.argv = sys.argv[3:]
        if sys.argv[0].endswith('update-v2.py'):
            def fixture_path(path):
                return root / path.lstrip('/') if str(path).startswith('/') else Path(path)

            def command(*args, check=True):
                if args[0] == 'cp':
                    shutil.copy2(*args[-2:])
                    return
                reply = adapter(root, list(args))
                if check:
                    reply.check_returncode()
                return reply
            with patch.object(migration.module, 'Path', side_effect=fixture_path), \
                    patch.object(migration.module, 'rings', return_value={'ens3': '512', 'ens4': '1024'}), \
                    patch.object(migration.module, 'run', side_effect=command):
                migration.module.installation_rx(Path(sys.argv[2]), sys.argv[1] == '--restore-rx')
        else:
            embedded_python(root)
    else:
        unittest.main()
