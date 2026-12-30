import contextlib
import io
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import udp_deploy as deploy
import udp_functional as runner
import udp_pass as protocol
import udp_peer
import udp_server as server


class DeploymentTests(unittest.TestCase):
    def test_matrix(self):
        cases = deploy.recipes()
        self.assertEqual(1099, len(cases))
        for field in ('port', 'ipId'):
            self.assertEqual(1099, len({case[field] for case in cases.values()}))
        for name, expected in protocol.scenarios().items():
            row = cases[name]
            self.assertEqual(expected['order'], row['order'])
            self.assertFalse({'result', 'path', 'coverage', 'capture'} & row.keys())
            self.assertEqual(expected['facts'].get('transition'), row['group'])
            self.assertEqual(expected['facts'].get('sequence'), row['sequence'])
            socket.inet_pton(socket.AF_INET, row['remote'])

    def test_dns_targets_do_not_overlap(self):
        cases = deploy.recipes()
        targets = [r['answer'] for r in cases.values() if r['probeDns']]
        self.assertEqual(len(targets), len(set(targets)))
        self.assertFalse(set(targets) & {r['remote'] for r in cases.values()})
        resolvers = [cases['dns-' + s + '-resolver'] for s in ('old', 'new', 'late')]
        self.assertEqual(len({r['remote'] for r in resolvers}), 3)
        for r in resolvers:
            self.assertEqual(1, sum(x['remote'] == r['remote'] for x in cases.values()))

    def test_late_resolver_markers_on_wire(self):
        row = deploy.recipes()['dns-late-resolver']
        env = dict(id=row['id'], match=deploy.match(row), windowMs=30000)
        control = io.StringIO('DONE ' + row['id'] + '\n')
        sock = Mock()
        def outbound(target, port, payload):
            with patch.object(server, 'HOST', target):
                spec = dict(row, remote=deploy.HOST, remotePort=row['port'], port=port)
                return server.fragments(spec, payload)['0']
        query = outbound(row['remote'], 53, struct.pack('!H', row['ipId']) + bytes(10))
        markers = [outbound('10.253.0.53', 42530, f"M253|{row['id']}|{stage}".encode())
                   for stage in ('before', 'after')]
        reply = server.fragments(row, b'x' * 32)['0']
        sock.recvfrom.side_effect = [(bytes(12) + b'\x08\x00' + packet, ('lab', 0, direction))
                                     for packet, direction in zip([query, *markers, reply], (0, 0, 0, 4))]
        with patch.object(socket, 'PACKET_OUTGOING', 4, create=True), \
                patch.object(udp_peer.time, 'monotonic_ns', side_effect=(100, 200, 300, 400)), \
                patch.object(udp_peer.select, 'select', side_effect=[([sock], [], [])] * 4 +
                             [([control], [], []), ([], [], [])]), contextlib.redirect_stdout(io.StringIO()):
            result = udp_peer.collect(sock, env, control)
        self.assertEqual(['before', 'after'], [m['stage'] for m in result['switches']])
        self.assertEqual(row['ipId'], result['queries'][0]['dnsId'])
        self.assertLess(result['queries'][0]['atNs'], result['switches'][0]['atNs'])
        self.assertLess(result['switches'][1]['atNs'], result['packets'][0]['atNs'])

    def test_wire_directions(self):
        cases = deploy.recipes()
        self.assertEqual(deploy.HOST, deploy.match(cases['outbound'])['src'])
        self.assertTrue(deploy.match(cases['tcp-free-control'])['dataOnly'])
        self.assertEqual(53, deploy.match(dict(cases['capture-lost'], inject=True))['dport'])
        self.assertEqual(deploy.HOST, deploy.match(cases['capture-lost'])['dst'])

    def test_fragments(self):
        for row in deploy.recipes().values():
            if not row['order']:
                continue
            message = b'X' * 96
            parts = server.fragments(row, message)
            ordered = [parts[k] for k in row['order']]
            for packet in ordered:
                self.assertEqual(0, server.checksum(packet[:20]))
                frame = udp_peer.decode(bytes(12) + b'\x08\x00' + packet)
                self.assertTrue(all(frame[k] == v for k, v in deploy.match(row).items()))
            body = b''.join(parts[k][20:] for k in '123')
            self.assertEqual(message, body[8:])
            self.assertEqual(0, server.checksum(ordered[0][12:20] + struct.pack('!BBH', 0, 17, len(body)) + body))
            self.assertEqual([0, 3, 6], [int.from_bytes(p[6:8], 'big') & 8191 for p in parts.values()])

    def test_wire_checksum_and_stop(self):
        row = deploy.recipes()['direct-231']
        parts = server.fragments(row, b'a' * 96)
        control = io.StringIO('DONE ' + row['id'] + '\n')
        sock = Mock()
        sock.recvfrom.side_effect = [(bytes(12) + b'\x08\x00' + parts[k], ('lab', 0, 4)) for k in row['order']]
        request = dict(id=row['id'], match=deploy.match(row), windowMs=30000)
        with patch.object(socket, 'PACKET_OUTGOING', 4, create=True), \
                patch.object(udp_peer.select, 'select', side_effect=[([sock], [], [])] * 3 +
                          [([control], [], []), ([], [], [])]), contextlib.redirect_stdout(io.StringIO()):
            result = udp_peer.collect(sock, request, control)
        self.assertEqual([3, 6, 0], [p['offset'] for p in result['packets']])
        self.assertTrue(all(p['ipValid'] and p['udpValid'] for p in result['packets']))

    def test_dns_types(self):
        for typ, size in [(1, 4), (28, 16)]:
            query = bytes.fromhex('142301000001000000000000') + b'\x03tag\x04test\0' + struct.pack('!HH', typ, 1)
            reply = server.answer(query, deploy.DIRECT)
            extended = query[:10] + b'\0\1' + query[12:] + bytes.fromhex('00002904d0000000000000')
            self.assertEqual(reply, server.answer(extended, deploy.DIRECT))
            self.assertEqual(query[:2], reply[:2])
            self.assertEqual(size, int.from_bytes(reply[-size-2:-size], 'big'))
        with self.assertRaises(ValueError):
            server.answer(b'', deploy.DIRECT)

    def test_preflight_offline(self):
        hashes = {m: {'miga_client.exe': m.lower()*64} for m in ('B', 'C')}
        with tempfile.TemporaryDirectory() as tmp, patch.object(deploy, 'manifests', return_value=(hashes, {}, {})), \
                contextlib.redirect_stdout(io.StringIO()), patch.dict(sys.modules, {'lab': None, 'dualstack': None}):
            root = deploy.prepare(Path(tmp))
            p = runner.load_plan(root)
            deploy.preflight(p, root)
            (root / 'bench.json').write_text('{"changed":true}')
            with self.assertRaises(ValueError):
                deploy.preflight(p, root)
            self.assertFalse((root / 'functional-evidence').exists())
            for key in ['baseline', 'candidate', 'config', 'bench']:
                with self.assertRaises(ValueError):
                    deploy.preflight(dict(p, **{key: '0'*64}))

    def test_shared_timer_has_isolated_address_and_follow_up(self):
        cases = deploy.recipes()
        names = [n for n, case in cases.items() if case['remote'] == '198.51.100.45']
        self.assertEqual(names, ['dns-still-shared-301s', 'shared-released'])
        for name in names:
            self.assertEqual(cases[name]['remotePort'], 42519)
            self.assertFalse(cases[name]['probeDns'])
        schedule = runner.schedule({'scenarios': protocol.scenarios()})
        self.assertNotIn(names[1], schedule['singles'])
        self.assertEqual(schedule['after'][names[0]], names[1])

    def test_timer_group_initializes_once(self):
        guests = Mock()
        source = deploy.Scenarios({'mode': 'UDP'}, guests, deploy.recipes())
        def dispatch(cmd):
            if cmd.startswith('Start-MigaTimer'):
                return dict(id=cmd.split("'")[1], origin=1000)
        guests.dispatch.side_effect = dispatch
        with patch.object(deploy.time, 'sleep'):
            for name in runner.TIMERS:
                source.seed(name)
            for name in runner.TIMERS:
                source.close(name)
        commands = [call.args[0] for call in guests.dispatch.call_args_list]
        self.assertEqual('Initialize-MigaTimers', commands[0])
        self.assertEqual('Close-MigaTimers', commands[-1])
        self.assertEqual(14, len(commands))
        shared = [cmd.split("'")[3] for cmd in commands if 'dns-still-shared-301s' in cmd]
        self.assertEqual([source.shared_id] * 2, shared)
        self.assertTrue(all(cmd.startswith('Start-MigaTimer') for cmd in commands[1:7]))
        self.assertTrue(all(cmd.startswith('Stop-MigaTimer') for cmd in commands[7:13]))

    def test_provision_mock(self):
        cases = deploy.recipes()
        with tempfile.TemporaryDirectory() as tmp, patch.object(deploy, 'PAIR', Path(tmp)):
            folder = Path(tmp)
            hashes = {}
            for mode in 'BC':
                (folder / mode).mkdir()
                for f in deploy.FILES:
                    (folder / mode / f).write_bytes((mode + f).encode())
                hashes[mode] = {f: deploy.sha(folder / mode / f) for f in deploy.FILES}
            stub = folder / 'stub'
            stub.write_bytes(b'abc')
            config = dict(cases=cases)
            bench = dict(versions=['1.4.3.0', '1.4.4.0'])
            guests = Mock()
            guests.lab.SSH = ['mock']
            guests.windows.return_value = ['BUILD ' + hashes['C'][deploy.FILES[0]]]
            proc = Mock(stdin=io.BytesIO())
            proc.poll.return_value = None
            output = Mock()
            output.until.side_effect = [['READY first second third'], ['ACTIVE 3.0'], ['STOPPED']]
            dual = SimpleNamespace(background=lambda args: contextlib.nullcontext((proc, output)))
            with patch.dict(sys.modules, {'dualstack': dual}), patch.object(deploy, 'LINUX', (stub,)), \
                    patch.object(deploy, 'WIN', ()), patch.object(deploy, 'manifests', return_value=(hashes, config, bench)):
                identity = dict(mode='UDP', build=hashes['C'][deploy.FILES[0]], config=protocol.digest(config),
                                bench=protocol.digest(bench))
                with deploy.provision(identity, folder, [], guests) as source:
                    self.assertEqual(identity, source.identity)
                    self.assertEqual(53, source.prepare_case('capture-lost', '')['match']['dport'])
                self.assertTrue(proc.stdin.getvalue().endswith(b'STOP\n'))
                self.assertNotIn('first', (folder / 'guest-environment.txt').read_text())
                with self.assertRaises(ValueError):
                    with deploy.provision(dict(identity, mode='B1'), folder, [], guests):
                        self.fail('wrong identity')


if __name__ == '__main__':
    unittest.main()